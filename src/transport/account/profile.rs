use super::*;

/// Read the authenticated Station result without downloading method history.
pub(crate) async fn current_principal_for_authority(
    http: &arkret_sdk::http_client::Client,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<arkret_sdk::CurrentPrincipalResponseBody> {
    let own = http.own_station_result_client()?;
    if let Some(own) = &own {
        anyhow::ensure!(
            own.session()?.account_id() == authority,
            "current principal transport belongs to another Account"
        );
    }
    let generation = crate::identity::device_directory::session_cache_epoch();
    let active_scope = crate::secure_key_store::active_device_seed_scope();
    let request = authority.clone();
    let result = if let Some(own) = &own {
        own.current_principal(&request).await?.into_value()?
    } else {
        http.current_principal(&request).await?
    };
    if let Some(own) = &own {
        own.check_session()?;
    }
    anyhow::ensure!(
        own.is_some() || generation == crate::identity::device_directory::session_cache_epoch(),
        "current principal response belongs to an old identity session"
    );
    let current_scope = crate::secure_key_store::active_device_seed_scope();
    anyhow::ensure!(
        own.is_some()
            || active_scope.as_ref().map(|s| (&s.authority, &s.device_id))
                == current_scope.as_ref().map(|s| (&s.authority, &s.device_id)),
        "current principal device scope changed during the request"
    );
    result.validate_for_request(&request)?;
    if let Some(known) = crate::config::LocalConfigStore::default().known_account_context(authority)
    {
        anyhow::ensure!(
            known.principal_control_realm_id == result.principal_control_realm_id,
            "current principal changes the Account's pinned PCR"
        );
        anyhow::ensure!(
            known.resolution.updated_at <= result.resolution_projection.updated_at,
            "current principal projection regressed"
        );
    }
    Ok(result)
}

pub async fn resolve_active_account_context(
    http: &arkret_sdk::http_client::Client,
    profile_id: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    server_url: url::Url,
) -> anyhow::Result<crate::config::ActiveAccountContext> {
    anyhow::ensure!(
        http.base_url().origin() == server_url.origin(),
        "current principal transport does not match the authenticated Station route"
    );
    let result = current_principal_for_authority(http, &authority).await?;
    crate::config::ActiveAccountContext::new(
        profile_id,
        authority,
        result.principal_control_realm_id,
        result.resolution_projection,
        device_id,
        server_url,
    )
}

/// Author and sign the authenticated principal's profile Event, then hand its
/// submit its signed envelope to `ak.self.events.command.submit.v1`.
/// Existing profiles use the accepted create-derived id and PCR returned by
/// account viewer. Bind the target to the accepted PCR genesis retained during
/// registration or read from the current holder's authenticated Station.
pub async fn update_profile(
    submitter: &EventSubmitter,
    authority_evidence: Option<&crate::state::RecoveryMaterialEvidence>,
    first_profile_display_name: &str,
    display_name: Option<&str>,
    biography: Option<&str>,
    avatar_blob_ref: Option<&str>,
) -> anyhow::Result<arkret_sdk::StreamCommit> {
    let mut patch = arkret_sdk::Patch::new();
    if let Some(display_name) = display_name {
        let display_name = display_name.trim();
        if display_name.is_empty() {
            patch.insert_op("display_name", arkret_sdk::PatchOp::unset())?;
        } else {
            patch.insert("display_name", display_name)?;
        }
    }
    if let Some(avatar_blob_ref) = avatar_blob_ref {
        let avatar_blob_ref = avatar_blob_ref.trim();
        if avatar_blob_ref.is_empty() {
            patch.insert_op("avatar_blob_ref", arkret_sdk::PatchOp::unset())?;
        } else {
            arkret_sdk::BlobRef::new(avatar_blob_ref.to_owned()).map_err(|err| {
                anyhow::anyhow!("invalid avatar_blob_ref `{avatar_blob_ref}`: {err}")
            })?;
            patch.insert("avatar_blob_ref", avatar_blob_ref)?;
        }
    }
    let viewer = account_viewer(submitter.http()).await?;
    let principal_id = viewer.principal_id.clone();
    let (account, registered_pcr) = if let Some(authority_evidence) = authority_evidence {
        let evidence_principal_id = authority_evidence.account_id.principal_id.clone();
        authority_evidence
            .pcr_genesis_unit
            .validate_ordered_envelopes()?;
        let expected_pcr_stream = arkret_wire::StreamRef::Realm {
            realm_id: authority_evidence.principal_control_realm_id.clone(),
        };
        if evidence_principal_id != principal_id
            || authority_evidence.pcr_genesis_unit.create().actor_id
                != arkret_sdk::ActorId::account(authority_evidence.account_id.clone())
            || authority_evidence
                .pcr_genesis_unit
                .create()
                .require_realm_id()?
                != authority_evidence.principal_control_realm_id
            || authority_evidence
                .pcr_genesis_unit
                .founding_authorize()
                .require_realm_id()?
                != authority_evidence.principal_control_realm_id
            || authority_evidence
                .pcr_genesis_commits
                .iter()
                .any(|commit| commit.stream_ref != expected_pcr_stream)
        {
            anyhow::bail!(
                "durable profile-authoring evidence does not bind the authenticated principal's exact PCR"
            );
        }
        (
            authority_evidence.account_id.clone(),
            authority_evidence.principal_control_realm_id.clone(),
        )
    } else {
        let source = super::super::own_station_results::client_for_http(submitter.http()).await?;
        let account = source.session()?.account_id().clone();
        anyhow::ensure!(
            account.principal_id == principal_id,
            "profile viewer and current session identify different principals"
        );
        let principal = source.current_principal(&account).await?;
        let pcr =
            garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal)
                .await?;
        anyhow::ensure!(
            pcr.account()? == &account,
            "registered PCR belongs to another account"
        );
        (account, pcr.realm()?.clone())
    };

    let event = if let Some(profile) = viewer.profile {
        let profile = profile.into_inner();
        if let Some(biography) = biography.map(str::trim) {
            if biography.is_empty() {
                if profile.profile_fields.contains_key("biography") {
                    patch.insert_op("profile_fields.biography", arkret_sdk::PatchOp::unset())?;
                }
            } else if profile.profile_fields.is_empty() {
                patch.insert(
                    "profile_fields",
                    serde_json::json!({ "biography": biography }),
                )?;
            } else {
                patch.insert("profile_fields.biography", biography)?;
            }
        }
        patch.validate()?;
        if patch.is_empty() {
            anyhow::bail!("profile update patch is empty");
        }
        if profile.principal_id.as_ref() != Some(&principal_id) {
            anyhow::bail!("accepted account profile belongs to a different principal");
        }
        let profile_id = profile.id.ok_or_else(|| {
            anyhow::anyhow!("accepted account profile omits its create-derived id")
        })?;
        let principal_control_realm_id = profile
            .realm_id
            .ok_or_else(|| anyhow::anyhow!("accepted account profile omits its exact PCR realm"))?;
        if principal_control_realm_id != registered_pcr {
            anyhow::bail!(
                "accepted account profile and durable authoring evidence select different principal-control realms"
            );
        }
        let expected_commit_id = resolve_actor_profile_commit_id(
            submitter.http(),
            &principal_control_realm_id,
            &profile_id,
        )
        .await?;
        crate::operation::ak_ops::account_profile_update(
            &principal_control_realm_id,
            &account,
            profile_id,
            patch,
            expected_commit_id,
        )?
    } else {
        let display_name = display_name
            .map(str::trim)
            .unwrap_or_else(|| first_profile_display_name.trim());
        if display_name.is_empty() {
            anyhow::bail!(
                "first profile publication requires a caller-provided accepted display name"
            );
        }
        let mut profile_fields = BTreeMap::new();
        if let Some(biography) = biography.map(str::trim).filter(|value| !value.is_empty()) {
            profile_fields.insert("biography".to_owned(), Value::String(biography.to_owned()));
        }
        let avatar_blob_ref = avatar_blob_ref
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| arkret_sdk::BlobRef::new(value.to_owned()))
            .transpose()?;
        let principal_control_realm_id = registered_pcr.clone();
        let profile = arkret_models_identity::ActorProfileDefinition {
            principal_id: Some(principal_id.clone()),
            actor_id: None,
            actor_kind: arkret_sdk::ActorKind::User,
            display_name: display_name.to_owned(),
            handle: None,
            agent_slug: None,
            avatar_blob_ref,
            accountable_principal_ids: None,
            profile_fields: profile_fields.into(),
        };
        crate::operation::ak_ops::account_profile_create(
            &principal_control_realm_id,
            &account,
            profile,
        )?
    };
    let signed = submitter.author_for_direct_submission(&event).await?;
    let body = arkret_wire::EventAdmissionSubmission::new(signed.into_event());
    arkret_models_kernel::account_operations::validate_account_profile_submission(&body)?;
    let outcome = submitter
        .http()
        .submit_event(&submitter.verify_publication(body)?)
        .await?;
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        anyhow::bail!("Profile Event did not return an accepted StreamCommit");
    };
    Ok(commit)
}

async fn resolve_actor_profile_commit_id(
    http: &arkret_sdk::http_client::Client,
    principal_control_realm_id: &arkret_sdk::RealmId,
    profile_id: &arkret_sdk::ActorProfileId,
) -> anyhow::Result<arkret_sdk::StreamCommitId> {
    let stream_ref = arkret_wire::StreamRef::Realm {
        realm_id: principal_control_realm_id.clone(),
    };
    if let Ok(scan) = http
        .scan_commit_stream_to_head(stream_ref.clone(), None, 100)
        .await
    {
        if let Some(commit_id) =
            scan.committed_events
                .iter()
                .rev()
                .find_map(|row| {
                    let event = row.reducer_input()?;
                    let matches_profile = match event.kind {
                        arkret_sdk::EventKind::ActorProfileCreate => {
                            arkret_sdk::ActorProfileId::from_event_id(&event.event_id)
                                == *profile_id
                        }
                        arkret_sdk::EventKind::ActorProfileUpdate => {
                            event.payload.get("actor_profile_id").and_then(Value::as_str)
                                == Some(profile_id.as_str())
                        }
                        _ => false,
                    };
                    matches_profile.then(|| row.commit().commit_id.clone())
                })
        {
            return Ok(commit_id);
        }
    }
    let head = http
        .realm_state_snapshot_head(&stream_ref)
        .await?
        .ok_or_else(|| anyhow::anyhow!("PCR snapshot head unavailable for profile update"))?;
    let snapshot = http
        .realm_state_snapshot_by_ref(&stream_ref, &head.snapshot_id)
        .await?;
    snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::ActorProfile { actor_profile_id },
                revision,
                ..
            } if actor_profile_id == profile_id => Some(revision.commit_id.clone()),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("ActorProfile current revision is unavailable"))
}

pub async fn respond_contact(
    http: &arkret_sdk::http_client::Client,
    requester: &str,
    action: &str,
) -> anyhow::Result<()> {
    let requester_actor: arkret_sdk::ActorId = serde_json::from_str(requester)?;
    let pending =
        crate::transport::contacts::pending::PendingOperation::begin(Some(serde_json::json!([
            "response",
            requester_actor,
            action,
            None::<&str>
        ])))
        .await?;
    if let Some(outcome) = pending.resume(http).await? {
        return crate::transport::contacts::require_contact_success(outcome);
    }
    let contacts = http.contacts_list().await?;
    let row = contacts
        .contacts
        .into_iter()
        .find(|row| {
            row.state == arkret_sdk::ContactState::PendingIncoming
                && row.peer.contact_actor_id() == requester_actor
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Contact {action} for `{requester}` requires a fresh pending_incoming list row"
            )
        })?;
    let request_event_ref = row
        .request_event_ref
        .ok_or_else(|| anyhow::anyhow!("pending_incoming Contact row omitted request_event_ref"))?;
    submit_contact_response(http, row.peer, request_event_ref, action, &pending).await
}

pub async fn respond_contact_with_request_id(
    http: &arkret_sdk::http_client::Client,
    requester: &str,
    request_event_ref: &str,
    action: &str,
) -> anyhow::Result<()> {
    let requester_actor: arkret_sdk::ActorId = serde_json::from_str(requester)?;
    let pending =
        crate::transport::contacts::pending::PendingOperation::begin(Some(serde_json::json!([
            "response",
            requester_actor,
            action,
            Some(request_event_ref.trim())
        ])))
        .await?;
    if let Some(outcome) = pending.resume(http).await? {
        return crate::transport::contacts::require_contact_success(outcome);
    }
    let contacts = http.contacts_list().await?;
    let row = contacts
        .contacts
        .into_iter()
        .find(|row| {
            row.state == arkret_sdk::ContactState::PendingIncoming
                && row.peer.contact_actor_id() == requester_actor
                && row.request_event_ref.as_ref().is_some_and(|event_ref| {
                    event_ref.as_str() == request_event_ref.trim()
                })
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Contact {action} for `{requester}` requires a fresh list row carrying request Event `{request_event_ref}`"
            )
        })?;
    let request_event_ref = row
        .request_event_ref
        .ok_or_else(|| anyhow::anyhow!("pending_incoming Contact row omitted request_event_ref"))?;
    submit_contact_response(http, row.peer, request_event_ref, action, &pending).await
}

pub(super) async fn submit_contact_response(
    http: &arkret_sdk::http_client::Client,
    peer: arkret_sdk::contact_operations::ContactPeer,
    request_event_ref: arkret_sdk::EventId,
    action: &str,
    pending: &crate::transport::contacts::pending::PendingOperation,
) -> anyhow::Result<()> {
    use super::super::contacts::{ContactCommand, require_contact_success, submit_command};
    let accept = match action {
        "accept" => true,
        "reject" => false,
        _ => anyhow::bail!("unsupported Contact response action {action}"),
    };
    require_contact_success(
        submit_command(
            http,
            pending,
            peer,
            ContactCommand::Respond {
                request: request_event_ref,
                accept,
            },
        )
        .await?,
    )
}

pub async fn contacts(http: &arkret_sdk::http_client::Client) -> anyhow::Result<ContactPage> {
    http.contacts_list().await.map_err(anyhow::Error::from)
}

/// Read the actor's `invite_receive_policy` ("who can invite me", U4).
///
/// Spec `invite-addressing.md` §5 / OpenAPI
/// `ak.self.invite_receive_policy.resource.get.v1`: served from the self plane at
/// `GET /_arkret/self/invite-receive-policy` and returns the bare
/// `arkret_sdk::InviteReceivePolicy` (coland echoes the stored override or
/// its recommended default). When the deployment does not yet wire this
/// surface the caller treats 404/501/405 as "use defaults" rather than a
/// hard error; the settings surface keeps the SDK fail-closed default.
pub async fn get_invite_receive_policy(
    http: &arkret_sdk::http_client::Client,
    account_id: &arkret_sdk::AccountId,
) -> anyhow::Result<crate::models::InviteReceivePolicy> {
    let policy: crate::models::InviteReceivePolicy = http
        .get(crate::wire_helpers::operation_http_path(
            arkret_sdk::ServiceOperationId::SelfInviteReceivePolicyResourceGetV1,
        ))
        .await?;
    if &policy.account_id != account_id {
        anyhow::bail!("invite receive policy belongs to a different account");
    }
    Ok(policy)
}

/// Persist the actor's `invite_receive_policy` (U4).
///
/// Spec `ak.self.invite_receive_policy.resource.replace.v1`:
/// `PUT /_arkret/self/invite-receive-policy` with the bare
/// `arkret_sdk::InviteReceivePolicy` as the body. The handler enforces
/// `account_id == session account` and requires the `schema` constant, so the
/// caller MUST stamp both before calling (see the U4 view); the server
/// echoes the stored policy back.
pub async fn set_invite_receive_policy(
    http: &arkret_sdk::http_client::Client,
    policy: &crate::models::InviteReceivePolicy,
) -> anyhow::Result<crate::models::InviteReceivePolicy> {
    let stored: crate::models::InviteReceivePolicy =
        http.replace_invite_receive_policy(policy).await?;
    if stored.account_id != policy.account_id {
        anyhow::bail!("saved invite receive policy belongs to a different account");
    }
    Ok(stored)
}
