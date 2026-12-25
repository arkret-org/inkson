use super::*;

pub(crate) async fn read_consent_edit(
    http: &arkret_sdk::http_client::Client,
    state_store: &crate::runtime::input::StateStoreHandle,
    holder: &arkret_sdk::AccountId,
    registered_pcr: &arkret_sdk::RealmId,
    peer: &arkret_sdk::ConsentPeer,
) -> anyhow::Result<ConsentEdit> {
    // Reading a later current does not settle an unknown original. The writer
    // separately refuses a new replacement while that exact peer is pending.
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let principal = current_principal_for_authority(http, holder).await?;
    anyhow::ensure!(
        principal.principal_control_realm_id == *registered_pcr,
        "Consent editor current principal differs from the registered PCR"
    );
    fence.check()?;
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    anyhow::ensure!(
        client.session()?.account_id() == holder,
        "Consent editor belongs to another Account"
    );
    let authority = crate::transport::own_station_results::consent_current_authority(
        http,
        &client,
        holder,
        registered_pcr,
    )
    .await?;
    let response = client
        .consent_current_self(
            &arkret_sdk::ConsentCurrentReadRequestBody {
                holder_account_id: holder.clone(),
                peer: peer.clone(),
                audience_actor_id: arkret_sdk::ActorId::service(holder.station_id.clone()),
                nonce: crate::random::base64url_token(32, "Consent read nonce unavailable")?,
            },
            registered_pcr,
            &authority,
        )
        .await?;
    crate::signal_receive_engine::install_consent_current_for_holder(
        state_store,
        holder,
        registered_pcr,
        &response,
        arkret_sdk::ConsentScope::Invite,
        epoch,
        &|| fence.check(),
    )
    .await?;
    let edit = ConsentEdit {
        response,
        fence,
        state_store: state_store.clone(),
    };
    edit.check_current().await?;
    Ok(edit)
}

/// Queue the confirmed complete replacement once. Unknown delivery replays the
/// original signed Event through the ordinary durable authority queue.
pub(crate) async fn replace_consent(
    submitter: &crate::event_submit::EventSubmitter,
    edit: &ConsentEdit,
    replacement: arkret_sdk::ConsentReplacePayload,
) -> anyhow::Result<crate::models::EventSubmissionProgress> {
    edit.check()?;
    let holder = &edit.response.request().holder_account_id;
    anyhow::ensure!(
        submitter.authority()? == holder,
        "Consent writer belongs to another Account"
    );
    anyhow::ensure!(
        replacement.peer == *edit.peer()
            && replacement.expected_commit_id == edit.expected_commit_id()?,
        "Consent confirmation belongs to another peer or read cut"
    );
    replacement.validate()?;
    let realm = edit.response.value()?.realm_id();
    let root = crate::identity::principal_control::current_root_authorization_ref(
        submitter.http(),
        realm,
        holder,
    )
    .await?;
    edit.check_current().await?;
    let operation = crate::operation::ak_ops::consent_replace(
        realm.as_str(),
        holder.principal_id.as_str(),
        &root,
        edit.peer(),
        replacement.expected_commit_id,
        replacement.permissions,
    )?
    .build_sdk_event("inkson")?;
    edit.check_current().await?;
    let result = submitter.submit_sdk_event(&operation).await;
    edit.fence.check()?;
    result
}

/// Open an outbound consent request: ask `holder` to grant the
/// authenticated actor the given scope. `scope` is the consent-model section 4
/// enum **minus `invite`** — an invite belongs to invite delivery and the
/// registered body rejects it — so an out-of-range value fails here rather than
/// reaching the Station. The response is deliberately opaque: admission to the
/// holder's quarantine cell, an anti-abuse drop, an unknown holder and a policy
/// deny all return the same bytes. Spec OpenAPI
/// `ak.self.consent.command.request.v1`.
pub async fn request_consent(
    http: &arkret_sdk::http_client::Client,
    // The counterparty whose consent is requested, closed by the caller. Its
    // Station is part of the identity; this client's authoring Station is not
    // a stand-in for it (account-lifecycle.md §156).
    holder: &arkret_sdk::AccountId,
    scope: &str,
) -> anyhow::Result<arkret_sdk::ConsentRequestResponseBody> {
    let body = arkret_sdk::ConsentRequestRequestBody {
        holder_account_id: holder.clone(),
        consent_scope: scope.trim().parse()?,
    };
    let key = arkret_sdk::IdempotencyKey::new(arkret_identifiers::new_prefixed_uuid7("consent:"))
        .map_err(anyhow::Error::msg)?;
    http.consent_request(&body, &key)
        .await
        .map_err(anyhow::Error::from)
}

/// Submit a `did:webvh` DID operation (inception / rotation) to coland's
/// embedded identity provider. Spec op
/// `ak.root.identity.did_operation.command.submit.v1`
/// (`POST /_arkret/root/identity/did-operations`). The body is the
/// SDK-built `submit_body` from `arkret_sdk::webvh::prepare_inception`.
pub async fn submit_did_operation(
    http: &arkret_sdk::http_client::Client,
    body: &arkret_models_identity::DidOperationSubmitRequestBody,
) -> anyhow::Result<arkret_models_identity::DidOperationSubmitResponseBody> {
    http.identity_submit_did_operation(body)
        .await
        .map_err(anyhow::Error::from)
}

pub(super) fn account_data_snapshot_from_details(
    type_key: &str,
    details: &std::collections::BTreeMap<String, Value>,
) -> anyhow::Result<AccountDataSnapshot> {
    let details = serde_json::from_value::<arkret_sdk::AccountDataRevisionProblemExtensions>(
        Value::Object(details.clone().into_iter().collect()),
    )
    .map_err(|error| anyhow::anyhow!("invalid account_data CAS details: {error}"))?;
    if details.account_data_key != type_key {
        anyhow::bail!(
            "account_data CAS details key mismatch: expected {type_key}, got {}",
            details.account_data_key
        );
    }
    if let Some(entry) = details.current_entry.as_ref()
        && (entry.account_data_key != type_key || entry.revision != details.current_revision)
    {
        anyhow::bail!("account_data CAS details current_entry does not match current revision");
    }
    Ok(AccountDataSnapshot {
        revision: details.current_revision,
        entry: details.current_entry,
    })
}

#[derive(Clone, Debug)]
pub(super) enum AccountDataConflictResolution {
    InlineSnapshot(AccountDataSnapshot),
    FetchViaResourceGet { min_revision: u64 },
    Stop,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingAccountDataWrite {
    pub expected_revision: u64,
    pub cas_retries_used: u32,
    pub content: Option<Value>,
    pub event: arkret_wire::Event,
}

pub(super) fn classify_account_data_conflict(
    type_key: &str,
    submitted_event: &arkret_wire::Event,
    error: &arkret_sdk::http_client::Error,
    cas_retries_used: u32,
) -> anyhow::Result<AccountDataConflictResolution> {
    use arkret_wire::ServiceOperationId;
    use arkret_wire::recovery::{Recovery, select};
    let arkret_sdk::http_client::Error::Api { status, error, .. } = error else {
        return Ok(AccountDataConflictResolution::Stop);
    };
    let request = std::collections::BTreeMap::from([
        (
            "kind".to_owned(),
            Value::String(submitted_event.kind.as_str().to_owned()),
        ),
        (
            "payload".to_owned(),
            Value::Object(submitted_event.payload.clone().into_iter().collect()),
        ),
    ]);
    match select(
        ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1,
        "session_grant",
        *status,
        error,
        &request,
        cas_retries_used,
    ) {
        Some(Recovery::Once("resync_state_and_rebase"))
            if error.extensions.contains_key("current_entry") =>
        {
            account_data_snapshot_from_details(type_key, &error.extensions)
                .map(AccountDataConflictResolution::InlineSnapshot)
        }
        Some(Recovery::Once("resync_state_and_rebase")) => {
            let snapshot = account_data_snapshot_from_details(type_key, &error.extensions)?;
            Ok(AccountDataConflictResolution::FetchViaResourceGet {
                min_revision: snapshot.revision,
            })
        }
        _ => Ok(AccountDataConflictResolution::Stop),
    }
}

#[cfg(test)]
pub(super) fn account_data_conflict_snapshot(
    type_key: &str,
    error: &arkret_sdk::http_client::Error,
) -> anyhow::Result<Option<AccountDataSnapshot>> {
    let arkret_sdk::http_client::Error::Api {
        status: 409, error, ..
    } = error
    else {
        return Ok(None);
    };
    if error.code() != "cas_conflict" {
        return Ok(None);
    }
    account_data_snapshot_from_details(type_key, &error.extensions).map(Some)
}

pub(crate) async fn account_data_snapshot(
    http: &arkret_sdk::http_client::Client,
    type_key: &str,
) -> anyhow::Result<AccountDataSnapshot> {
    match http.account_data_get(type_key).await {
        Ok(entry) => {
            if entry.account_data_key != type_key {
                anyhow::bail!("account_data response key mismatch");
            }
            Ok(AccountDataSnapshot {
                revision: entry.revision,
                entry: Some(entry),
            })
        }
        Err(arkret_sdk::http_client::Error::Api {
            status: 404, error, ..
        }) => account_data_snapshot_from_details(type_key, &error.extensions),
        Err(error) => Err(error.into()),
    }
}

/// The holder whose account data this client writes.
///
/// `ak.account_data.set`'s actor-private cell subject is
/// `composite[envelope.actor_id, payload.key]`, so the Event's actor is not a
/// formality: it is half the cell address. The holder must sign, which is why this
/// is resolved here rather than left to the server — coland used to author these
/// Events under its own DID, which put every holder's value for one key into a
/// single cell keyed by the service.
pub(super) fn account_data_holder() -> anyhow::Result<(arkret_sdk::Did, arkret_sdk::AccountId)> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("no active account; cannot author an account_data Event"))?;
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("active account signer is unavailable"))?;
    let did = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(&did)? == scope.authority.principal_id,
        "active signer does not match the account authority"
    );
    Ok((did, scope.authority))
}

/// Build and sign the `ak.account_data.set` the endpoint now requires.
pub(crate) async fn account_data_set_submission(
    submitter: &EventSubmitter,
    type_key: &str,
    value: Option<Value>,
    expected_server_revision: u64,
) -> anyhow::Result<arkret_wire::Event> {
    let (holder, _) = account_data_holder()?;
    let realm_id =
        crate::identity::principal_control::resolve_accepted(submitter.http(), &holder).await?;
    let builder = match value {
        Some(value) => crate::account_data::build_account_data_set(
            realm_id.as_str(),
            holder.as_str(),
            type_key,
            value,
            expected_server_revision,
        ),
        None => crate::account_data::build_account_data_tombstone(
            realm_id.as_str(),
            holder.as_str(),
            type_key,
            expected_server_revision,
        ),
    }?;
    let event = builder.build_sdk_event("inkson")?;
    submitter
        .author_independent_events(vec![event.into_intent()])
        .await?
        .into_iter()
        .next()
        .map(arkret_sdk::AuthoredEvent::into_event)
        .ok_or_else(|| anyhow::anyhow!("account_data submission was not authored"))
}
