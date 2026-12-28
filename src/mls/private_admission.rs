//! Account/device-private originals used for ordinary Realm admission.

use anyhow::{Context, ensure};
use arkret_sdk::http_client::Client;
use arkret_wire::{
    ActorId, Base64UrlString, EndpointId, Event, MlsJoinKeypackageGrant, MlsJoinSigner,
    MlsLeafAllocation, StreamCommitId,
};
use serde::{Deserialize, Serialize};

use crate::secure_key_store::{ActiveDeviceSeedScope, UserLocalStore, default_secure_key_store};

#[derive(Serialize, Deserialize)]
pub(crate) enum ClaimAuthority {
    Leaf(Box<MlsLeafAllocation>),
}
#[derive(Serialize, Deserialize)]
pub(crate) struct PrivateClaim {
    pub(crate) request_id: String,
    pub(crate) authority: ClaimAuthority,
}

impl PrivateClaim {
    pub(crate) fn target(&self) -> &MlsJoinSigner {
        match &self.authority {
            ClaimAuthority::Leaf(grant) => &grant.target,
        }
    }
}

// Inputs selected by the target from the designated committer's private handoff.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafSettings {
    group: arkret_wire::MlsGroupValue,
    governance_generation: u64,
    committer: MlsJoinSigner,
}

fn local(scope: &ActiveDeviceSeedScope) -> anyhow::Result<UserLocalStore> {
    Ok(UserLocalStore::new(
        scope.authority.clone(),
        scope.device_id.clone(),
    )?)
}

fn slot(label: &str, selector: &impl Serialize) -> anyhow::Result<String> {
    Ok(format!(
        "mls.admission.{label}.{}",
        arkret_sdk::canonical::canonical_sha256(selector)?
    ))
}

fn read<T: serde::de::DeserializeOwned>(
    local: &UserLocalStore,
    key: &str,
) -> anyhow::Result<Option<T>> {
    local
        .load_secret(default_secure_key_store("inkson").as_ref(), key)?
        .map(|value| serde_json::from_str(&value))
        .transpose()
        .map_err(Into::into)
}

async fn save(local: &UserLocalStore, key: &str, data: &impl Serialize) -> anyhow::Result<()> {
    let store = default_secure_key_store("inkson");
    let key = local.secret_key(key);
    let bytes = serde_json::to_vec(data)?;
    if !store
        .compare_exchange_secret_bytes_durable(&key, None, &bytes)
        .await?
    {
        let saved = store
            .read_secret_bytes_durable(&key)
            .await?
            .context("private admission slot is unavailable")?;
        ensure!(
            saved.as_slice() == bytes,
            "another private original occupies this admission slot"
        );
    }
    Ok(())
}

async fn request_id(local: &UserLocalStore, key: &str) -> anyhow::Result<String> {
    if let Some(id) = read(local, key)? {
        return Ok(id);
    }
    let id = crate::mls_api_helpers::generate_mls_claim_request_token()?;
    save(local, key, &id).await?;
    Ok(id)
}

async fn participant(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
) -> anyhow::Result<(
    MlsJoinSigner,
    std::sync::Arc<crate::event_signer::InksonEventSigner>,
)> {
    let signer =
        crate::event_signer::active_signer().context("active device signer unavailable")?;
    let did = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    ensure!(
        signer.device_id() == Some(scope.device_id.as_str())
            && arkret_sdk::project_did_to_core_id(&did)? == scope.authority.principal_id,
        "active device signer differs from selected account"
    );
    let authorization_event_ref = super::admission::current_requester_device_authorize_event_id(
        http,
        scope.device_id.as_str(),
    )
    .await
    .map_err(anyhow::Error::msg)?;
    Ok((
        MlsJoinSigner {
            actor_id: ActorId::account(scope.authority.clone()),
            endpoint: EndpointId::Device {
                device_id: scope.device_id.clone(),
            },
            authorization_event_ref,
            verification_method: signer.verification_method_for_principal(&did)?,
        },
        signer,
    ))
}

/// The designated committer supplies the accepted group head and its own authorized endpoint.
pub async fn prepare_settings(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<String> {
    let session = crate::transport::auth::AuthoringSessionFence::capture()?;
    ensure!(
        session.belongs_to_account(&account.authority)
            && session.signer.device_id() == Some(account.device_id.as_str()),
        "leaf settings require the active committer device"
    );
    let (committer, _) = participant(http, account).await?;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm.to_owned())?,
    };
    let stream = arkret_wire::StreamRef::from_scope(&scope, None)?;
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let lock = super::admission::mls_admission_authoring_lock(realm);
    // A previous Add can still own the writer even after its member is
    // visible. Never export a target's immutable leaf basis from
    // before that Add. Release the writer while waiting for publication.
    for attempt in 0..30 {
        if attempt > 0 {
            crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1)).await;
        }
        let _guard = lock.lock().await;
        session.check()?;
        let (_, current) =
            super::admission_reconcile::read_admission_membership(state, realm, &account.authority)
                .await?;
        let group = current.mls_group.context("no verified MLS group")?;
        let Some(local) = super::read_durable_checkpoint(state, &scope).await? else {
            anyhow::bail!("the committer device has no installed group")
        };
        if !leaf_checkpoint_matches(&group, local.epoch, local.group_state_event_id.as_ref()) {
            continue;
        }
        let response = client.snapshot_head(&stream).await?;
        let mut replica = garth::own_station_results::OwnStationReplica::for_stream(stream.clone());
        replica.install_bound_snapshot(&response)?;
        let cut = response.value()?;
        let fresh =
            crate::current_projection::current_mls_group(&cut.current_state_entries, &scope)
                .context("the committer Station has no current MLS group")?;
        ensure!(
            response.session().account_id() == &account.authority
                && fresh.genesis_event_ref == group.genesis_event_ref
                && fresh.cipher_suite == group.cipher_suite,
            "the committer Station or group changed"
        );
        if fresh != group || cut.governance_generation != current.governance_generation {
            continue;
        }
        session.check()?;
        return Ok(serde_json::to_string_pretty(&LeafSettings {
            group,
            governance_generation: current.governance_generation,
            committer,
        })?);
    }
    anyhow::bail!("the previous MLS transition has not settled")
}

fn leaf_checkpoint_matches(
    group: &arkret_wire::MlsGroupValue,
    epoch: u64,
    state_ref: Option<&arkret_sdk::EventId>,
) -> bool {
    group.current_key_access_revision == group.covered_key_access_revision
        && epoch == group.epoch
        && state_ref == Some(&group.current_mls_commit_event_ref)
}

pub async fn membership_grant(
    http: &Client,
    event: &Event,
) -> anyhow::Result<Option<MlsJoinKeypackageGrant>> {
    let applies = match event.kind.as_str() {
        arkret_wire::event_kind_str::MEMBER_STATE => {
            event.payload.get("membership").and_then(|v| v.as_str()) == Some("join")
                && event.payload.get("member_actor_id")
                    == Some(&serde_json::to_value(&event.actor_id)?)
        }
        arkret_wire::event_kind_str::INVITE_ACCEPT
        | arkret_wire::event_kind_str::REALM_INVITE_LINK_ACCEPT => true,
        _ => false,
    };
    if !applies || event.actor_id.as_account_id().is_none() {
        return Ok(None);
    }
    let scope =
        crate::secure_key_store::active_device_seed_scope().context("active device unavailable")?;
    let (target, signer) = participant(http, &scope).await?;
    let now = crate::clock::now_utc();
    let mut grant = MlsJoinKeypackageGrant {
        admission_token: crate::operation::uuid_v7(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: arkret_wire::Hash::new(
            arkret_sdk::canonical::canonical_sha256(event)?,
        )?,
        realm_id: event.require_realm_id()?,
        effective_scope: event.scope_ref.clone(),
        signature: crate::mls_api_helpers::placeholder_key_operation_signature(
            &target.verification_method,
            &signer,
        )?,
        target,
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
    };
    grant.verify_member_event(event)?;
    grant.signature.signature = Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
        signer.sign_raw(&grant.signing_bytes()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    Ok(Some(grant))
}

async fn signed_leaf(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    settings: Option<LeafSettings>,
    replaced_leaf: Option<arkret_wire::MlsReplacedLeaf>,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<MlsLeafAllocation> {
    let (target, signer) = participant(http, account).await?;
    let (_, current) =
        super::admission_reconcile::read_admission_membership(state, realm, &account.authority)
            .await?;
    let group = current
        .mls_group
        .context("verified group state is unavailable")?;
    let revision = current
        .joined
        .get(&target.actor_id.canonical_key()?)
        .context("target is not an accepted member")?;
    ensure!(
        settings.as_ref().is_none_or(
            |s| s.group == group && current.governance_generation == s.governance_generation
        ),
        "committer settings differ from the current group"
    );
    let local = local(account)?;
    let key = slot(
        "signed-leaf",
        &(
            &revision.commit_id,
            &target,
            settings.as_ref().map(|s| &s.committer),
            &replaced_leaf,
        ),
    )?;
    let now = crate::clock::now_utc();
    let store = default_secure_key_store("inkson");
    let secret = local.secret_key(&key);
    let old = store.read_secret_bytes_durable(&secret).await?;
    if let Some(bytes) = &old {
        let saved: MlsLeafAllocation = serde_json::from_slice(bytes.as_slice())?;
        if saved.is_live_at(now) {
            return Ok(saved);
        }
    }
    let mut grant = MlsLeafAllocation {
        nonce: Base64UrlString::new(crate::random::base64url_token(
            32,
            "MLS leaf allocation nonce",
        )?)
        .map_err(anyhow::Error::msg)?,
        genesis_event_ref: group.genesis_event_ref,
        target_membership_commit_id: revision.commit_id.clone(),
        effective_scope: group.effective_scope,
        signature: Some(crate::mls_api_helpers::placeholder_key_operation_signature(
            &target.verification_method,
            &signer,
        )?),
        target,
        committer: if let Some(settings) = settings {
            arkret_wire::MlsLeafCommitter::Exact(settings.committer)
        } else {
            arkret_wire::MlsLeafCommitter::Current(
                arkret_wire::MlsScopeMember::AnyCurrentScopeMember,
            )
        },
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
        replaced_leaf,
        maintenance_authority_event_ref: None,
    };
    let bytes = grant.signing_bytes()?;
    if let Some(proof) = &mut grant.signature {
        proof.signature = Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
            signer.sign_raw(&bytes)?,
        ))
        .map_err(anyhow::Error::msg)?;
    }
    grant.validate_shape()?;
    ensure!(
        store
            .compare_exchange_secret_bytes_durable(
                &secret,
                old.as_ref().map(|v| v.as_slice()),
                &serde_json::to_vec(&grant)?
            )
            .await?,
        "another allocation was signed concurrently"
    );
    Ok(grant)
}

pub(crate) async fn sign_leaf(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    settings: &str,
    previous: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<String> {
    let leaf = signed_leaf(
        http,
        account,
        realm,
        Some(serde_json::from_str(settings)?),
        Some(serde_json::from_str(previous)?),
        state,
    )
    .await?;
    Ok(serde_json::to_string_pretty(&leaf)?)
}

pub(crate) async fn publish_first_leaf(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<()> {
    let leaf = signed_leaf(http, account, realm, None, None, state).await?;
    http.self_mls_first_leaf(&arkret_wire::MlsFirstLeafRequestBody {
        realm_id: arkret_sdk::RealmId::new(realm.to_owned())?,
        target_membership_commit_id: leaf.target_membership_commit_id.clone(),
        caller: leaf.target.clone(),
        leaf_allocation: Some(Box::new(leaf)),
    })
    .await?;
    Ok(())
}

pub(crate) async fn discover_first_leaf(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &arkret_sdk::RealmId,
    revision: &StreamCommitId,
    target: &ActorId,
) -> anyhow::Result<Option<PrivateClaim>> {
    let request = arkret_wire::MlsFirstLeafRequestBody {
        realm_id: realm.clone(),
        target_membership_commit_id: revision.clone(),
        caller: participant(http, scope).await?.0,
        leaf_allocation: None,
    };
    let grant = match http.self_mls_first_leaf(&request).await {
        Ok(leaf) => leaf,
        Err(e) if e.error_code() == Some(arkret_wire::ErrorCode::InvalidRequest) => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    ensure!(
        &grant.target.actor_id == target && grant.is_live_at(crate::clock::now_utc()),
        "invalid first-leaf target or validity window"
    );
    verify_leaf(http, &grant).await?;
    Ok(Some(PrivateClaim {
        request_id: request_id(&local(scope)?, &slot("request", &grant)?).await?,
        authority: ClaimAuthority::Leaf(Box::new(grant)),
    }))
}

async fn authorized_device_key(
    http: &Client,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    method: &arkret_sdk::DidUrl,
    signed_at: arkret_canonical::Timestamp,
    authorization: Option<&arkret_sdk::EventId>,
) -> anyhow::Result<[u8; 32]> {
    let query = crate::transport::keys::query_keys(http, account, device.as_str()).await?;
    let row = query
        .devices_for(account)
        .and_then(|devices| devices.get(device))
        .context("signing device projection unavailable")?;
    row.validate_projection()?;
    let projection = &row.device_projection;
    let window = &projection.authorization_window;
    let now = crate::clock::now_utc();
    ensure!(
        row.is_usable_in_generation(query.generation_for(account))
            && authorization.is_none_or(|id| id == &projection.device_authorize_event_id)
            && method.binds_device(&account.principal_id, device)
            && crate::identity::device_directory::projection_observation_is_fresh(projection, now)
            && crate::identity::device_directory::projection_authorization_window_contains(
                projection, now
            )
            && arkret_wire::ProtocolTimeToleranceScenario::ScheduledAuthorization
                .accepts_at(window.not_before, signed_at)
            && window
                .expires_at
                .is_none_or(|end| signed_at < end && now < end),
        "signature differs from the current device authorization"
    );
    let key = projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .context("invalid device key")?;
    Ok(arkret_sdk::canonical::decode_ed25519_multibase(key)?)
}

async fn verify_leaf(http: &Client, grant: &MlsLeafAllocation) -> anyhow::Result<()> {
    if let Some(signature) = &grant.signature {
        let account = grant
            .target
            .actor_id
            .as_account_id()
            .context("leaf target is not an account")?;
        let EndpointId::Device { device_id } = &grant.target.endpoint else {
            anyhow::bail!("leaf target is not a device")
        };
        let key = authorized_device_key(
            http,
            account,
            device_id,
            &grant.target.verification_method,
            grant.issued_at,
            Some(&grant.target.authorization_event_ref),
        )
        .await?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &key,
            grant.target.verification_method.as_str(),
            &grant.signing_bytes()?,
            signature,
        )?;
    }
    Ok(())
}

pub(crate) async fn import_leaf(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    json: &str,
) -> anyhow::Result<()> {
    let grant: Box<MlsLeafAllocation> = serde_json::from_str(json)?;
    grant.validate_shape()?;
    ensure!(
        grant
            .effective_scope
            .realm_id()
            .is_some_and(|r| r.as_str() == realm),
        "grant names another Realm"
    );
    let lock = super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    ensure!(
        grant.replaced_leaf.is_some()
            && grant.committer
                == arkret_wire::MlsLeafCommitter::Exact(participant(http, scope).await?.0),
        "grant names another committer"
    );
    verify_leaf(http, &grant).await?;
    let local = local(scope)?;
    let key = slot(
        "leaf",
        &(
            &grant.target_membership_commit_id,
            &grant.target.actor_id,
            &grant.target.endpoint,
        ),
    )?;
    let id = request_id(&local, &slot("request", &grant)?).await?;
    let selected = slot(
        "selected-leaf",
        &(&grant.target_membership_commit_id, &grant.target.actor_id),
    )?;
    let endpoint = grant.target.endpoint.clone();
    save(
        &local,
        &key,
        &PrivateClaim {
            request_id: id,
            authority: ClaimAuthority::Leaf(grant),
        },
    )
    .await?;
    local
        .save_secret_durable(
            default_secure_key_store("inkson").as_ref(),
            &selected,
            &serde_json::to_string(&endpoint)?,
        )
        .await?;
    Ok(())
}

pub(crate) fn selected_leaf(
    scope: &ActiveDeviceSeedScope,
    revision: &StreamCommitId,
    target: &ActorId,
) -> anyhow::Result<Option<PrivateClaim>> {
    let key = slot("selected-leaf", &(revision, target))?;
    let Some(EndpointId::Device { device_id }) = read(&local(scope)?, &key)? else {
        return Ok(None);
    };
    load_leaf(scope, revision, target, &device_id)
}

pub(crate) fn load_leaf(
    scope: &ActiveDeviceSeedScope,
    revision: &StreamCommitId,
    target: &ActorId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<Option<PrivateClaim>> {
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    read(
        &local(scope)?,
        &slot("leaf", &(revision, target, endpoint))?,
    )
}

/// An unknown outcome belongs to the original signed request, across restarts.
pub(crate) async fn freeze_claim(
    body: arkret_sdk::KeyPackagesClaimRequestBody,
) -> anyhow::Result<arkret_sdk::KeyPackagesClaimRequestBody> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .context("active device is unavailable")?;
    let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
        requester_device_id,
        ..
    } = &body.requester_authorization
    else {
        anyhow::bail!("ordinary claim requires a device")
    };
    ensure!(
        body.requester_account_id.as_ref() == Some(&scope.authority)
            && requester_device_id == &scope.device_id,
        "claim belongs to another account or device"
    );
    let local = local(&scope)?;
    let key = slot("signed-claim", &body.claim_request_token)?;
    if let Some(saved) = read::<arkret_sdk::KeyPackagesClaimRequestBody>(&local, &key)? {
        saved.validate_shape()?;
        let mut fields = body.unsigned_request();
        fields.expires_at = saved.expires_at;
        ensure!(
            saved.unsigned_request() == fields && saved.service_binding == body.service_binding,
            "stored claim belongs to another membership or authorization"
        );
        return Ok(saved);
    }
    save(&local, &key, &body).await?;
    Ok(body)
}

pub(crate) async fn join_request_id(
    scope: &ActiveDeviceSeedScope,
    membership: &StreamCommitId,
) -> anyhow::Result<String> {
    request_id(&local(scope)?, &slot("join-claim", membership)?).await
}

/// A failed multi-Agent enrollment may already have reserved some packages.
/// Retain each signed original independently until its allocation window ends.
pub(crate) async fn freeze_sidecar_claim(
    body: arkret_sdk::KeyPackagesClaimRequestBody,
    view: &arkret_sdk::SidecarView,
) -> anyhow::Result<arkret_sdk::KeyPackagesClaimRequestBody> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .context("active device is unavailable")?;
    let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
        requester_device_id,
        device_authorize_event_id,
        ..
    } = &body.requester_authorization
    else {
        anyhow::bail!("Sidecar requires a Device claim")
    };
    ensure!(
        scope.authority == view.sidecar.controller_account_id
            && body.requester_account_id.as_ref() == Some(&scope.authority)
            && requester_device_id == &scope.device_id
            && body.intended_scope.realm_id() == Some(&view.sidecar.id),
        "Sidecar claim changed scope or Device"
    );
    let recipient = view
        .current_permissions
        .iter()
        .flatten()
        .find(|agent| Some(&agent.agent_account_id) == body.target_agent_account_id.as_ref())
        .context("Agent left the Sidecar audience")?;
    let key = local(&scope)?.secret_key(&slot(
        "sidecar-claim",
        &(
            &body.intended_scope,
            &body.target_agent_account_id,
            &body.target_agent_key_authorize_event_id,
            device_authorize_event_id,
            recipient.admission_generation,
        ),
    )?);
    freeze_original(key, body).await
}

/// Reopening the same confirmation after a lost response must replay the
/// original signed bytes, including the requester authorization and token.
pub(crate) async fn freeze_sidecar_device_claim(
    body: arkret_sdk::KeyPackagesClaimRequestBody,
) -> anyhow::Result<arkret_sdk::KeyPackagesClaimRequestBody> {
    body.validate_shape()?;
    let scope = crate::secure_key_store::active_device_seed_scope()
        .context("active device is unavailable")?;
    let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
        requester_device_id,
        device_authorize_event_id,
        ..
    } = &body.requester_authorization
    else {
        anyhow::bail!("Sidecar requires a device claim")
    };
    let allocation = body
        .sidecar_device_allocation
        .as_deref()
        .context("missing Sidecar device allocation")?;
    ensure!(
        body.requester_account_id.as_ref() == Some(&scope.authority)
            && body.target_account_id.as_ref() == Some(&scope.authority)
            && requester_device_id == &scope.device_id,
        "Sidecar device claim changed account or requester"
    );
    let key = local(&scope)?.secret_key(&slot(
        "sidecar-device-claim",
        &(
            &body.intended_scope,
            &body.target_device_ids,
            device_authorize_event_id,
            allocation,
        ),
    )?);
    freeze_original(key, body).await
}

async fn freeze_original(
    key: String,
    body: arkret_sdk::KeyPackagesClaimRequestBody,
) -> anyhow::Result<arkret_sdk::KeyPackagesClaimRequestBody> {
    let store = default_secure_key_store("inkson");
    let previous = store.read_secret_bytes_durable(&key).await?;
    if let Some(raw) = &previous {
        let saved: arkret_sdk::KeyPackagesClaimRequestBody =
            serde_json::from_slice(raw.as_slice())?;
        saved.validate_shape()?;
        if saved.expires_at > arkret_canonical::Timestamp::now() {
            let mut expected = body.unsigned_request();
            expected.claim_request_token = saved.claim_request_token.clone();
            expected.expires_at = saved.expires_at;
            ensure!(
                saved.unsigned_request() == expected
                    && saved.service_binding == body.service_binding
                    && matches!((&saved.requester_authorization, &body.requester_authorization),
                        (arkret_sdk::PeerKeyPackageRequesterAuthorization::Device { requester_device_id:a, device_authorize_event_id:x, .. },
                         arkret_sdk::PeerKeyPackageRequesterAuthorization::Device { requester_device_id:b, device_authorize_event_id:y, .. })
                            if a==b && x==y),
                "Pending Sidecar claim changed authorization"
            );
            return Ok(saved);
        }
    }
    let encoded = serde_json::to_vec(&body)?;
    ensure!(
        store
            .compare_exchange_secret_bytes_durable(
                &key,
                previous.as_ref().map(|raw| raw.as_slice()),
                &encoded
            )
            .await?,
        "Another Sidecar claim was selected concurrently"
    );
    Ok(body)
}
