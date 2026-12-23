//! Account/device-private originals used for ordinary Realm admission.
pub(crate) mod custody;

use anyhow::{Context, ensure};
use arkret_sdk::http_client::Client;
use arkret_wire::{
    ActorId, Base64UrlString, EndpointId, Event, MlsJoinAdmissionReceipt, MlsJoinCommitment,
    MlsJoinReceiptIssueRequestBody as Request, MlsJoinReceiptIssueResponseBody as Response,
    MlsJoinReservation, MlsJoinSigner, MlsLeafAllocation, StreamCommitId,
};
use serde::{Deserialize, Serialize};

use crate::secure_key_store::{ActiveDeviceSeedScope, UserLocalStore, default_secure_key_store};

#[derive(Debug)]
pub(crate) struct PreparedMembershipOriginal;

impl std::fmt::Display for PreparedMembershipOriginal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::i18n::tr("mls.private.original_ready"))
    }
}

impl std::error::Error for PreparedMembershipOriginal {}

#[derive(Serialize, Deserialize)]
pub(crate) enum ClaimAuthority {
    Join(Box<MlsJoinAdmissionReceipt>),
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
            ClaimAuthority::Join(receipt) => &receipt.reservation.target,
            ClaimAuthority::Leaf(grant) => &grant.target,
        }
    }
}

// Inputs selected by the target from the designated committer's private handoff.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationSettings {
    group: arkret_wire::MlsGroupValue,
    governance_generation: u64,
    committer: MlsJoinSigner,
    successor: MlsJoinSigner,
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

pub async fn export_endpoint(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(
        &participant(http, scope).await?.0,
    )?)
}

fn designated_endpoint(json: &str, default: &MlsJoinSigner) -> anyhow::Result<MlsJoinSigner> {
    if json.trim().is_empty() {
        return Ok(default.clone());
    }
    let signer: MlsJoinSigner = serde_json::from_str(json)?;
    let account = signer
        .actor_id
        .as_account_id()
        .context("expected an account device")?;
    let EndpointId::Device { device_id } = &signer.endpoint else {
        anyhow::bail!("expected a device endpoint")
    };
    ensure!(
        signer
            .verification_method
            .binds_device(&account.principal_id, device_id),
        "endpoint method differs from its account device"
    );
    Ok(signer)
}

/// The designated committer supplies the accepted group head and its own authorized endpoint.
pub async fn prepare_settings(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    successor: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<String> {
    let session = crate::transport::auth::AuthoringSessionFence::capture()?;
    ensure!(
        session.belongs_to_account(&account.authority)
            && session.signer.device_id() == Some(account.device_id.as_str()),
        "reservation settings require the active committer device"
    );
    let (committer, _) = participant(http, account).await?;
    let successor = designated_endpoint(successor, &committer)?;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm.to_owned())?,
    };
    let stream = arkret_wire::StreamRef::from_scope(&scope, None)?;
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let lock = super::admission::mls_admission_authoring_lock(realm);
    // A previous Add can still own the writer even after its member is
    // visible. Never export a target's immutable reservation basis from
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
        if !reservation_checkpoint_matches(&group, local.epoch, local.group_state_event_id.as_ref())
        {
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
        return Ok(serde_json::to_string_pretty(&ReservationSettings {
            group,
            governance_generation: current.governance_generation,
            successor,
            committer,
        })?);
    }
    anyhow::bail!("the previous MLS transition has not settled")
}

fn reservation_checkpoint_matches(
    group: &arkret_wire::MlsGroupValue,
    epoch: u64,
    state_ref: Option<&arkret_sdk::EventId>,
) -> bool {
    group.current_key_access_revision == group.covered_key_access_revision
        && epoch == group.epoch
        && state_ref == Some(&group.current_mls_commit_event_ref)
}

pub async fn sign_reservation(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event_json: &str,
    settings_json: &str,
) -> anyhow::Result<String> {
    let event: Event = serde_json::from_str(event_json)?;
    let settings: ReservationSettings = serde_json::from_str(settings_json)?;
    ensure!(
        event.scope_ref.effective_scope_key()? == realm
            && settings.group.effective_scope == event.scope_ref
            && settings.group.current_key_access_revision
                == settings.group.covered_key_access_revision,
        "Realm, scope or reservation coverage differs"
    );
    let lock = super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let local = local(scope)?;
    let (target, signer) = participant(http, scope).await?;
    let issuer_station_id = settings
        .committer
        .actor_id
        .as_account_id()
        .context("committer must be an account device")?
        .station_id
        .clone();
    let digest = arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(&event)?)?;
    let key = slot("signed", &digest)?;
    if let Some(saved) = read::<MlsJoinReservation>(&local, &key)? {
        saved.verify_member_event(&event)?;
        ensure!(
            saved.target == target
                && saved.committer == settings.committer
                && saved.successor == settings.successor
                && saved.governance_generation == settings.governance_generation
                && saved.base_group_state_ref == settings.group.current_mls_commit_event_ref
                && saved.previous_epoch == settings.group.epoch
                && saved.key_access_revision == settings.group.current_key_access_revision
                && saved.cipher_suite == settings.group.cipher_suite,
            "an existing reservation for this original has different participants or group state"
        );
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let now = crate::clock::now_utc();
    let mut reservation = MlsJoinReservation {
        admission_id: crate::operation::uuid_v7(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: digest.clone(),
        realm_id: event.require_realm_id()?,
        effective_scope: event.scope_ref.clone(),
        governance_generation: settings.governance_generation,
        base_group_state_ref: settings.group.current_mls_commit_event_ref,
        previous_epoch: settings.group.epoch,
        key_access_revision: settings.group.current_key_access_revision,
        cipher_suite: settings.group.cipher_suite,
        signature: crate::mls_api_helpers::placeholder_key_operation_signature(
            &target.verification_method,
            &signer,
        )?,
        target,
        committer: settings.committer,
        successor: settings.successor,
        issuer_station_id,
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
        post_join_claim_max_count: Some(1),
        timeout_authorization: Some(
            arkret_wire::MlsTimeoutAuthorization::LeaveIfNoAdmittedAddAndNoActiveLeaf,
        ),
    };
    reservation.verify_member_event(&event)?;
    save(&local, &slot("original", &digest)?, &event).await?;
    reservation.signature.signature = Base64UrlString::new(
        arkret_sdk::canonical::base64url_encode(signer.sign_raw(&reservation.signing_bytes()?)?),
    )
    .map_err(anyhow::Error::msg)?;
    save(&local, &key, &reservation).await?;
    Ok(serde_json::to_string_pretty(&reservation)?)
}

pub async fn issue(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event_json: &str,
    reservation_json: &str,
) -> anyhow::Result<String> {
    let event: Event = serde_json::from_str(event_json)?;
    let reservation: Box<MlsJoinReservation> = serde_json::from_str(reservation_json)?;
    reservation.verify_member_event(&event)?;
    ensure!(
        reservation.realm_id.as_str() == realm
            && reservation.post_join_claim_max_count == Some(1)
            && reservation.issuer_station_id == scope.authority.station_id,
        "reservation differs from this Realm or issuing Station"
    );
    let lock = super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    let (committer, signer) = participant(http, scope).await?;
    ensure!(
        reservation.committer == committer,
        "reservation names another committer"
    );
    let local = local(scope)?;
    if let Some(saved) = load_join(scope, &event)? {
        let ClaimAuthority::Join(receipt) = saved.authority else {
            anyhow::bail!("missing saved receipt")
        };
        ensure!(
            receipt.reservation == *reservation,
            "a different reservation owns this membership original"
        );
        return Ok(serde_json::to_string_pretty(&receipt)?);
    }
    let id = request_id(&local, &slot("request", &reservation)?).await?;
    let mut commitment = MlsJoinCommitment {
        reservation_digest: arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(
            &reservation,
        )?)?,
        claim_attestation: None,
        signature: crate::mls_api_helpers::placeholder_key_operation_signature(
            &committer.verification_method,
            &signer,
        )?,
    };
    commitment.signature.signature = Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
        signer.sign_raw(&commitment.signing_bytes()?)?,
    ))
    .map_err(anyhow::Error::msg)?;
    let request = Request {
        event: event.clone(),
        reservation,
        commitment: Box::new(commitment),
        claim_request_token: Base64UrlString::new(id.clone()).map_err(anyhow::Error::msg)?,
    };
    save(&local, &slot("reserve", &request.reservation)?, &request).await?;
    let response = http.self_mls_issue_join_receipt(&request).await?;
    let Response::Issued { admission_receipt } = response else {
        anyhow::bail!("missing issued receipt")
    };
    let resolution = http
        .open_service_resolution(&scope.authority.station_id)
        .await?;
    arkret_sdk::verify_mls_join_receipt_signature(&admission_receipt, &resolution)?;
    let output = serde_json::to_string_pretty(&admission_receipt)?;
    save(
        &local,
        &slot("join", &event)?,
        &PrivateClaim {
            request_id: id,
            authority: ClaimAuthority::Join(admission_receipt),
        },
    )
    .await?;
    Ok(output)
}

/// C verifies H's signed zero-allocation result and rate limit before accepting
/// another request number. A lost preregistration response reuses the same candidate.
pub(crate) async fn renew_join_claim(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event_json: &str,
) -> anyhow::Result<()> {
    let event: Event = serde_json::from_str(event_json)?;
    ensure!(
        event.scope_ref.effective_scope_key()? == realm,
        "original belongs to another Realm"
    );
    let guard = super::admission::mls_admission_authoring_lock(realm);
    let _guard = guard.lock().await;
    let (me, _) = participant(http, scope).await?;
    let local = local(scope)?;
    let key = local.secret_key(&slot("join", &event)?);
    let store = default_secure_key_store("inkson");
    let current = store
        .read_secret_bytes_durable(&key)
        .await?
        .context("no private claim for this membership original")?;
    let mut claim: PrivateClaim = serde_json::from_slice(current.as_slice())?;
    let ClaimAuthority::Join(receipt) = &claim.authority else {
        anyhow::bail!("missing join receipt")
    };
    let reservation = &receipt.reservation;
    reservation.verify_member_event(&event)?;
    ensure!(
        reservation.committer == me && reservation.issuer_station_id == scope.authority.station_id,
        "another device owns this claim"
    );
    let id = request_id(
        &local,
        &slot("next-request", &(reservation, &claim.request_id))?,
    )
    .await?;
    let command = Request {
        commitment: Box::new(receipt.commitment.clone()),
        event,
        reservation: Box::new(reservation.clone()),
        claim_request_token: Base64UrlString::new(id.clone()).map_err(anyhow::Error::msg)?,
    };
    let Response::Issued { admission_receipt } = http.self_mls_issue_join_receipt(&command).await?
    else {
        anyhow::bail!("claim renewal did not issue a signed receipt")
    };
    let resolution = http
        .open_service_resolution(&scope.authority.station_id)
        .await?;
    arkret_sdk::verify_mls_join_receipt_signature(&admission_receipt, &resolution)?;
    claim.authority = ClaimAuthority::Join(admission_receipt);
    claim.request_id = id;
    let updated = serde_json::to_vec(&claim)?;
    if !store
        .compare_exchange_secret_bytes_durable(&key, Some(current.as_slice()), &updated)
        .await?
    {
        ensure!(
            store
                .read_secret_bytes_durable(&key)
                .await?
                .is_some_and(|v| v.as_slice() == updated),
            "claim changed while renewing its reservation"
        );
    }
    Ok(())
}

pub(crate) async fn sign_leaf(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    settings: &str,
    previous: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<String> {
    let settings: ReservationSettings = serde_json::from_str(settings)?;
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
        settings.group == group && current.governance_generation == settings.governance_generation,
        "committer settings differ from the current group"
    );
    let replaced_leaf: Option<arkret_wire::MlsReplacedLeaf> = if previous.trim().is_empty() {
        None
    } else {
        Some(serde_json::from_str(previous)?)
    };
    let local = local(account)?;
    let key = slot(
        "signed-leaf",
        &(
            &revision.commit_id,
            &target,
            &settings.committer,
            &replaced_leaf,
        ),
    )?;
    if let Some(saved) = read::<MlsLeafAllocation>(&local, &key)? {
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let now = crate::clock::now_utc();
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
        committer: settings.committer,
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
    save(&local, &key, &grant).await?;
    Ok(serde_json::to_string_pretty(&grant)?)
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
        grant.committer == participant(http, scope).await?.0,
        "grant names another committer"
    );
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

pub(crate) fn load_join(
    scope: &ActiveDeviceSeedScope,
    event: &Event,
) -> anyhow::Result<Option<PrivateClaim>> {
    read(&local(scope)?, &slot("join", event)?)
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

#[derive(Serialize, Deserialize)]
enum PreparedOriginal {
    Idle,
    Awaiting,
    Ready(Box<Event>),
}

pub async fn prepare_original(scope: &ActiveDeviceSeedScope, realm: &str) -> anyhow::Result<()> {
    let realm = arkret_wire::RealmId::new(realm)?;
    let store = default_secure_key_store("inkson");
    let key = local(scope)?.secret_key(&slot("prepare-original", &realm)?);
    let saved = store.read_secret_bytes_durable(&key).await?;
    if let Some(bytes) = &saved {
        match serde_json::from_slice::<PreparedOriginal>(bytes.as_slice())? {
            PreparedOriginal::Ready(_) => {
                anyhow::bail!("a signed membership original is already ready")
            }
            PreparedOriginal::Awaiting => return Ok(()),
            PreparedOriginal::Idle => {}
        }
    }
    ensure!(
        store
            .compare_exchange_secret_bytes_durable(
                &key,
                saved.as_ref().map(|v| v.as_slice()),
                &serde_json::to_vec(&PreparedOriginal::Awaiting)?
            )
            .await?,
        "another membership preparation is in progress"
    );
    Ok(())
}

pub async fn end_preparation(
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    original: &str,
) -> anyhow::Result<()> {
    let realm = arkret_wire::RealmId::new(realm)?;
    let store = default_secure_key_store("inkson");
    let key = local(scope)?.secret_key(&slot("prepare-original", &realm)?);
    let Some(old) = store.read_secret_bytes_durable(&key).await? else {
        return Ok(());
    };
    match serde_json::from_slice::<PreparedOriginal>(old.as_slice())? {
        PreparedOriginal::Idle => return Ok(()),
        PreparedOriginal::Awaiting => {
            ensure!(original.trim().is_empty(), "no signed original is ready")
        }
        PreparedOriginal::Ready(saved) => {
            let supplied: Event = serde_json::from_str(original)?;
            ensure!(
                supplied == *saved,
                "the exported original differs from the pending preparation"
            );
        }
    }
    ensure!(
        store
            .compare_exchange_secret_bytes_durable(
                &key,
                Some(old.as_slice()),
                &serde_json::to_vec(&PreparedOriginal::Idle)?
            )
            .await?,
        "membership preparation changed"
    );
    Ok(())
}

pub async fn capture_prepared_original(
    event: &Event,
    account: &arkret_sdk::AccountId,
) -> anyhow::Result<bool> {
    let join = matches!(
        event.kind,
        arkret_sdk::EventKind::InviteAccept | arkret_sdk::EventKind::RealmInviteLinkAccept
    ) || (event.kind == arkret_sdk::EventKind::MemberState
        && event
            .payload
            .get("membership")
            .and_then(serde_json::Value::as_str)
            == Some("join"));
    if !join {
        return Ok(false);
    }
    let Some(scope) = crate::secure_key_store::active_device_seed_scope() else {
        return Ok(false);
    };
    ensure!(
        scope.authority == *account,
        "active account changed before membership preparation"
    );
    let key = local(&scope)?.secret_key(&slot("prepare-original", &event.require_realm_id()?)?);
    let store = default_secure_key_store("inkson");
    let Some(value) = store.read_secret_bytes_durable(&key).await? else {
        return Ok(false);
    };
    match serde_json::from_slice::<PreparedOriginal>(value.as_slice())? {
        PreparedOriginal::Idle => return Ok(false),
        PreparedOriginal::Ready(saved) => ensure!(
            saved.as_ref() == event,
            "another signed membership original awaits private handoff"
        ),
        PreparedOriginal::Awaiting => {
            let bytes = serde_json::to_vec(&PreparedOriginal::Ready(Box::new(event.clone())))?;
            ensure!(
                store
                    .compare_exchange_secret_bytes_durable(&key, Some(value.as_slice()), &bytes)
                    .await?,
                "a different preparation is in progress"
            );
        }
    }
    Ok(true)
}

pub fn export_original(scope: &ActiveDeviceSeedScope, realm: &str) -> anyhow::Result<String> {
    let realm = arkret_wire::RealmId::new(realm)?;
    let key = slot("prepare-original", &realm)?;
    let Some(PreparedOriginal::Ready(event)) = read(&local(scope)?, &key)? else {
        anyhow::bail!("no signed membership original is ready")
    };
    Ok(serde_json::to_string_pretty(&event)?)
}

async fn complete_original(scope: &ActiveDeviceSeedScope, event: &Event) -> anyhow::Result<()> {
    let key = local(scope)?.secret_key(&slot("prepare-original", &event.require_realm_id()?)?);
    let old = serde_json::to_vec(&PreparedOriginal::Ready(Box::new(event.clone())))?;
    default_secure_key_store("inkson")
        .compare_exchange_secret_bytes_durable(
            &key,
            Some(&old),
            &serde_json::to_vec(&PreparedOriginal::Idle)?,
        )
        .await?;
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::secure_key_store::{
        DefaultSecureKeyStoreTestGuard, DeviceSeedScopeTestGuard, MemorySecureKeyStore,
    };

    #[test]
    fn reservation_export_requires_the_covered_commit_at_the_installed_epoch() {
        let event =
            |seed| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32]);
        let mut group = arkret_wire::MlsGroupValue {
            effective_scope: arkret_sdk::ScopeRef::Realm {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
                )
                .unwrap(),
            },
            genesis_event_ref: event(1),
            cipher_suite: arkret_wire::NonEmptyString::new(
                "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            )
            .unwrap(),
            current_mls_commit_event_ref: event(1),
            epoch: 0,
            current_key_access_revision: 1,
            covered_key_access_revision: 1,
            public_tree_ref: arkret_sdk::BlobRef::new(format!(
                "ak:blob:sha256:{}",
                "33".repeat(32)
            ))
            .unwrap(),
        };
        assert!(reservation_checkpoint_matches(&group, 0, Some(&event(1))));
        // Local Add won while the complete Account cut still shows Genesis.
        assert!(!reservation_checkpoint_matches(&group, 1, Some(&event(2))));
        group.epoch = 1;
        group.current_mls_commit_event_ref = event(2);
        group.current_key_access_revision = 2;
        assert!(!reservation_checkpoint_matches(&group, 1, Some(&event(2))));
        group.covered_key_access_revision = 2;
        assert!(!reservation_checkpoint_matches(&group, 1, Some(&event(1))));
        assert!(!reservation_checkpoint_matches(&group, 0, Some(&event(2))));
        assert!(!reservation_checkpoint_matches(&group, 1, None));
        assert!(reservation_checkpoint_matches(&group, 1, Some(&event(2))));
    }

    #[test]
    fn alternate_endpoint_must_bind_its_own_device() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let receipt: MlsJoinAdmissionReceipt = serde_json::from_value(
            fixture["post_join_allocation"]["claim"]["mls_join_admission_receipt"].clone(),
        )
        .unwrap();
        let reservation = receipt.reservation;
        let alternate = reservation.target;
        let committer = reservation.committer;
        assert_ne!(alternate, committer);
        assert_eq!(designated_endpoint("", &committer).unwrap(), committer);
        assert_eq!(
            designated_endpoint(&serde_json::to_string(&alternate).unwrap(), &committer).unwrap(),
            alternate
        );
        let mut mismatched = alternate;
        mismatched.verification_method = committer.verification_method.clone();
        assert!(
            designated_endpoint(&serde_json::to_string(&mismatched).unwrap(), &committer).is_err()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepared_membership_and_signed_claim_survive_retries() {
        let _keys = DefaultSecureKeyStoreTestGuard::replace(std::sync::Arc::new(
            MemorySecureKeyStore::new(),
        ));
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let event: Event =
            serde_json::from_value(fixture["reserved_member_event"].clone()).unwrap();
        let producer = event.account_device_producer().unwrap().unwrap();
        let owner = ActiveDeviceSeedScope {
            authority: producer.account_id,
            device_id: producer.device_id,
        };
        {
            let _scope =
                DeviceSeedScopeTestGuard::replace(Some((&owner.authority, &owner.device_id)));
            assert!(
                !capture_prepared_original(&event, &owner.authority)
                    .await
                    .unwrap()
            );
            prepare_original(&owner, event.require_realm_id().unwrap().as_str())
                .await
                .unwrap();
            assert!(
                capture_prepared_original(&event, &owner.authority)
                    .await
                    .unwrap()
            );
            assert!(
                capture_prepared_original(&event, &owner.authority)
                    .await
                    .unwrap()
            );
            let restored: Event = serde_json::from_str(
                &export_original(&owner, event.require_realm_id().unwrap().as_str()).unwrap(),
            )
            .unwrap();
            assert_eq!(
                arkret_sdk::canonical::canonical_sha256(&restored).unwrap(),
                arkret_sdk::canonical::canonical_sha256(&event).unwrap()
            );
            assert!(
                end_preparation(&owner, event.require_realm_id().unwrap().as_str(), "{}")
                    .await
                    .is_err()
            );
            end_preparation(
                &owner,
                event.require_realm_id().unwrap().as_str(),
                &serde_json::to_string(&restored).unwrap(),
            )
            .await
            .unwrap();
            assert!(
                !capture_prepared_original(&event, &owner.authority)
                    .await
                    .unwrap()
            );
        }
        let claim: arkret_sdk::KeyPackagesClaimRequestBody =
            serde_json::from_value(fixture["post_join_allocation"]["claim"].clone()).unwrap();
        let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id,
            ..
        } = &claim.requester_authorization
        else {
            panic!("expected a device")
        };
        let _scope = DeviceSeedScopeTestGuard::replace(Some((
            claim.requester_account_id.as_ref().unwrap(),
            requester_device_id,
        )));
        let first = freeze_claim(claim.clone()).await.unwrap();
        let mut retry = claim;
        retry.expires_at += jiff::SignedDuration::from_secs(1);
        let replay = freeze_claim(retry.clone()).await.unwrap();
        assert_eq!(
            arkret_sdk::canonical::canonical_json_bytes(&first).unwrap(),
            arkret_sdk::canonical::canonical_json_bytes(&replay).unwrap()
        );
        retry.target_membership_commit_id = Some(StreamCommitId::from_digest([9; 32]));
        assert!(freeze_claim(retry).await.is_err());
    }
}
