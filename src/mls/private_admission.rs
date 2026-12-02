//! Account/device-private originals used for ordinary Realm admission.
pub(crate) mod custody;

use anyhow::{Context, ensure};
use arkret_sdk::http_client::Client;
use arkret_wire::{
    ActorId, Base64UrlString, Event, MlsJoinAdmissionReceipt, MlsJoinCommitment,
    MlsJoinReceiptIssueRequestBody as Request, MlsJoinReceiptIssueResponseBody as Response,
    MlsJoinReservation, MlsJoinSigner, MlsLeafAllocation, MlsWelcomeRecipientEndpoint,
    RealmCommitId,
};
use serde::{Deserialize, Serialize};

use crate::secure_key_store::{ActiveDeviceSeedScope, UserLocalStore, default_secure_key_store};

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
            ClaimAuthority::Join(receipt) => &receipt.commitment.reservation.target,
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
    let id = crate::mls_api_helpers::generate_mls_claim_request_id()?;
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
            endpoint: MlsWelcomeRecipientEndpoint::Device {
                device_id: scope.device_id.clone(),
            },
            authorization_event_ref,
            verification_method: signer.verification_method_for_principal(&did)?,
        },
        signer,
    ))
}

/// The designated committer supplies the accepted group head and its own authorized endpoint.
pub(crate) async fn prepare_settings(
    http: &Client,
    account: &ActiveDeviceSeedScope,
    realm: &str,
    state: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<String> {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm)?,
    };
    let input = super::send_gate::MlsSendGateInput::capture(state, &scope);
    let group = super::send_gate::read_durable_mls_current(&input, &scope)
        .await?
        .context("no verified MLS group")?;
    let head = http
        .committed_event_get(&group.current_mls_commit_event_ref)
        .await?;
    head.validate_shape()?;
    ensure!(
        head.commit().event_ref == group.current_mls_commit_event_ref
            && head.commit().stream_ref
                == arkret_wire::CommitStreamRef::Realm {
                    realm_id: arkret_sdk::RealmId::new(realm)?
                },
        "MLS head differs from the Realm"
    );
    let (committer, _) = participant(http, account).await?;
    Ok(serde_json::to_string_pretty(&ReservationSettings {
        group,
        governance_generation: head.commit().governance_generation,
        successor: committer.clone(),
        committer,
    })?)
}

pub(crate) async fn sign_reservation(
    http: &Client,
    scope: &ActiveDeviceSeedScope,
    realm: &str,
    event_json: &str,
    settings_json: &str,
) -> anyhow::Result<String> {
    let event: Event = serde_json::from_str(event_json)?;
    let settings: ReservationSettings = serde_json::from_str(settings_json)?;
    ensure!(
        event.realm_id.as_str() == realm && settings.group.effective_scope == event.scope_ref,
        "Realm or scope differs"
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
                && saved.base_group_state_ref == settings.group.current_mls_commit_event_ref,
            "an existing reservation for this original has different participants or group state"
        );
        return Ok(serde_json::to_string_pretty(&saved)?);
    }
    let now = crate::clock::now_utc();
    let mut reservation = MlsJoinReservation {
        admission_id: crate::operation::uuid_v7(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: digest.clone(),
        realm_id: event.realm_id.clone(),
        effective_scope: event.scope_ref.clone(),
        mls_group_id: event.scope_ref.canonical_mls_group_id()?,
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
        expires_at: now + chrono::Duration::minutes(5),
        post_join_claim_limit: Some(1),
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

pub(crate) async fn issue(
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
            && reservation.post_join_claim_limit == Some(1)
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
    let id = request_id(&local, &slot("request", &reservation)?).await?;
    let request = Request::Reserve {
        event: event.clone(),
        reservation: reservation.clone(),
        claim_request_id: Base64UrlString::new(id.clone()).map_err(anyhow::Error::msg)?,
    };
    save(&local, &slot("reserve", &reservation)?, &request).await?;
    http.self_mls_issue_join_receipt(&request).await?;
    let mut commitment = MlsJoinCommitment {
        reservation: *reservation,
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
    let response = http
        .self_mls_issue_join_receipt(&Request::Issue {
            event: event.clone(),
            commitment: Box::new(commitment),
        })
        .await?;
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
        .get(&serde_json::to_string(&target.actor_id)?)
        .context("target is not an accepted member")?;
    ensure!(
        settings.group == group && current.generation == settings.governance_generation,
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
        mls_group_id: group.effective_scope.canonical_mls_group_id()?,
        effective_scope: group.effective_scope,
        signature: Some(crate::mls_api_helpers::placeholder_key_operation_signature(
            &target.verification_method,
            &signer,
        )?),
        target,
        committer: settings.committer,
        issued_at: now,
        expires_at: now + chrono::Duration::minutes(5),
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
            .realm_id_opt()
            .is_some_and(|r| r.as_str() == realm),
        "grant names another Realm"
    );
    let lock = super::admission::mls_admission_authoring_lock(realm);
    let _guard = lock.lock().await;
    ensure!(
        grant.committer == participant(http, scope).await?.0,
        "grant names another committer"
    );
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
    revision: &RealmCommitId,
    target: &ActorId,
) -> anyhow::Result<Option<PrivateClaim>> {
    let key = slot("selected-leaf", &(revision, target))?;
    let Some(MlsWelcomeRecipientEndpoint::Device { device_id }) = read(&local(scope)?, &key)?
    else {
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
    revision: &RealmCommitId,
    target: &ActorId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<Option<PrivateClaim>> {
    let endpoint = MlsWelcomeRecipientEndpoint::Device {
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
    let key = slot("signed-claim", &body.claim_request_id)?;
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

pub(crate) async fn prepare_original(
    scope: &ActiveDeviceSeedScope,
    realm: &str,
) -> anyhow::Result<()> {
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

pub(crate) async fn capture_prepared_original(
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
    let key = local(&scope)?.secret_key(&slot("prepare-original", &event.realm_id)?);
    let store = default_secure_key_store("inkson");
    let Some(value) = store.read_secret_bytes_durable(&key).await? else {
        return Ok(false);
    };
    match serde_json::from_slice::<PreparedOriginal>(value.as_slice())? {
        PreparedOriginal::Idle => return Ok(false),
        PreparedOriginal::Ready(_) => {}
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

pub(crate) fn export_original(
    scope: &ActiveDeviceSeedScope,
    realm: &str,
) -> anyhow::Result<String> {
    let realm = arkret_wire::RealmId::new(realm)?;
    let key = slot("prepare-original", &realm)?;
    let Some(PreparedOriginal::Ready(event)) = read(&local(scope)?, &key)? else {
        anyhow::bail!("no signed membership original is ready")
    };
    Ok(serde_json::to_string_pretty(&event)?)
}

async fn complete_original(scope: &ActiveDeviceSeedScope, event: &Event) -> anyhow::Result<()> {
    let key = local(scope)?.secret_key(&slot("prepare-original", &event.realm_id)?);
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
