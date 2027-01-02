//! Account security transport helpers (`G-09` & `0803`):
//! - SessionGrant revocation (`ak.gate.account.session_grant.command.revoke.v1`)
//! - Session-independent durable `account_erasure` intent & recovery slot
//!   (`ak.gate.account.erasure_request.command.{create,recover}.v1` &
//!   `ak.gate.account.erasure_request.resource.get.v1`)

use std::collections::BTreeMap;

use arkret_models_identity::{
    AccountErasureRecoverRequestBody, AccountRequestErasureRequestBody,
    AccountRequestErasureResponseBody, ErasureApplication, ErasureReadGrant,
    ErasureRecoveryPurpose,
};
use arkret_wire::ServiceOperationId;
use arkret_wire::recovery::{Recovery, select};
use ed25519_dalek::{Signer as _, SigningKey};
use garth::account_erasure::{VerifiedErasureStatus, read_account_erasure_status};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secure_key_store::{
    PendingLocalStore, SecureKeyStore, UserLocalStore, account_id_storage_digest,
};

/// Build a validated `SessionRevokeRequestBody` targeting either one
/// `SessionGrantId`, one `DeviceId`, or all sessions.
pub fn build_session_revoke_request(
    target_session_grant_id: Option<arkret_sdk::SessionGrantId>,
    target_device_id: Option<arkret_sdk::DeviceId>,
    all_sessions: bool,
) -> anyhow::Result<arkret_models_kernel::account_lifecycle::SessionRevokeRequestBody> {
    let request = arkret_models_kernel::account_lifecycle::SessionRevokeRequestBody {
        target_session_grant_id,
        target_device_id,
        all_sessions: all_sessions.then_some(true),
        request_id: arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()),
    };
    request.validate_shape()?;
    Ok(request)
}

const ACCOUNT_ERASURE_SLOT_PREFIX: &str = "inkson.account_erasure.v1::";

/// Lifecycle state of the session-independent durable `account_erasure` slot (`0803`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountErasureSlotLifecycle {
    /// Persisted before `create.v1` (`202`) completes; recovered via `recover.v1` on restart.
    PendingCreate,
    /// `202` or `recover.v1` confirmed the immutable `ErasureApplication` and read ticket.
    Active,
    /// `recover.v1` or `get.v1` returned `404 not_found`; polling stops and no second `create.v1`
    /// may ever be auto-issued.
    OutcomeUnconfirmed,
}

/// Session-independent durable `account_erasure` recovery slot (`0803`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableAccountErasureSlot {
    pub request_id: arkret_sdk::RequestId,
    pub account_id: arkret_sdk::AccountId,
    pub gate_base_url: String,
    pub target_service_id: arkret_sdk::DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure_status_ticket: Option<ErasureReadGrant>,
    pub signing_device_id: arkret_sdk::DeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<ErasureApplication>,
    pub lifecycle: AccountErasureSlotLifecycle,
}

/// Outcome of polling or recovering the durable `account_erasure` slot.
#[derive(Clone, Debug, PartialEq)]
pub enum AccountErasurePollOutcome {
    Status {
        slot: DurableAccountErasureSlot,
        status: Box<VerifiedErasureStatus>,
    },
    OutcomeUnconfirmed(DurableAccountErasureSlot),
}

fn erasure_slot_storage_key(account_id: &arkret_sdk::AccountId) -> anyhow::Result<String> {
    let digest = account_id_storage_digest(account_id)?;
    Ok(format!("{ACCOUNT_ERASURE_SLOT_PREFIX}{digest}"))
}

// Recovery racing the first POST could observe a premature 404 and discard
// the only key able to recover a subsequently accepted application.
#[cfg(target_arch = "wasm32")]
async fn reserve_erasure(key: &str) -> anyhow::Result<crate::web_lock::WebLock> {
    crate::web_lock::WebLock::try_acquire(&format!("{key}.operation"))
        .await
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| anyhow::anyhow!("account erasure already in progress"))
}

#[cfg(not(target_arch = "wasm32"))]
async fn reserve_erasure(key: &str) -> anyhow::Result<impl Drop> {
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    static ACTIVE: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    struct Reservation {
        key: String,
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        file: Option<std::fs::File>,
        #[cfg(all(
            test,
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        ))]
        directory: tempfile::TempDir,
    }
    impl Drop for Reservation {
        fn drop(&mut self) {
            ACTIVE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.key);
        }
    }
    #[cfg(all(
        test,
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    let directory = tempfile::tempdir()?;
    anyhow::ensure!(
        ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned()),
        "account erasure already in progress"
    );
    let reservation = Reservation {
        key: key.to_owned(),
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        file: None,
        #[cfg(all(
            test,
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        ))]
        directory,
    };
    // Desktop processes share the platform key store even with distinct
    // state files. Keep the same lock inode across releases and crashes.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let reservation = {
        let mut guard = reservation;
        #[cfg(not(test))]
        let root = crate::state::app_data_dir();
        #[cfg(test)]
        let root = guard.directory.path().to_owned();
        guard.file = Some(lock_erasure_file(&root, key)?);
        guard
    };
    Ok(reservation)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn lock_erasure_file(root: &std::path::Path, key: &str) -> anyhow::Result<std::fs::File> {
    let digest = key
        .strip_prefix(ACCOUNT_ERASURE_SLOT_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("invalid erasure slot key"))?;
    std::fs::create_dir_all(root)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(format!("erasure-{digest}.lock")))?;
    fs2::FileExt::try_lock_exclusive(&file).map_err(|err| {
        if err.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
            anyhow::anyhow!("account erasure already in progress")
        } else {
            err.into()
        }
    })?;
    Ok(file)
}

// Private secure-store representation only. Keep the signing seed out of
// the public slot and its Debug output. Session teardown can
// remove or rotate the live grant binding immediately after acceptance.
#[derive(Serialize, Deserialize, zeroize::ZeroizeOnDrop)]
struct ErasureHolder([u8; 32]);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredErasure {
    slot: DurableAccountErasureSlot,
    #[serde(skip_serializing_if = "Option::is_none")]
    holder: Option<ErasureHolder>,
}

impl StoredErasure {
    fn decode(bytes: &[u8]) -> anyhow::Result<(DurableAccountErasureSlot, Option<SigningKey>)> {
        let Self { slot, holder } = serde_json::from_slice(bytes)?;
        anyhow::ensure!(
            holder.is_none() == (slot.lifecycle == AccountErasureSlotLifecycle::OutcomeUnconfirmed),
            "invalid holder for account erasure lifecycle"
        );
        Ok((slot, holder.map(|key| SigningKey::from_bytes(&key.0))))
    }
}

pub async fn load_account_erasure_slot(
    secure_store: &dyn SecureKeyStore,
    account_id: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<DurableAccountErasureSlot>> {
    let key = erasure_slot_storage_key(account_id)?;
    let Some(bytes) = secure_store.read_secret_bytes_durable(&key).await? else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    let (slot, _) = StoredErasure::decode(&bytes)?;
    anyhow::ensure!(
        &slot.account_id == account_id,
        "durable account erasure slot account mismatch"
    );
    Ok(Some(slot))
}

async fn cas_save_erasure_slot(
    secure_store: &dyn SecureKeyStore,
    account_id: &arkret_sdk::AccountId,
    expected: Option<&[u8]>,
    next: Option<(&DurableAccountErasureSlot, Option<&SigningKey>)>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let key = erasure_slot_storage_key(account_id)?;
    let encoded = match next {
        Some((slot, holder)) => {
            anyhow::ensure!(
                &slot.account_id == account_id,
                "cannot save durable erasure slot under another account"
            );
            anyhow::ensure!(
                holder.is_none()
                    == (slot.lifecycle == AccountErasureSlotLifecycle::OutcomeUnconfirmed),
                "invalid holder for account erasure lifecycle"
            );
            Zeroizing::new(serde_json::to_vec(&StoredErasure {
                slot: slot.clone(),
                holder: holder.map(|key| ErasureHolder(key.to_bytes())),
            })?)
        }
        None => Zeroizing::new(Vec::new()),
    };
    anyhow::ensure!(
        secure_store
            .compare_exchange_secret_bytes_durable(&key, expected, &encoded)
            .await?,
        "concurrent account_erasure durable slot update"
    );
    Ok(encoded)
}

fn load_erasure_grant_holder(
    secure_store: &dyn SecureKeyStore,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    auth_mode: &str,
) -> anyhow::Result<SigningKey> {
    let material = match auth_mode {
        "session_grant" => UserLocalStore::new(account_id.clone(), device_id.clone())?
            .load_grant_binding_seed(secure_store)?,
        "account_handoff" => {
            PendingLocalStore::new(device_id.clone()).load_grant_binding_seed(secure_store)?
        }
        _ => anyhow::bail!("unsupported account erasure authorization mode"),
    }
    .ok_or_else(|| anyhow::anyhow!("missing account erasure grant binding"))?;
    Ok(SigningKey::from_bytes(&material.seed))
}

/// Sign an `ak.account_erasure_recover_proof.v1` request body using the durable
/// original holder key (account-lifecycle §8.1).
pub fn sign_account_erasure_recover_proof(
    signing_key: &SigningKey,
    target_service_id: arkret_sdk::DidCoreId,
    account_id: arkret_sdk::AccountId,
    request_id: arkret_sdk::RequestId,
    issued_at: arkret_canonical::Timestamp,
) -> anyhow::Result<AccountErasureRecoverRequestBody> {
    let holder_public_key =
        arkret_sdk::canonical::base64url_encode(signing_key.verifying_key().to_bytes());
    let mut body = AccountErasureRecoverRequestBody {
        purpose: ErasureRecoveryPurpose::Recover,
        target_service_id,
        account_id,
        request_id,
        issued_at,
        holder_public_key,
        signature: String::new(),
    };
    let sig = signing_key.sign(&body.signing_bytes()?);
    body.signature = arkret_sdk::canonical::base64url_encode(sig.to_bytes());
    Ok(body)
}

fn build_gate_dpop_client(
    gate_base_url: &str,
    signing_key: SigningKey,
    access_token: Option<&str>,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    let url =
        crate::identity::session_refresh::sdk_base_url_from_gate_account_base_url(gate_base_url)?;
    let dpop = match access_token {
        Some(token) => garth::session::dpop::access_token_auth(token, signing_key),
        None => garth::session::dpop::proof_only_auth(signing_key),
    };
    Ok(arkret_sdk::http_client::ClientBuilder::new(url)
        .allow_insecure_localhost()
        .auth(arkret_sdk::http_client::Auth::Dpop(dpop))
        .build()?)
}

fn is_erasure_not_found(
    operation: ServiceOperationId,
    mode: &str,
    request_id: &arkret_sdk::RequestId,
    err: &garth::Error,
) -> bool {
    let garth::Error::Api { status, error, .. } = err else {
        return false;
    };
    let req = BTreeMap::from([(
        "request_id".to_owned(),
        serde_json::Value::String(request_id.to_string()),
    )]);
    *status == 404
        && error.status == *status
        && error.validate().is_ok()
        && error.code() == "not_found"
        && select(operation, mode, *status, error, &req, 0)
            == Some(Recovery::Manual("fail_terminal_no_retry"))
}

// Only an explicit refusal of the first, locally minted request proves that
// there is no earlier accepted intent for this request ID. An HTTP status
// alone (including a proxy error) does not provide that evidence.
fn rejected_before_creation(
    status: u16,
    problem: &arkret_wire::Problem,
    auth_mode: &str,
    request_id: &arkret_sdk::RequestId,
) -> bool {
    if status != problem.status || problem.validate().is_err() {
        return false;
    }
    let reason = match problem.extensions.get("reason_code") {
        None => None,
        Some(serde_json::Value::String(value)) => Some(value.as_str()),
        _ => return false,
    };
    match (status, problem.code(), reason) {
        (401, "unauthenticated", None | Some("reauthentication_required"))
        | (401, "auth_expired", None)
        | (401, "account_state_blocked", Some("account_locked" | "account_deactivated"))
        | (400, "invalid_request", Some("json_invalid"))
        | (409, "duplicate_conflict", None) => true,
        (401, "signature_invalid", Some("proof_invalid")) => auth_mode == "account_handoff",
        (409, "failed_precondition", Some("erasure_request_already_pending")) => {
            let request = BTreeMap::from([(
                "request_id".to_owned(),
                serde_json::Value::String(request_id.to_string()),
            )]);
            select(
                ServiceOperationId::GateAccountErasureRequestCommandCreateV1,
                auth_mode,
                status,
                problem,
                &request,
                0,
            ) == Some(Recovery::Manual("fail_terminal_no_retry"))
        }
        _ => false,
    }
}

/// Save the original holder before sending. A pending create may already
/// have committed. Use poll_or_recover_account_erasure to reconcile it
/// instead of sending another create while the first can still be in flight.
pub async fn initiate_account_erasure(
    secure_store: &dyn SecureKeyStore,
    account_id: &arkret_sdk::AccountId,
    signing_device_id: &arkret_sdk::DeviceId,
    gate_base_url: &str,
    target_service_id: &arkret_sdk::DidCoreId,
    grant_token: &str,
    auth_mode: &str,
    preferred_request_id: Option<arkret_sdk::RequestId>,
) -> anyhow::Result<DurableAccountErasureSlot> {
    let key = erasure_slot_storage_key(account_id)?;
    let _reservation = reserve_erasure(&key).await?;
    let previous = secure_store.read_secret_bytes_durable(&key).await?;
    if let Some(raw) = previous.as_deref().filter(|bytes| !bytes.is_empty()) {
        let (existing, _) = StoredErasure::decode(raw)?;
        anyhow::ensure!(
            &existing.account_id == account_id,
            "durable account erasure slot account mismatch"
        );
        match existing.lifecycle {
            AccountErasureSlotLifecycle::OutcomeUnconfirmed => anyhow::bail!(
                "previous account erasure outcome is unconfirmed; refusing to create a second request_id"
            ),
            AccountErasureSlotLifecycle::PendingCreate => anyhow::bail!(
                "recover the existing account erasure request with its original holder before reauthentication"
            ),
            AccountErasureSlotLifecycle::Active => {
                anyhow::ensure!(
                    existing.application.is_some() && existing.erasure_status_ticket.is_some(),
                    "incomplete active account erasure slot"
                );
                return Ok(existing);
            }
        }
    }
    let signing_key =
        load_erasure_grant_holder(secure_store, account_id, signing_device_id, auth_mode)?;
    let client = build_gate_dpop_client(gate_base_url, signing_key.clone(), Some(grant_token))?;
    // Caller-supplied IDs can identify a previous attempt outside this store.
    let newly_minted = preferred_request_id.is_none();
    let mut slot = DurableAccountErasureSlot {
        request_id: preferred_request_id
            .unwrap_or_else(|| arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms())),
        account_id: account_id.clone(),
        gate_base_url: gate_base_url.to_owned(),
        target_service_id: target_service_id.clone(),
        erasure_status_ticket: None,
        signing_device_id: signing_device_id.clone(),
        application: None,
        lifecycle: AccountErasureSlotLifecycle::PendingCreate,
    };
    let prev_bytes = cas_save_erasure_slot(
        secure_store,
        account_id,
        previous.as_deref(),
        Some((&slot, Some(&signing_key))),
    )
    .await?;
    let request = AccountRequestErasureRequestBody {
        request_id: slot.request_id.clone(),
    };
    match client.request_account_erasure(&request).await {
        Ok(accepted) => {
            anyhow::ensure!(
                accepted.application.account_id == slot.account_id
                    && accepted.application.request_id == slot.request_id,
                "erasure creation returned a different application"
            );
            slot.application = Some(accepted.application);
            slot.erasure_status_ticket = Some(accepted.read_grant);
            slot.lifecycle = AccountErasureSlotLifecycle::Active;
            cas_save_erasure_slot(
                secure_store,
                account_id,
                Some(&prev_bytes),
                Some((&slot, Some(&signing_key))),
            )
            .await?;
            Ok(slot)
        }
        Err(err) => {
            if newly_minted
                && let arkret_sdk::http_client::Error::Api { status, error, .. } = &err
                && rejected_before_creation(*status, error, auth_mode, &slot.request_id)
            {
                cas_save_erasure_slot(secure_store, account_id, Some(&prev_bytes), None).await?;
            }
            Err(err.into())
        }
    }
}

/// Recover (when the `202` response or transient grant was lost across
/// disconnect/restart) and poll `ak.gate.account.erasure_request.resource.get.v1`
/// using ONLY the durable slot and durable original holder key (account-lifecycle §8.1).
///
/// - Verifies the entire cut using caller-retained authenticated service histories.
/// - Refreshes an expired read ticket at most once per poll via `recover.v1`.
/// - Transitions the durable slot to `OutcomeUnconfirmed` and stops immediately if `recover.v1` or
///   `get.v1` returns `404 not_found` (never reissuing `create.v1`).
pub async fn poll_or_recover_account_erasure(
    secure_store: &dyn SecureKeyStore,
    account_id: &arkret_sdk::AccountId,
    histories: &BTreeMap<
        arkret_sdk::DidCoreId,
        arkret_models_identity::AuthenticatedServiceResolution,
    >,
) -> anyhow::Result<AccountErasurePollOutcome> {
    let key = erasure_slot_storage_key(account_id)?;
    let _reservation = reserve_erasure(&key).await?;
    let raw = secure_store
        .read_secret_bytes_durable(&key)
        .await?
        .filter(|b| !b.is_empty())
        .ok_or_else(|| anyhow::anyhow!("no durable account erasure slot for account"))?;
    let (mut slot, saved_holder) = StoredErasure::decode(&raw)?;
    anyhow::ensure!(
        &slot.account_id == account_id,
        "durable erasure slot account mismatch"
    );
    if slot.lifecycle == AccountErasureSlotLifecycle::OutcomeUnconfirmed {
        return Ok(AccountErasurePollOutcome::OutcomeUnconfirmed(slot));
    }

    let signing_key =
        saved_holder.ok_or_else(|| anyhow::anyhow!("missing original erasure holder"))?;
    let client = build_gate_dpop_client(&slot.gate_base_url, signing_key.clone(), None)?;
    let mut current_raw = Zeroizing::new(raw.to_vec());

    let mut recovered_once = slot.erasure_status_ticket.is_none() || slot.application.is_none();
    if recovered_once {
        let proof = sign_account_erasure_recover_proof(
            &signing_key,
            slot.target_service_id.clone(),
            slot.account_id.clone(),
            slot.request_id.clone(),
            crate::clock::now_utc_canonical(),
        )?;
        let recovered = match client
            .recover_account_erasure(&proof)
            .await
            .map_err(garth::Error::from)
        {
            Ok(recovered) => recovered,
            Err(err)
                if is_erasure_not_found(
                    ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
                    "none",
                    &slot.request_id,
                    &err,
                ) =>
            {
                slot.lifecycle = AccountErasureSlotLifecycle::OutcomeUnconfirmed;
                slot.erasure_status_ticket = None;
                cas_save_erasure_slot(
                    secure_store,
                    account_id,
                    Some(&current_raw),
                    Some((&slot, None)),
                )
                .await?;
                return Ok(AccountErasurePollOutcome::OutcomeUnconfirmed(slot));
            }
            Err(err) => return Err(err.into()),
        };
        anyhow::ensure!(
            recovered.application.account_id == slot.account_id
                && recovered.application.request_id == slot.request_id
                && slot
                    .application
                    .as_ref()
                    .is_none_or(|saved| saved == &recovered.application),
            "erasure recovery changed the original application"
        );
        slot.application = Some(recovered.application.clone());
        slot.erasure_status_ticket = Some(recovered.read_grant.clone());
        slot.lifecycle = AccountErasureSlotLifecycle::Active;
        current_raw = cas_save_erasure_slot(
            secure_store,
            account_id,
            Some(&current_raw),
            Some((&slot, Some(&signing_key))),
        )
        .await?;
    }

    let mut accepted = AccountRequestErasureResponseBody {
        application: slot
            .application
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing persisted erasure application"))?,
        read_grant: slot
            .erasure_status_ticket
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing persisted erasure status ticket"))?,
    };
    anyhow::ensure!(
        accepted.application.account_id == slot.account_id
            && accepted.application.request_id == slot.request_id,
        "erasure slot application mismatch"
    );
    let result = read_account_erasure_status(
        &client,
        &slot.target_service_id,
        &mut accepted,
        histories,
        |original| {
            let signed = if recovered_once {
                Err(arkret_sdk::http_client::Error::Protocol(
                    "erasure recovery already attempted".into(),
                ))
            } else {
                recovered_once = true;
                sign_account_erasure_recover_proof(
                    &signing_key,
                    slot.target_service_id.clone(),
                    original.account_id,
                    original.request_id,
                    crate::clock::now_utc_canonical(),
                )
                .map_err(|e| arkret_sdk::http_client::Error::Protocol(e.to_string()))
            };
            std::future::ready(signed)
        },
    )
    .await;
    if slot.erasure_status_ticket.as_ref() != Some(&accepted.read_grant) {
        slot.erasure_status_ticket = Some(accepted.read_grant);
        current_raw = cas_save_erasure_slot(
            secure_store,
            account_id,
            Some(&current_raw),
            Some((&slot, Some(&signing_key))),
        )
        .await?;
    }
    match result {
        Ok(status) => Ok(AccountErasurePollOutcome::Status {
            slot,
            status: Box::new(status),
        }),
        Err(err) => {
            let unconfirmed = is_erasure_not_found(
                ServiceOperationId::GateAccountErasureRequestResourceGetV1,
                "erasure_status_grant",
                &slot.request_id,
                &err,
            ) || (recovered_once
                && is_erasure_not_found(
                    ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
                    "none",
                    &slot.request_id,
                    &err,
                ));
            if unconfirmed {
                slot.lifecycle = AccountErasureSlotLifecycle::OutcomeUnconfirmed;
                slot.erasure_status_ticket = None;
                cas_save_erasure_slot(
                    secure_store,
                    account_id,
                    Some(&current_raw),
                    Some((&slot, None)),
                )
                .await?;
                return Ok(AccountErasurePollOutcome::OutcomeUnconfirmed(slot));
            }
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_revoke_rejects_conflicting_targets_and_accepts_single_target() {
        let device =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        assert!(build_session_revoke_request(None, Some(device.clone()), false).is_ok());
        assert!(build_session_revoke_request(None, None, true).is_ok());
        assert!(build_session_revoke_request(None, Some(device), true).is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn read_raw_http_request(
        socket: &mut tokio::net::TcpStream,
    ) -> (String, String, Vec<u8>) {
        use tokio::io::AsyncReadExt as _;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF reading request headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF reading request body");
            buf.extend_from_slice(&chunk[..n]);
        }
        let mut lines = headers_str.lines();
        let request_line = lines.next().unwrap_or_default().to_owned();
        (
            request_line,
            headers_str,
            buf[header_end..header_end + content_len].to_vec(),
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn erasure_create_disconnect_restart_recovers_ticket_and_refreshes_expired_once() {
        for mode in ["session_grant", "account_handoff"] {
            check_erasure_holder(mode, false).await;
            check_erasure_holder(mode, true).await;
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn check_erasure_holder(mode: &str, wrong_account: bool) {
        use ed25519_dalek::Verifier as _;
        use tokio::io::AsyncWriteExt as _;

        let secure = garth::MemorySecureKeyStore::new();
        let account_id = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        );
        let device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        let target_service_id = arkret_sdk::DidCoreId::new("ak:did_core:web:auth.example").unwrap();
        let user = UserLocalStore::new(account_id.clone(), device_id.clone()).unwrap();
        user.save_signing_seed(&secure, &[32u8; 32]).unwrap();

        // An identity signing key alone must never authorize a new erasure.
        assert!(
            initiate_account_erasure(
                &secure,
                &account_id,
                &device_id,
                "http://localhost/_arkret/gate/account",
                &target_service_id,
                "token",
                mode,
                None
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("missing account erasure grant binding")
        );
        assert!(
            load_account_erasure_slot(&secure, &account_id)
                .await
                .unwrap()
                .is_none()
        );

        let session_seed = [33u8; 32];
        user.save_grant_binding_seed_b64url_durable(
            &secure,
            &arkret_sdk::canonical::base64url_encode(session_seed),
        )
        .await
        .unwrap();
        let pending = PendingLocalStore::new(device_id.clone());
        let handoff_seed = pending
            .ensure_grant_binding_seed_durable(&secure)
            .await
            .unwrap();
        let expected_vk = SigningKey::from_bytes(if mode == "session_grant" {
            &session_seed
        } else {
            &handoff_seed.seed
        })
        .verifying_key();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_base_url = format!(
            "http://{}/_arkret/gate/account",
            listener.local_addr().unwrap()
        );
        let fixed_req_id: arkret_sdk::RequestId = "ak:request:0196419b-0000-7000-8000-0000000000aa"
            .parse()
            .unwrap();
        let req_id_for_server = fixed_req_id.clone();
        let acct_for_server = account_id.clone();

        let server = tokio::spawn(async move {
            // 1. create.v1 arrives with transient grant, then server drops socket (disconnect!).
            let (mut sock1, _) = listener.accept().await.unwrap();
            let (line1, headers1, body1) = read_raw_http_request(&mut sock1).await;
            assert!(line1.starts_with("POST /_arkret/gate/account/erasure-requests "));
            assert!(headers1.contains("authorization: DPoP transient-grant-token"));
            let jwt = headers1
                .lines()
                .find_map(|line| line.strip_prefix("dpop: "))
                .unwrap();
            let (signed, signature) = jwt.rsplit_once('.').unwrap();
            let signature = arkret_sdk::canonical::base64url_decode(signature).unwrap();
            expected_vk
                .verify(
                    signed.as_bytes(),
                    &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
                )
                .unwrap();
            let create_req: AccountRequestErasureRequestBody =
                serde_json::from_slice(&body1).unwrap();
            assert_eq!(create_req.request_id, req_id_for_server);
            if wrong_account {
                let other = arkret_sdk::AccountId::new(
                    arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
                    arkret_sdk::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
                );
                let body = serde_json::json!({
                    "application": {
                        "account_id": other, "request_id": req_id_for_server,
                        "recorded_at": "2026-01-01T00:00:00.000Z",
                        "retention_expires_at": "2029-01-30T00:00:00.000Z"
                    },
                    "read_grant": {
                        "erasure_status_token": "X".repeat(43),
                        "expires_at": "2028-01-01T00:05:00.000Z"
                    }
                })
                .to_string();
                sock1.write_all(format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
            drop(sock1);

            let application = serde_json::json!({
                "account_id": acct_for_server,
                "request_id": req_id_for_server,
                "recorded_at": "2026-01-01T00:00:00.000Z",
                "retention_expires_at": "2029-01-30T00:00:00.000Z"
            });

            // 2. Client restarts WITHOUT transient grant -> calls recover.v1 signed by durable
            //    original grant holder.
            let (mut sock2, _) = listener.accept().await.unwrap();
            let (line2, headers2, body2) = read_raw_http_request(&mut sock2).await;
            assert!(line2.starts_with("POST /_arkret/gate/account/erasure-requests/recover "));
            assert!(!headers2.to_ascii_lowercase().contains("authorization:"));
            let recover_req: AccountErasureRecoverRequestBody =
                serde_json::from_slice(&body2).unwrap();
            assert_eq!(recover_req.request_id, req_id_for_server);
            assert_eq!(
                recover_req.holder_public_key,
                arkret_sdk::canonical::base64url_encode(expected_vk.to_bytes())
            );
            let sig_bytes =
                arkret_sdk::canonical::base64url_decode(&recover_req.signature).unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
            expected_vk
                .verify(&recover_req.signing_bytes().unwrap(), &sig)
                .unwrap();

            let ticket_1 = "T".repeat(43);
            let resp2 = serde_json::json!({
                "application": application,
                "read_grant": {
                    "erasure_status_token": ticket_1,
                    "expires_at": "2028-01-01T00:05:00.000Z"
                }
            })
            .to_string();
            sock2
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp2}",
                        resp2.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            // 3. Client polls get.v1 with recovered ticket_1.
            let (mut sock3, _) = listener.accept().await.unwrap();
            let (line3, headers3, _) = read_raw_http_request(&mut sock3).await;
            assert!(line3.starts_with(&format!(
                "GET /_arkret/gate/account/erasure-requests/{req_id_for_server} "
            )));
            assert!(headers3.contains(&format!("authorization: DPoP {}", "T".repeat(43))));
            let resp3 = serde_json::json!({
                "application": application,
                "erasure_state": "accepted",
                "peers": [],
                "total_receipt_count": 0,
                "receipts_digest": arkret_canonical::canonical_sha256(&serde_json::json!([])).unwrap(),
                "receipts": [],
                "has_more": false
            })
            .to_string();
            sock3
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp3}",
                        resp3.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            // 4. Next poll: ticket_1 expired -> 401 erasure_status_token_expired -> 1x recover.v1
            //    -> get.v1.
            let (mut sock4, _) = listener.accept().await.unwrap();
            let _ = read_raw_http_request(&mut sock4).await;
            let expired = arkret_wire::Problem::from_code("auth_expired", "ticket expired")
                .with_extension("reason_code", "erasure_status_token_expired".into())
                .to_string();
            let expired_json = serde_json::to_string(
                &arkret_wire::Problem::from_code("auth_expired", "ticket expired")
                    .with_extension("reason_code", "erasure_status_token_expired".into()),
            )
            .unwrap();
            let _ = expired;
            sock4
                .write_all(
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{expired_json}",
                        expired_json.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let (mut sock5, _) = listener.accept().await.unwrap();
            let (line5, ..) = read_raw_http_request(&mut sock5).await;
            assert!(line5.starts_with("POST /_arkret/gate/account/erasure-requests/recover "));
            let resp5 = serde_json::json!({
                "application": application,
                "read_grant": {
                    "erasure_status_token": "U".repeat(43),
                    "expires_at": "2028-06-01T00:05:00.000Z"
                }
            })
            .to_string();
            sock5
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp5}",
                        resp5.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let (mut sock6, _) = listener.accept().await.unwrap();
            let (_, headers6, _) = read_raw_http_request(&mut sock6).await;
            assert!(headers6.contains(&format!("authorization: DPoP {}", "U".repeat(43))));
            let resp6 = serde_json::json!({
                "application": application,
                "erasure_state": "erasure_pending",
                "peers": [],
                "total_receipt_count": 0,
                "receipts_digest": arkret_canonical::canonical_sha256(&serde_json::json!([])).unwrap(),
                "receipts": [],
                "has_more": false
            })
            .to_string();
            sock6
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp6}",
                        resp6.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });

        // Step 1: create.v1 fails mid-flight after persisting PendingCreate slot.
        let create_err = initiate_account_erasure(
            &secure,
            &account_id,
            &device_id,
            &gate_base_url,
            &target_service_id,
            "transient-grant-token",
            mode,
            Some(fixed_req_id.clone()),
        )
        .await;
        let error = create_err.unwrap_err();
        if wrong_account {
            assert!(
                error.to_string().contains("different application"),
                "{error}"
            );
        }

        let persisted = load_account_erasure_slot(&secure, &account_id)
            .await
            .unwrap()
            .expect("PendingCreate slot persisted before create.v1");
        assert_eq!(persisted.request_id, fixed_req_id);
        assert_eq!(
            persisted.lifecycle,
            AccountErasureSlotLifecycle::PendingCreate
        );
        assert!(persisted.erasure_status_ticket.is_none());

        // A fresh authentication challenge on a new POST cannot tell us
        // whether the first one committed. Reconcile without a second POST.
        let retry = initiate_account_erasure(
            &secure,
            &account_id,
            &device_id,
            &gate_base_url,
            &target_service_id,
            "same-holder-token",
            mode,
            None,
        )
        .await
        .unwrap_err();
        assert!(retry.to_string().contains("recover the existing"));
        assert_eq!(
            load_account_erasure_slot(&secure, &account_id)
                .await
                .unwrap(),
            Some(persisted)
        );

        // A replacement session must not take over an uncertain request.
        if mode == "session_grant" {
            user.save_grant_binding_seed_b64url_durable(
                &secure,
                &arkret_sdk::canonical::base64url_encode([34u8; 32]),
            )
            .await
            .unwrap();
            let retry = initiate_account_erasure(
                &secure,
                &account_id,
                &device_id,
                &gate_base_url,
                &target_service_id,
                "new-token",
                mode,
                None,
            )
            .await
            .unwrap_err();
            assert!(retry.to_string().contains("original holder"));
            user.delete_grant_binding_seed_durable(&secure)
                .await
                .unwrap();
        }

        // Step 2: Simulate client restart WITHOUT transient grant; recover.v1 -> get.v1 succeeds!
        let first_poll = poll_or_recover_account_erasure(&secure, &account_id, &BTreeMap::new())
            .await
            .unwrap();
        let AccountErasurePollOutcome::Status { slot, status } = first_poll else {
            panic!("expected recovered status");
        };
        assert_eq!(slot.lifecycle, AccountErasureSlotLifecycle::Active);
        assert_eq!(
            slot.erasure_status_ticket
                .as_ref()
                .unwrap()
                .erasure_status_token,
            "T".repeat(43)
        );
        assert_eq!(status.status().application.request_id, fixed_req_id);

        // Step 3: Expired ticket refreshes once via recover.v1 and persists new ticket.
        let second_poll = poll_or_recover_account_erasure(&secure, &account_id, &BTreeMap::new())
            .await
            .unwrap();
        let AccountErasurePollOutcome::Status { slot: renewed, .. } = second_poll else {
            panic!("expected renewed status");
        };
        assert_eq!(
            renewed
                .erasure_status_ticket
                .as_ref()
                .unwrap()
                .erasure_status_token,
            "U".repeat(43)
        );
        server.await.unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn erasure_lock_excludes_another_process() {
        const CHILD: &str = "INKSON_TEST_ERASURE_LOCK_DIR";
        let key = format!("{ACCOUNT_ERASURE_SLOT_PREFIX}test");
        if let Some(root) = std::env::var_os(CHILD) {
            let err = lock_erasure_file(std::path::Path::new(&root), &key).unwrap_err();
            assert!(err.to_string().contains("already in progress"));
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let lock = lock_erasure_file(root.path(), &key).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("erasure_lock_excludes_another_process")
            .env(CHILD, root.path())
            .output()
            .unwrap();
        assert!(child.status.success());
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        drop(lock);
        lock_erasure_file(root.path(), &key).unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn erasure_refusals_only_clear_fresh_unambiguous_creates() {
        use tokio::io::AsyncWriteExt as _;
        let secure = garth::MemorySecureKeyStore::new();
        let account = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:claire.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        );
        let device =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000003").unwrap();
        let service = arkret_sdk::DidCoreId::new("ak:did_core:web:auth.example").unwrap();
        let user = UserLocalStore::new(account.clone(), device.clone()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = format!(
            "http://{}/_arkret/gate/account",
            listener.local_addr().unwrap()
        );
        let key = erasure_slot_storage_key(&account).unwrap();
        let held = reserve_erasure(&key).await.unwrap();
        assert!(
            poll_or_recover_account_erasure(&secure, &account, &BTreeMap::new())
                .await
                .unwrap_err()
                .to_string()
                .contains("already in progress")
        );
        drop(held);
        for (i, code) in [
            "reauthentication_required",
            "auth_expired",
            "account_deactivated",
            "unauthenticated",
            "erasure_request_already_pending",
            "reauthentication_required",
        ]
        .into_iter()
        .enumerate()
        {
            user.save_grant_binding_seed_b64url_durable(
                &secure,
                &arkret_sdk::canonical::base64url_encode([i as u8 + 1; 32]),
            )
            .await
            .unwrap();
            let supplied =
                (i == 5).then(|| arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()));
            let server = async {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (line, ..) = read_raw_http_request(&mut sock).await;
                assert!(line.starts_with("POST /_arkret/gate/account/erasure-requests "));
                let mut problem = arkret_wire::Problem::from_code(code, "refused");
                if code == "erasure_request_already_pending" {
                    problem = arkret_wire::Problem::from_code("failed_precondition", "pending");
                    problem
                        .extensions
                        .insert("reason_code".into(), serde_json::json!(code));
                }
                let body = serde_json::to_string(&problem).unwrap();
                sock.write_all(format!("HTTP/1.1 {} Refused\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",problem.status,body.len()).as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::join!(
                initiate_account_erasure(
                    &secure,
                    &account,
                    &device,
                    &gate,
                    &service,
                    "token",
                    "session_grant",
                    supplied.clone()
                ),
                server
            );
            assert!(result.is_err());
            let stored = load_account_erasure_slot(&secure, &account).await.unwrap();
            assert_eq!(stored.map(|slot| slot.request_id), supplied, "{code}");
        }
        let id = arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms());
        for (status, code) in [
            (401, "account_erased"),
            (404, "not_found"),
            (409, "failed_precondition"),
            (401, "internal_error"),
            (500, "internal_error"),
        ] {
            assert!(!rejected_before_creation(
                status,
                &arkret_wire::Problem::from_code(code, "unconfirmed"),
                "session_grant",
                &id
            ));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn erasure_404_transitions_slot_to_outcome_unconfirmed_and_stops_without_recreating() {
        use tokio::io::AsyncWriteExt as _;

        let secure = garth::MemorySecureKeyStore::new();
        let account_id = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        );
        let device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        let target_service_id = arkret_sdk::DidCoreId::new("ak:did_core:web:auth.example").unwrap();
        let user = UserLocalStore::new(account_id.clone(), device_id.clone()).unwrap();
        user.save_signing_seed(&secure, &[44u8; 32]).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_base_url = format!(
            "http://{}/_arkret/gate/account",
            listener.local_addr().unwrap()
        );
        let fixed_req_id: arkret_sdk::RequestId = "ak:request:0196419b-0000-7000-8000-0000000000bb"
            .parse()
            .unwrap();

        // Seed a PendingCreate slot as if create.v1 timed out before server commit.
        let initial = DurableAccountErasureSlot {
            request_id: fixed_req_id.clone(),
            account_id: account_id.clone(),
            gate_base_url: gate_base_url.clone(),
            target_service_id: target_service_id.clone(),
            erasure_status_ticket: None,
            signing_device_id: device_id.clone(),
            application: None,
            lifecycle: AccountErasureSlotLifecycle::PendingCreate,
        };
        assert!(StoredErasure::decode(&serde_json::to_vec(&initial).unwrap()).is_err());
        let mut malformed = arkret_wire::Problem::from_code("not_found", "not found");
        malformed.status = 500;
        assert!(!is_erasure_not_found(
            ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
            "none",
            &initial.request_id,
            &garth::Error::Api {
                status: 404,
                error: Box::new(malformed),
                retry_after: None
            }
        ));
        let mut missing = StoredErasure {
            slot: initial.clone(),
            holder: None,
        };
        for lifecycle in [
            AccountErasureSlotLifecycle::PendingCreate,
            AccountErasureSlotLifecycle::Active,
        ] {
            missing.slot.lifecycle = lifecycle;
            assert!(StoredErasure::decode(&serde_json::to_vec(&missing).unwrap()).is_err());
        }
        cas_save_erasure_slot(
            &secure,
            &account_id,
            None,
            Some((&initial, Some(&SigningKey::from_bytes(&[45; 32])))),
        )
        .await
        .unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (line, ..) = read_raw_http_request(&mut sock).await;
            assert!(line.starts_with("POST /_arkret/gate/account/erasure-requests/recover "));
            let not_found =
                serde_json::to_string(&arkret_wire::Problem::from_code("not_found", "not found"))
                    .unwrap();
            sock.write_all(
                format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{not_found}",
                    not_found.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let outcome = poll_or_recover_account_erasure(&secure, &account_id, &BTreeMap::new())
            .await
            .unwrap();
        server.await.unwrap();
        let AccountErasurePollOutcome::OutcomeUnconfirmed(slot) = outcome else {
            panic!("expected OutcomeUnconfirmed on 404");
        };
        assert_eq!(slot.request_id, fixed_req_id);
        assert_eq!(
            slot.lifecycle,
            AccountErasureSlotLifecycle::OutcomeUnconfirmed
        );

        let bytes = secure
            .read_secret_bytes_durable(&erasure_slot_storage_key(&account_id).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(
            serde_json::from_slice::<StoredErasure>(&bytes)
                .unwrap()
                .holder
                .is_none()
        );

        // Subsequent polls stop immediately with zero network traffic.
        let stopped = poll_or_recover_account_erasure(&secure, &account_id, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(stopped, AccountErasurePollOutcome::OutcomeUnconfirmed(slot));

        // Attempting to initiate_account_erasure again refuses to mint a new request_id.
        let second_create = initiate_account_erasure(
            &secure,
            &account_id,
            &device_id,
            &gate_base_url,
            &target_service_id,
            "any-grant",
            "session_grant",
            None,
        )
        .await;
        assert!(second_create.is_err());
    }
}
