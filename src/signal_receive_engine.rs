//! Encrypted Signal receive rail (`ak.self.signal.stream.subscribe.v1`).
//!
//! This is the momentary-announcement engine, alongside [`crate::sync_engine`]
//! (account aggregate) and [`crate::realm_events_engine`] (Realm commit
//! streams). It is deliberately the poorest of the three: the rail has no
//! cursor, catch-up, ack or delivery receipt, so this engine persists nothing,
//! and a reconnect only re-establishes live fanout. Anything here that looked
//! like a resume position would be a guarantee the protocol does not make.
//!
//! Admission is entirely [`garth::SignalReceiver`]. The client no longer
//! resolves a sender key of its own: the Station issues the
//! [`arkret_models_collaboration::SignalDeliveryAuthority`] inside the authenticated stream
//! frame, and the receiver binds the envelope to it, verifies the producer
//! proof, and enforces the per-endpoint sequence high-water. This module
//! supplies only the two seams that need host state:
//!
//! * [`MlsSignalDecryptor`] restores the scope's persisted MLS group through the same
//!   [`crate::signal::restore_signal_mls_session`] helper the send path uses, then opens the AEAD
//!   through the SDK, which enforces `aead_profile` equality with the group's negotiated
//!   ciphersuite, epoch equality, the verified endpoint nonce domain, the recomputed AAD and the
//!   per-sender nonce-counter replay window.
//! * [`InksonSignalSink`] routes the admitted plaintext to the product consumers.
//!
//! Product routing then splits four ways: call signalling, message-stream
//! previews and read receipts go to the app-mounted hubs through
//! [`crate::runtime::projection::SignalProductSink`], while presence and typing
//! bodies land in the bounded live projection the chat views read.
//!
//! Local revocation still overrides the Station's authority: a cached public
//! key alone is never current authorization, so a delivery naming a device this
//! client already knows to be revoked is dropped before decryption.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use arkret_canonical::Timestamp;
use arkret_models_collaboration::signal_message_stream::SignalTargetRef;
use arkret_models_collaboration::{SidecarSignalSender, SignalProductAuthority};
use garth::RetrySchedule;
use garth::signal::{
    SignalFrameSource, SignalReceiveOutcome, SignalReceiver, SignalStreamStopReason,
};
use serde_json::Value;

use crate::config::MultiProfileConfig;
use crate::runtime::projection::{AdmittedSignal, SignalProductRouter, SignalProductSink};

/// Most live TTL bodies the chat projection retains at once.
const MAX_LIVE_SIGNAL_BODIES: usize = 512;

/// Runtime inputs consumed by the Signal receive engine. UI frameworks stay in
/// the app adapter that builds these handles.
#[derive(Clone)]
pub struct SignalReceiveEngineContext {
    pub websocket_rail: crate::transport::websocket_rail::WebSocketRail,
    pub token: crate::runtime::input::ValueReader<String>,
    pub state_store: crate::runtime::input::StateStoreHandle,
    pub account: crate::config::ActiveAccountContext,
    /// Active multi-profile snapshot — the engine exits when the active profile
    /// rotates, mirroring the other two engines.
    pub profiles: crate::runtime::input::ValueReader<MultiProfileConfig>,
    pub effect: crate::runtime::effects::EffectHandle,
    pub products: SignalProductRouter,
}

/// [`garth::SignalDecryptor`] backed by the persisted MLS group of the
/// envelope's scope.
///
/// The group is restored per envelope rather than cached: an epoch rotation
/// must take effect on the very next Signal, and a stale cached group would
/// open ciphertext under a key the scope has already left.
///
/// The sender's current authority is the Station-issued delivery authority the
/// receiver already bound to this envelope; this decryptor only re-checks the
/// one fact the Station cannot know, which is whether this client has locally
/// observed the sending device as revoked.
pub struct MlsSignalDecryptor {
    state_store: crate::runtime::input::StateStoreHandle,
    secure_store: std::sync::Arc<dyn crate::secure_key_store::SecureKeyStore + Send + Sync>,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    /// A receiver keeps a seen-counter set per
    /// `(key_ref, epoch, device_id, purpose, aead_profile)`. It is shared
    /// across every envelope this engine opens, and bounded by the SDK.
    replay: Mutex<arkret_sdk::AeadNonceReplayTracker>,
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    observed_gate: std::cell::Cell<&'static str>,
}

impl MlsSignalDecryptor {
    pub fn new(
        state_store: crate::runtime::input::StateStoreHandle,
        authority: arkret_sdk::AccountId,
        device_id: arkret_sdk::DeviceId,
    ) -> Self {
        Self {
            state_store,
            secure_store: crate::secure_key_store::default_secure_key_store("inkson"),
            authority,
            device_id,
            replay: Mutex::new(arkret_sdk::AeadNonceReplayTracker::new()),
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            observed_gate: std::cell::Cell::new("outer_admission"),
        }
    }
}

impl garth::signal::SignalDecryptor for MlsSignalDecryptor {
    async fn decrypt(
        &self,
        envelope: &arkret_wire::SignalEnvelope,
        sender_key: &arkret_wire::StationSigningKey,
    ) -> garth::Result<Vec<u8>> {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.observed_gate.set("sender_revocation");
        if let Some(device_id) = envelope.sender_endpoint.device_id()
            && crate::identity::device_directory::known_device_revoked(
                &envelope.sender_actor_id.to_string(),
                device_id.as_str(),
            )
        {
            return Err(garth::Error::Protocol(
                "Signal sender device is locally known to be revoked".to_owned(),
            ));
        }
        // The MLS exporter only evaluates the group's current epoch, so the
        // shared restore helper's epoch gate drops a Signal naming any other
        // epoch rather than routing around it. No decryption queue, no
        // downgrade, no backfill.
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.observed_gate.set("restore_mls_session");
        let session = self
            .state_store
            .read(|store| {
                crate::signal::restore_signal_mls_session(
                    store,
                    self.secure_store.as_ref(),
                    &envelope.scope_ref,
                    &self.authority,
                    &self.device_id,
                    envelope.encrypted_payload.epoch,
                )
            })
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let group = session.group;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.observed_gate.set("winning_group_state");
        let accepted_group_state_ref = self
            .state_store
            .read(|store| {
                store.mls_group_state_ref_for_scope(
                    &envelope.scope_ref,
                    &group.group_id(),
                    group.epoch(),
                )
            })
            .map_err(garth::Error::Protocol)?;
        if envelope.encrypted_payload.key_ref.group_state_ref != accepted_group_state_ref.as_str() {
            return Err(garth::Error::Protocol(
                "Signal does not bind the accepted winning MLS group state".to_owned(),
            ));
        }
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.observed_gate.set("sender_leaf");
        let mut replay = self.replay.lock().map_err(|error| {
            garth::Error::Protocol(format!("signal replay tracker poisoned: {error}"))
        })?;
        // `SignalReceiver` has already checked this frame's exact Station
        // delivery authority and producer proof. Bind that native authority to
        // the independently verified MLS leaf, then rebuild AAD from the immutable
        // envelope header. The governing Station fresh-gated authority_commit_id
        // for this exact delivery; signal.md forbids replaying governance
        // history locally per frame, so that authenticated value is the
        // accepted head passed into the MLS opener.
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.observed_gate.set("envelope_open");
        let opened = group
            .open_signal_envelope_with_station_key(
                envelope,
                sender_key,
                accepted_group_state_ref.as_str(),
                &envelope.authority_commit_id,
                &mut replay,
            )
            .map_err(|error| garth::Error::Protocol(error.to_string()));
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        match &opened {
            Ok(_) => self.observed_gate.set("plaintext_admission"),
            Err(garth::Error::Protocol(message))
                if message.contains("aead_nonce_counter_replay") =>
            {
                self.observed_gate.set("nonce_replay");
            }
            Err(_) => {}
        }
        opened
    }
}

/// One live TTL body retained under its projection key.
#[derive(Clone, Debug)]
struct LiveSignalBody {
    payload_sequence: u64,
    expires_at: Timestamp,
    body: Value,
    typing: Option<TypingAdmission>,
}

#[derive(Clone, Debug)]
struct TypingAdmission {
    signal: AdmittedSignal,
    recipient: Option<arkret_sdk::AccountId>,
    session_epoch: u64,
}

struct LiveSessionGuard<'a>(&'a InksonSignalSink);

impl Drop for LiveSessionGuard<'_> {
    fn drop(&mut self) {
        self.0.clear_live_presence();
    }
}

/// The bounded in-memory presence / typing projection the chat views read.
///
/// The rail allows loss, duplication and reordering, so the per-key sequence
/// guard is what keeps a reordered older presence from overwriting a newer one.
/// Everything here is memory-only: presence is a TTL projection, not durable
/// state, and it is a host concept with no wire form.
#[derive(Clone, Debug, Default)]
pub struct LiveSignalProjection {
    bodies: BTreeMap<String, LiveSignalBody>,
}

impl LiveSignalProjection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every body at or past its effective expiry. Returns `true` when
    /// the stored set changed.
    pub fn expire(&mut self, now: Timestamp) -> bool {
        let before = self.bodies.len();
        self.bodies.retain(|_, live| live.expires_at > now);
        self.bodies.len() != before
    }

    /// Fold one already-serialized body in under its own projection key.
    /// Returns `true` when the stored set changed and the host projection must
    /// be rewritten.
    pub fn apply(
        &mut self,
        key: String,
        payload_sequence: u64,
        expires_at: Timestamp,
        body: Value,
        now: Timestamp,
    ) -> bool {
        let mut changed = self.expire(now);
        if expires_at <= now {
            return changed;
        }
        if let Some(existing) = self.bodies.get(&key)
            && existing.payload_sequence >= payload_sequence
        {
            return changed;
        }
        self.bodies.insert(
            key,
            LiveSignalBody {
                payload_sequence,
                expires_at,
                body,
                typing: None,
            },
        );
        changed = true;
        while self.bodies.len() > MAX_LIVE_SIGNAL_BODIES {
            let Some(soonest) = self
                .bodies
                .iter()
                .min_by_key(|(_, live)| live.expires_at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.bodies.remove(&soonest);
        }
        changed
    }

    /// Fold one admitted Signal in, deriving its projection key from the
    /// verified sender domain and the typed profile.
    ///
    /// An Agent sender is keyed by the public key it signed with, so a key
    /// rotation would otherwise leave the retired key's body live until its TTL
    /// passed. The newest key is the only active endpoint for that Agent, so
    /// earlier ones are collapsed first.
    pub fn apply_admitted(
        &mut self,
        signal: &AdmittedSignal,
        body: Value,
        now: Timestamp,
    ) -> garth::Result<bool> {
        let key = live_signal_projection_key(signal)?;
        if matches!(
            signal.sender_endpoint(),
            arkret_sdk::SignalSequenceEndpoint::AgentKey { .. }
        ) {
            let prefix = format!("{}|{}|", signal.kind().as_str(), signal.actor_id());
            self.bodies
                .retain(|existing, _| !existing.starts_with(&prefix) || existing == &key);
        }
        Ok(self.apply(key, signal.payload_sequence(), signal.expires_at, body, now))
    }

    /// The retained bodies, in projection-key order.
    pub fn bodies(&self) -> Vec<Value> {
        self.bodies.values().map(|live| live.body.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.bodies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bodies.is_empty()
    }
}

/// The `(kind, actor, sender endpoint, target)` coordinates one live body is
/// stored under. Only the two TTL profiles have a live projection; any other
/// admitted kind is a caller error rather than a silently dropped body.
pub fn live_signal_projection_key(signal: &AdmittedSignal) -> garth::Result<String> {
    let target = match &signal.payload {
        arkret_sdk::SignalPlaintext::Presence(_) => String::new(),
        arkret_sdk::SignalPlaintext::Typing(typing) => format!(
            "{}|{}",
            signal.scope_ref().effective_scope_key()?,
            serde_json::to_string(&typing.target_ref)
                .map_err(|e| garth::Error::Protocol(e.to_string()))?
        ),
        _ => {
            return Err(garth::Error::Protocol(
                "only presence and typing have a live projection key".to_owned(),
            ));
        }
    };
    let endpoint = match signal.sender_endpoint() {
        arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id } => {
            device_id.as_str().to_owned()
        }
        arkret_sdk::SignalSequenceEndpoint::AgentKey { public_key_digest } => {
            public_key_digest.as_str().to_owned()
        }
    };
    Ok(format!(
        "{}|{}|{}|{}",
        signal.kind().as_str(),
        signal.actor_id(),
        endpoint,
        target
    ))
}

/// Routes admitted plaintext to the three product consumers.
pub(crate) struct InksonSignalSink {
    pub(crate) call_account: Option<crate::config::ActiveAccountContext>,
    pub(crate) call_http: Option<arkret_sdk::http_client::Client>,
    pub(crate) state_store: crate::runtime::input::StateStoreHandle,
    pub(crate) products: SignalProductRouter,
    pub(crate) live: Mutex<LiveSignalProjection>,
}

impl InksonSignalSink {
    fn clear_live_presence(&self) {
        if let Ok(mut live) = self.live.lock() {
            live.bodies.clear();
        }
        self.products.live_presence(Vec::new());
    }

    /// One receiver decision.
    ///
    /// Stale and expired outcomes are not failures: the rail allows loss,
    /// duplication and reordering, so the receiver's sequence high-water and
    /// TTL gate discarding an envelope is the ordinary path. Only an admitted
    /// plaintext reaches a product consumer.
    pub(crate) async fn handle(&self, outcome: SignalReceiveOutcome) -> garth::Result<()> {
        let SignalReceiveOutcome::Accepted {
            sent_at,
            domain,
            plaintext,
            effective_expires_at,
            authority_commit_id,

            product_authority,
            call_invitation,
            signer_verification_method,
        } = outcome
        else {
            return Ok(());
        };
        let signal = AdmittedSignal {
            sent_at,
            expires_at: effective_expires_at,
            domain: *domain,
            authority_commit_id,

            product_authority,
            call_invitation,
            signer_verification_method,
            payload: *plaintext,
        };
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let observation_owner = self.state_store.read(|store| store.active_principal_id());
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let observation_epoch = crate::identity::device_directory::session_cache_epoch();
        let target_scope_result = self.strand_target_at_verified_cut(&signal).await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let target_scope_error = target_scope_result.as_ref().err().map(ToString::to_string);
        let target_scope_matches = target_scope_result.unwrap_or(false);
        if !target_scope_matches {
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            self.observe_typing(
                &signal,
                observation_owner,
                observation_epoch,
                false,
                false,
                target_scope_error,
            );
            return Ok(());
        }
        match signal.kind() {
            arkret_sdk::SignalPlaintextKind::CallSignal => {
                if !self.call_ready_for_dispatch(&signal).await? {
                    return Ok(());
                }
                self.dispatch_call_product(&signal).await?;
            }
            arkret_sdk::SignalPlaintextKind::MessageStream => {
                self.products.message_stream(&signal).await;
            }
            arkret_sdk::SignalPlaintextKind::Presence | arkret_sdk::SignalPlaintextKind::Typing => {
                let applied = self.apply_live_body(&signal)?;
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                self.observe_typing(
                    &signal,
                    observation_owner,
                    observation_epoch,
                    true,
                    applied,
                    None,
                );
                #[cfg(not(all(
                    target_arch = "wasm32",
                    feature = "wasm-localstorage-secrets-test"
                )))]
                let _ = applied;
            }
            arkret_sdk::SignalPlaintextKind::ReadReceipt => {
                // Not a live body: presence and typing are TTL projections
                // that must disappear, whereas a read position stays true
                // after the receipt that carried it expires
                // (`read-receipts.md` §1.1).
                //
                // The scope policy travels with it because §2.5 puts the
                // `disabled` / `private` discard on the receiving client:
                // the receipt is inside the ciphertext, so the Station
                // could not have filtered it.
                if let Some(policy) = self.scope_read_receipt_policy(&signal).await {
                    self.products.read_receipt(&signal, &policy);
                }
            }
        }
        Ok(())
    }
}

/// Containment is a separate recipient check after genuine MLS decryption.
/// It grants no action permission; the existing product gates remain in place.
fn product_target(signal: &AdmittedSignal) -> Option<&SignalTargetRef> {
    match &signal.payload {
        arkret_sdk::SignalPlaintext::Typing(value) => Some(&value.target_ref),
        arkret_sdk::SignalPlaintext::MessageStream(value) => Some(value.target_ref()),
        _ => None,
    }
}

pub(crate) fn preview_authorized(signal: &AdmittedSignal, now: Timestamp) -> bool {
    use arkret_policy::signal_authorization as policy;
    if signal.expires_at <= now {
        return false;
    }
    match (signal.product_authority.as_deref(), product_target(signal)) {
        (
            Some(SignalProductAuthority::Realm(material)),
            Some(SignalTargetRef::Strand { strand_id }),
        ) => policy::message_stream_allowed(
            material,
            signal.actor_id(),
            signal.scope_ref(),
            strand_id,
            arkret_policy::signal_authorization::SignalPolicyTimes {
                sent_at: signal.sent_at,
                now,
            },
        ),
        (
            Some(SignalProductAuthority::Sidecar(material)),
            Some(SignalTargetRef::SidecarContext { source_context_ref }),
        ) => {
            material.authority_commit_id == signal.authority_commit_id
                && policy::sidecar_message_stream_allowed(
                    material,
                    signal.scope_ref(),
                    source_context_ref,
                    now,
                )
        }
        _ => false,
    }
}

fn plaintext_strand_target(signal: &AdmittedSignal) -> garth::Result<Option<arkret_sdk::StrandId>> {
    match &signal.payload {
        arkret_sdk::SignalPlaintext::Typing(_) | arkret_sdk::SignalPlaintext::MessageStream(_) => {
            Ok(match product_target(signal) {
                Some(SignalTargetRef::Strand { strand_id }) => Some(strand_id.clone()),
                _ => None,
            })
        }
        arkret_sdk::SignalPlaintext::ReadReceipt(value)
            if value.read_scope.kind == arkret_sdk::ReadScopeKind::Strand =>
        {
            let id = value.read_scope.object_ref.as_ref().ok_or_else(|| {
                garth::Error::Protocol("Strand read receipt lacks a target".to_owned())
            })?;
            arkret_sdk::StrandId::new(id.clone())
                .map(Some)
                .map_err(|_| {
                    garth::Error::Protocol("Strand read receipt has an invalid target".to_owned())
                })
        }
        _ => Ok(None),
    }
}

fn strand_scope_matches(current: &arkret_sdk::Strand, scope: &arkret_sdk::ScopeRef) -> bool {
    match scope {
        arkret_sdk::ScopeRef::Realm { realm_id } => current.realm_id == *realm_id,
        _ => false,
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
static SIGNAL_RECEIVER_EVIDENCE: Mutex<Vec<(String, u64, Value)>> = Mutex::new(Vec::new());

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
fn record_signal_receiver_evidence(principal: String, epoch: u64, value: Value) {
    if let Ok(mut rows) = SIGNAL_RECEIVER_EVIDENCE.lock() {
        rows.push((principal, epoch, value));
        if rows.len() > 128 {
            rows.remove(0);
        }
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub(crate) fn signal_receiver_evidence(principal: &str, clear: bool) -> String {
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let Ok(mut rows) = SIGNAL_RECEIVER_EVIDENCE.lock() else {
        return "[]".to_owned();
    };
    let result: Vec<_> = rows
        .iter()
        .filter(|(owner, at, _)| owner == principal && *at == epoch)
        .map(|(_, _, value)| value.clone())
        .collect();
    if clear {
        rows.retain(|(owner, at, _)| owner != principal || *at != epoch);
    }
    serde_json::to_string(&result).unwrap_or_else(|_| "[]".to_owned())
}

fn call_current_attempt_matches(
    store: &crate::state::LocalStateStore,
    authority: &arkret_sdk::AccountId,
    generation: u64,
) -> bool {
    store.active_authority().as_ref() == Some(authority)
        && store.current_generation() == generation
        && !store.current_reset_required()
}

mod call_exists_at_verified_cut;
mod typing_blocked;

fn typing_body_blocked(
    body: &Value,
    blocklist: &[arkret_models_collaboration::objects::productivity::AccountBlocklistEntry],
) -> bool {
    body.get("kind").and_then(Value::as_str) == Some("ak.typing")
        && body
            .get("actor_id")
            .and_then(|actor| serde_json::from_value::<arkret_sdk::ActorId>(actor.clone()).ok())
            .is_none_or(|actor| crate::account_data::is_blocked(blocklist, &actor.to_string()))
}

/// Serialize the already-admitted SDK profile for product adapters that still
/// consume JSON. Dispatch remains on the typed union; no raw body is retained.
fn decrypted_body_value(signal: &AdmittedSignal) -> garth::Result<Value> {
    let body = match &signal.payload {
        arkret_models_collaboration::signal_plaintext::SignalPlaintext::Presence(payload) => {
            serde_json::to_value(payload)
        }
        arkret_models_collaboration::signal_plaintext::SignalPlaintext::Typing(payload) => {
            serde_json::to_value(payload)
        }
        arkret_models_collaboration::signal_plaintext::SignalPlaintext::ReadReceipt(payload) => {
            serde_json::to_value(payload)
        }
        arkret_models_collaboration::signal_plaintext::SignalPlaintext::CallSignal(payload) => {
            serde_json::to_value(payload)
        }
        arkret_models_collaboration::signal_plaintext::SignalPlaintext::MessageStream(payload) => {
            serde_json::to_value(payload)
        }
    };
    body.map_err(|error| {
        garth::Error::Protocol(format!("serialize admitted Signal plaintext: {error}"))
    })
}

/// The decrypted body plus the envelope-derived fields the chat projections
/// read. `expires_at` is garth's effective expiry — the earlier of the outer
/// `expires_at` and the plaintext `ttl_ms` — so a consumer never has to
/// recombine the two TTLs itself.
///
/// Only for payload profiles whose consumer accepts an open object. A closed
/// `deny_unknown_fields` plaintext (call signalling) must get
/// [`decrypted_body_value`] instead.
fn live_body_value(signal: &AdmittedSignal) -> garth::Result<Value> {
    let Value::Object(mut body) = decrypted_body_value(signal)? else {
        return Err(garth::Error::Protocol(
            "admitted Signal plaintext must serialize as an object".to_owned(),
        ));
    };
    body.insert(
        "actor_id".to_owned(),
        serde_json::to_value(signal.actor_id()).map_err(|error| {
            garth::Error::Protocol(format!("serialize Signal ActorId: {error}"))
        })?,
    );
    match signal.sender_endpoint() {
        arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id } => {
            body.insert(
                "device_id".to_owned(),
                Value::String(device_id.as_str().to_owned()),
            );
        }
        arkret_sdk::SignalSequenceEndpoint::AgentKey { public_key_digest } => {
            body.insert(
                "agent_public_key_digest".to_owned(),
                Value::String(public_key_digest.as_str().to_owned()),
            );
        }
    }
    // The signed sent_at is reserved for policy evaluation. Product
    // expiry uses the receiver-computed minimum of the TTL and envelope.
    body.insert(
        "expires_at".to_owned(),
        Value::String(arkret_sdk::canonical::format_timestamp_canonical(
            signal.expires_at,
        )),
    );
    Ok(Value::Object(body))
}

/// Run the Signal receive rail until the generation is bumped, the active
/// profile rotates, or the session ends.
pub async fn run_signal_receive_engine(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: SignalReceiveEngineContext,
) {
    let start_profile_id = ctx.profiles.get().active_profile_id;
    let decryptor = MlsSignalDecryptor::new(
        ctx.state_store.clone(),
        ctx.account.authority.clone(),
        ctx.account.device_id.clone(),
    );
    let sink = InksonSignalSink {
        call_account: Some(ctx.account.clone()),
        call_http: None,
        state_store: ctx.state_store.clone(),
        products: ctx.products.for_receiver(),
        live: Mutex::new(LiveSignalProjection::new()),
    };
    let _live_session = LiveSessionGuard(&sink);
    let receive = run_signal_receive_loop(
        start_generation,
        &generation,
        &ctx,
        start_profile_id.as_deref(),
        &decryptor,
        &sink,
    );
    let clock = async {
        let mut changes = crate::state::subscribe_committed_account_changes();
        while signal_engine_is_active(
            &ctx,
            &generation,
            start_generation,
            start_profile_id.as_deref(),
        ) {
            let now = crate::clock::now_utc();
            sink.expire_live_bodies(now);
            sink.refresh_typing(now).await;
            sink.refresh_message_streams(now).await;
            sink.products.advance_clock(now);
            let (live_deadline, typing) = sink
                .live
                .lock()
                .map(|live| {
                    (
                        live.bodies.values().map(|body| body.expires_at).min(),
                        live.bodies.values().any(|body| body.typing.is_some()),
                    )
                })
                .unwrap_or_default();
            let preview = sink.products.preview_deadline();
            let deadline = live_deadline.into_iter().chain(preview).min();
            tokio::select! {
                _ = ctx.effect.cancelled() => break,
                _ = sink.products.clock_changed.notified() => {},
                _ = changes.changed(), if typing || preview.is_some() => {},
                _ = async {
                    if let Some(deadline) = deadline {
                        let delay = Duration::try_from(deadline - crate::clock::now_utc()).unwrap_or_default();
                        crate::runtime_helpers::sleep_for(delay.max(Duration::from_millis(1))).await;
                    }
                }, if deadline.is_some() => {},
            }
        }
    };
    futures_util::pin_mut!(receive, clock);
    // Keep the receive future intact while the local clock runs, including
    // blocked HTTP reads and reconnect backoff. Either lifecycle end cancels both.
    let _ = futures_util::future::select(receive, clock).await;
}

async fn run_signal_receive_loop(
    start_generation: u64,
    generation: &crate::runtime::input::ValueReader<u64>,
    ctx: &SignalReceiveEngineContext,
    start_profile_id: Option<&str>,
    decryptor: &MlsSignalDecryptor,
    sink: &InksonSignalSink,
) {
    let mut receiver = SignalReceiver::new();
    let mut restart_backoff = garth::ReconnectScope::Signal(&ctx.account.device_id).schedule();
    let active = || signal_engine_is_active(ctx, generation, start_generation, start_profile_id);
    while active() {
        let mut healthy_progress = false;
        let result = run_signal_receive_attempt(
            ctx,
            generation,
            start_generation,
            start_profile_id,
            &mut receiver,
            decryptor,
            sink,
            &mut healthy_progress,
        )
        .await;
        sink.clear_live_presence();
        if !active() {
            break;
        }
        let mut refresh_hint = None;
        if matches!(result, Ok(SignalStreamStopReason::Unauthorized { .. })) {
            match crate::identity::session_refresh::refresh_authenticated_session_after_unauthorized(
                ctx.account.server_url.as_str(),
            )
            .await
            {
                Ok(_) => {
                    tracing::info!("Signal subscription refreshed after unauthorized");
                    restart_backoff.reset();
                    continue;
                }
                Err(error) => {
                    let error = crate::runtime_helpers::stream_error(error);
                    refresh_hint = error.reconnect_hint();
                    tracing::warn!(%error, "Signal subscription could not refresh after unauthorized");
                }
            }
        }
        if !signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
            break;
        }
        let retry_delay =
            signal_receive_restart_delay(&result, healthy_progress, &mut restart_backoff)
                .max(refresh_hint.unwrap_or_default());
        match result {
            Ok(SignalStreamStopReason::ReconnectAfter { .. }) if healthy_progress => {
                tracing::info!(
                    retry_delay_ms = retry_delay.as_millis(),
                    "healthy Signal subscription window completed; reconnecting"
                )
            }
            Ok(reason) => tracing::warn!(
                reason = ?reason,
                retry_delay_ms = retry_delay.as_millis(),
                "signal receive runner stopped while still active; reconnecting"
            ),
            Err(error) => tracing::warn!(
                error = %error,
                retry_delay_ms = retry_delay.as_millis(),
                "signal receive runner stopped with error; reconnecting"
            ),
        }
        if !crate::runtime_helpers::wait_for_reconnect(retry_delay, active).await {
            break;
        }
    }
}

fn signal_receive_restart_delay(
    result: &garth::Result<SignalStreamStopReason>,
    healthy_progress: bool,
    backoff: &mut RetrySchedule,
) -> Duration {
    if healthy_progress {
        backoff.reset();
    }
    let hint = match result {
        Ok(SignalStreamStopReason::ReconnectAfter { reconnect_after_ms }) => {
            reconnect_after_ms.map(Duration::from_millis)
        }
        Err(error) => error.reconnect_hint(),
        _ => None,
    };
    backoff.next_delay_with_hint(hint)
}

fn signal_engine_is_active(
    ctx: &SignalReceiveEngineContext,
    generation: &crate::runtime::input::ValueReader<u64>,
    start_generation: u64,
    start_profile_id: Option<&str>,
) -> bool {
    !ctx.effect.is_cancelled()
        && generation.get() == start_generation
        && ctx.profiles.get().active_profile_id.as_deref() == start_profile_id
        && !ctx.token.get().trim().is_empty()
}

async fn run_signal_receive_attempt(
    ctx: &SignalReceiveEngineContext,
    generation: &crate::runtime::input::ValueReader<u64>,
    start_generation: u64,
    start_profile_id: Option<&str>,
    receiver: &mut SignalReceiver,
    decryptor: &MlsSignalDecryptor,
    sink: &InksonSignalSink,
    healthy_progress: &mut bool,
) -> garth::Result<SignalStreamStopReason> {
    let receiver_epoch = crate::identity::device_directory::session_cache_epoch();
    let client = crate::identity::session_refresh::provide_authenticated_sdk_client(
        ctx.account.server_url.as_str(),
    )
    .await
    .map_err(crate::runtime_helpers::stream_error)?;
    if !signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
        return Ok(SignalStreamStopReason::Ended);
    }
    let mut stream =
        crate::transport::websocket_rail::SignalRailSource::open(&client, &ctx.websocket_rail)
            .await?;
    let mut received_heartbeat = false;
    while signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
        let frame = tokio::select! {
            biased;
            _ = ctx.effect.cancelled() => return Ok(SignalStreamStopReason::Ended),
            frame = stream.next_frame() => frame?,
        };
        if !signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
            return Ok(SignalStreamStopReason::Ended);
        }
        let Some(frame) = frame else {
            return Ok(SignalStreamStopReason::Ended);
        };
        match frame {
            arkret_models_collaboration::SignalStreamFrame::Signal {
                envelope,
                delivery_authority,
            } => {
                delivery_authority.validate_for_recipient(&envelope, &ctx.account.authority)?;
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                let observation = {
                    let principal = ctx.account.principal_id().to_string();
                    let epoch = crate::identity::device_directory::session_cache_epoch();
                    envelope.envelope_digest().ok().map(|digest| {
                        record_signal_receiver_evidence(
                            principal.clone(),
                            epoch,
                            serde_json::json!({"envelope_digest": digest, "receive_stage": "frame_received",
                                "sent_at": envelope.sent_at, "expires_at": envelope.expires_at,
                                "received_at": crate::clock::now_utc()}),
                        );
                        (principal, epoch, digest)
                    })
                };
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                decryptor.observed_gate.set("outer_admission");
                let outcome = receiver
                    .receive(
                        &envelope,
                        &delivery_authority,
                        decryptor,
                        crate::clock::now_utc(),
                    )
                    .await;
                if !signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
                    return Ok(SignalStreamStopReason::Ended);
                }
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                if let Some((principal, epoch, digest)) = observation {
                    let stage = match &outcome {
                        Ok(SignalReceiveOutcome::Accepted { .. }) => "admitted",
                        Ok(SignalReceiveOutcome::Expired) => "expired",
                        Ok(SignalReceiveOutcome::StaleSequence) => "stale_sequence",
                        Ok(SignalReceiveOutcome::CallMediaLease(_)) => "call_media_lease",
                        Err(_) => "rejected",
                    };
                    let rejected_at = outcome.is_err().then(|| decryptor.observed_gate.get());
                    record_signal_receiver_evidence(
                        principal,
                        epoch,
                        serde_json::json!({"envelope_digest": digest, "receive_stage": stage,
                            "rejected_at": rejected_at}),
                    );
                }
                // Proof, nonce and plaintext admission are per-envelope.
                // Replays or malformed items must not cut the live stream.
                let Ok(outcome) = outcome else {
                    continue;
                };
                sink.handle(outcome).await?;
                sink.products.clock_changed.notify_one();
                *healthy_progress = true;
            }
            lease @ arkret_models_collaboration::SignalStreamFrame::CallMediaLease { .. } => {
                if signal_engine_is_active(ctx, generation, start_generation, start_profile_id) {
                    crate::call_media_lease::observe(ctx, receiver_epoch, lease);
                }
            }
            arkret_models_collaboration::SignalStreamFrame::Heartbeat => {
                // The initial heartbeat alone must not reset a rapid failure
                // loop. A later heartbeat proves a sustained live window.
                if received_heartbeat {
                    *healthy_progress = true;
                }
                received_heartbeat = true;
                let now = crate::clock::now_utc();
                sink.expire_live_bodies(now);
                sink.refresh_typing(now).await;
                sink.products.advance_clock(now);
            }
            arkret_models_collaboration::SignalStreamFrame::Drain {
                reconnect_after_ms, ..
            } => {
                return Ok(SignalStreamStopReason::ReconnectAfter { reconnect_after_ms });
            }
            arkret_models_collaboration::SignalStreamFrame::Unauthorized { reason } => {
                return Ok(SignalStreamStopReason::Unauthorized { reason });
            }
        }
    }
    Ok(SignalStreamStopReason::Ended)
}

/// Install the sealed complete holder read and enforce its persisted high-water.
pub(crate) async fn install_call_consent_current(
    state_store: &crate::runtime::input::StateStoreHandle,
    account: &crate::config::ActiveAccountContext,
    response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::ConsentCurrentReadRequestBody,
        arkret_sdk::SelfConsentCurrentReadResponseBody,
    >,
    consent_scope: arkret_sdk::ConsentScope,
    session_epoch: u64,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    install_consent_current_for_holder(
        state_store,
        &account.authority,
        &account.principal_control_realm_id,
        response,
        consent_scope,
        session_epoch,
        guard,
    )
    .await
}

pub(crate) async fn install_consent_current_for_holder(
    state_store: &crate::runtime::input::StateStoreHandle,
    holder: &arkret_sdk::AccountId,
    pcr_realm: &arkret_sdk::RealmId,
    response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::ConsentCurrentReadRequestBody,
        arkret_sdk::SelfConsentCurrentReadResponseBody,
    >,
    consent_scope: arkret_sdk::ConsentScope,
    session_epoch: u64,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    guard()?;
    anyhow::ensure!(
        response.value()?.realm_id() == pcr_realm,
        "Consent current differs from accepted holder PCR"
    );
    let index = crate::state::CurrentIndex::open_committed(
        holder,
        state_store.read(|s| s.current_index_location()),
        || Ok(state_store.read(|s| s.current_generation())),
    )
    .await?;
    let mut stage = index
        .stage_consent_current(
            || Ok(state_store.read(|s| s.current_generation())),
            response,
            &guard,
        )
        .await?;
    state_store
        .write(|store| {
            store.verified_projection_transaction(|store| {
                if store.active_authority() != Some(holder.clone())
                    || store.current_reset_required()
                    || crate::identity::device_directory::session_cache_epoch() != session_epoch
                {
                    return Err("ring attempt changed before installation".to_owned());
                }
                response.value().map_err(|e| e.to_string())?;
                stage.arm_account_commit();
                store.set_current_generation(stage.generation());
                Ok(())
            })
        })
        .map_err(anyhow::Error::msg)?;
    let durable = state_store.read(|s| s.begin_durable_flush())?.wait().await;
    if let Err(error) = durable {
        index.poison();
        return Err(anyhow::anyhow!(error));
    }
    stage.finish();
    guard()?;
    let progress = index
        .read_progress(response.value()?.realm_id().as_str())
        .await?;
    if progress.observed_governance_generation != Some(response.value()?.governance_generation())
        || !progress
            .observed_heads
            .contains(response.value()?.effective_stream_head())
    {
        return Ok(false);
    }
    guard()?;
    Ok(crate::transport::own_station_results::consent_permits(
        response.value()?,
        response.request(),
        consent_scope,
        crate::clock::now_utc(),
    ))
}

#[cfg(test)]
mod tests;
