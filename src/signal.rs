//! Signal Extension sender surface (`spec/v1/zh/sync/signal.md`).
//!
//! v1 has exactly one Signal rail and it is encrypted-only. The plaintext
//! `EphemeralEnvelope` broadcast rail (`ak.typing` / `ak.presence` /
//! `ak.receipt.read` / `ak.call.signal` as bare wire objects on
//! `POST /_arkret/self/ephemeral`) no longer exists: the exact payload type,
//! the Strand / Message / Call / receipt target and the sender sequence live
//! inside `encrypted_payload` and are never reconstructible from the outer
//! header.
//!
//! What survives from the old rail is the *plaintext body* of each signal —
//! that body is now the AEAD plaintext instead of a wire object. This module
//! keeps those bodies, the header assembly and the device proof.

pub use arkret_sdk::SignalSequence;
use serde_json::Value;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod nonce_tests;

#[cfg(test)]
use garth::signal_counters::signal_sequence_domain;
use garth::signal_counters::{Reservation, SignalCounterStore, SignalCounters};

impl SignalCounterStore for crate::state::SignalSequenceStoreContext {
    fn namespace(&self) -> &str {
        &self.namespace
    }
    async fn reserve(&self, request: Reservation) -> garth::Result<u64> {
        let Reservation {
            domain,
            size,
            minimum,
            allow_missing,
        } = request;
        #[cfg(not(target_arch = "wasm32"))]
        let result = {
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || {
                reserve_signal_counter_block_in_file(&path, &domain, size, minimum, allow_missing)
            })
            .await
            .map_err(|err| garth::Error::Storage(err.to_string()))?
        };
        #[cfg(target_arch = "wasm32")]
        let result = reserve_signal_counter_block_in_browser(
            &format!("inkson.signal_sequence.v1.{}.{domain}", self.namespace),
            size,
            minimum,
            allow_missing,
        )
        .await;
        result.map_err(|error| garth::Error::Storage(error.to_string()))
    }
}

/// Reserve one sequence in the shared per-actor/per-device/per-scope store.
///
/// The durable high-water is committed before the number is returned.
/// A crash may therefore burn an unused number, which is valid;
/// no restart, failed submit, process, or browser tab can reuse it.
pub async fn next_signal_sequence(
    state_store: &crate::runtime::input::StateStoreHandle,
    sender_actor_id: &arkret_sdk::ActorId,
    sender_device_id: &arkret_sdk::DeviceId,
    scope_ref: &arkret_sdk::ScopeRef,
) -> anyhow::Result<SignalSequence> {
    static COUNTERS: std::sync::OnceLock<SignalCounters> = std::sync::OnceLock::new();
    let context = state_store.read(|store| store.signal_sequence_store_context(sender_actor_id))?;
    Ok(COUNTERS
        .get_or_init(SignalCounters::default)
        .sequence(&context, sender_actor_id, sender_device_id, scope_ref)
        .await?)
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(serde::Serialize, serde::Deserialize)]
struct SignalSequenceReservationRecord {
    version: u8,
    domain: String,
    next_unreserved: u64,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn reserve_signal_sequence_block_in_file(
    path: &std::path::Path,
    domain: &str,
    block_size: u64,
) -> anyhow::Result<u64> {
    reserve_signal_counter_block_in_file(path, domain, block_size, 1, true)
}

#[cfg(not(target_arch = "wasm32"))]
fn reserve_signal_counter_block_in_file(
    path: &std::path::Path,
    domain: &str,
    block_size: u64,
    minimum: u64,
    allow_missing: bool,
) -> anyhow::Result<u64> {
    use std::io::{Read as _, Write as _};

    use fs2::FileExt as _;

    if block_size == 0 {
        anyhow::bail!("Signal sequence reservation block must be non-zero");
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Lock a stable sibling before opening the replaceable journal. A lock
    // on its old inode would allow a second writer to allocate stale values.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_added_extension("lock"))?;
    lock.lock_exclusive()?;
    let result = (|| -> anyhow::Result<u64> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        let mut journal = Vec::new();
        file.read_to_end(&mut journal)?;
        if !journal.is_empty() && !journal.ends_with(b"\n") {
            anyhow::bail!(
                "Signal sequence reservation journal {} has an incomplete tail; refusing to risk sequence reuse",
                path.display()
            );
        }
        let mut high_waters = std::collections::BTreeMap::new();
        let mut records = 0usize;
        for line in journal
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let record: SignalSequenceReservationRecord =
                serde_json::from_slice(line).map_err(|error| {
                    anyhow::anyhow!(
                        "Signal sequence reservation journal {} is corrupt: {error}",
                        path.display()
                    )
                })?;
            if record.version != 1 {
                anyhow::bail!(
                    "Signal sequence reservation journal {} has unsupported version {}",
                    path.display(),
                    record.version
                );
            }
            if record.next_unreserved == 0
                || high_waters
                    .get(&record.domain)
                    .is_some_and(|previous| *previous >= record.next_unreserved)
            {
                anyhow::bail!("Signal reservation journal contains a counter rollback");
            }
            high_waters.insert(record.domain, record.next_unreserved);
            records += 1;
        }
        let first = match high_waters.get(domain).copied() {
            Some(first) if first >= minimum => first,
            None if allow_missing => minimum,
            _ => anyhow::bail!(
                "Signal nonce allocator is missing or behind the accepted checkpoint; recovery is required"
            ),
        };
        let next_unreserved = first
            .checked_add(block_size)
            .ok_or_else(|| anyhow::anyhow!("Signal payload_sequence exhausted"))?;
        let mut encoded = serde_json::to_vec(&SignalSequenceReservationRecord {
            version: 1,
            domain: domain.to_owned(),
            next_unreserved,
        })?;
        encoded.push(b'\n');
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        if records + 1 > 64.max(high_waters.len().saturating_mul(2)) {
            // Both sides of the atomic replacement include this reservation,
            // even if the host crashes before the new directory entry settles.
            high_waters.insert(domain.to_owned(), next_unreserved);
            let directory = path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut compact = tempfile::NamedTempFile::new_in(directory)?;
            for (domain, next_unreserved) in high_waters {
                serde_json::to_writer(
                    &mut compact,
                    &SignalSequenceReservationRecord {
                        version: 1,
                        domain,
                        next_unreserved,
                    },
                )?;
                compact.write_all(b"\n")?;
            }
            compact.as_file().sync_all()?;
            compact.persist(path)?;
            #[cfg(unix)]
            std::fs::File::open(directory)?.sync_all()?;
        }
        Ok(first)
    })();
    let unlock = fs2::FileExt::unlock(&lock);
    result.and_then(|value| {
        unlock?;
        Ok(value)
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = r#"
let signalDatabase;
function openSignalCounters() {
  if (signalDatabase) return signalDatabase;
  const clear = () => { if (signalDatabase === pending) signalDatabase = undefined; };
  const pending = new Promise((resolve, reject) => {
    const request = indexedDB.open("inkson.signal_sequence.v1", 1);
    let blocked = false;
    request.onblocked = () => {
      blocked = true;
      reject(new Error("Signal counter database upgrade blocked"));
    };
    request.onerror = () => reject(request.error);
    request.onupgradeneeded = () => request.result.createObjectStore("counters");
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => { clear(); db.close(); };
      db.onclose = clear;
      if (blocked) db.close();
      else resolve(db);
    };
  });
  signalDatabase = pending;
  pending.catch(clear);
  return pending;
}

export async function reserveSignalSequenceBlock(key, blockSize, minimum, allowMissing) {
  if (!globalThis.navigator?.locks) {
    throw new Error("Web Locks API is required for atomic Signal sequence reservation");
  }
  if (blockSize <= 0n || minimum < 0n) throw new Error("Invalid Signal counter reservation");
  return navigator.locks.request(key, {mode: "exclusive"}, async () => {
    const db = await openSignalCounters();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("counters", "readwrite", {durability: "strict"});
      let reserved;
      let failure;
      tx.onabort = () => reject(failure ?? tx.error ?? new Error("Signal reservation aborted"));
      tx.oncomplete = () => resolve(reserved);
      const counters = tx.objectStore("counters");
      const read = counters.get(key);
      read.onsuccess = () => {
        try {
          if (tx.durability !== "strict") throw new Error("Strict Signal counter durability unavailable");
          // The independent marker detects loss of either store. It never
          // supplies a counter value, even on first use after a restart.
          const marker = "indexeddb:v1";
          const fence = localStorage.getItem(key);
          const encoded = read.result;
          const fresh = encoded === undefined;
          if (fresh && (!allowMissing || fence !== null)) {
            throw new Error("Signal allocator is missing; recovery is required");
          }
          if (!fresh && fence !== marker) {
            throw new Error("Signal allocator fence is missing or corrupt; recovery is required");
          }
          if (!fresh && (typeof encoded !== "string" || !/^[1-9][0-9]*$/.test(encoded))) {
            throw new Error("Signal counter state is corrupt");
          }
          const first = fresh ? minimum : BigInt(encoded);
          if (first < minimum) throw new Error("Signal counter state rolled back; recovery is required");
          const next = first + blockSize;
          if (next > 18446744073709551615n) throw new Error("Signal payload_sequence exhausted");
          if (fresh) localStorage.setItem(key, marker);
          counters.put(next.toString(), key);
          reserved = first.toString();
        } catch (error) {
          failure = error;
          tx.abort();
        }
      };
    });
  });
}
"#)]
extern "C" {
    #[wasm_bindgen::prelude::wasm_bindgen(catch, js_name = reserveSignalSequenceBlock)]
    async fn reserve_signal_sequence_block_js(
        key: &str,
        block_size: u64,
        minimum: u64,
        allow_missing: bool,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
}

#[cfg(target_arch = "wasm32")]
async fn reserve_signal_counter_block_in_browser(
    key: &str,
    block_size: u64,
    minimum: u64,
    allow_missing: bool,
) -> anyhow::Result<u64> {
    let value = reserve_signal_sequence_block_js(key, block_size, minimum, allow_missing)
        .await
        .map_err(|error| anyhow::anyhow!("reserve Signal sequence block: {error:?}"))?;
    value
        .as_string()
        .ok_or_else(|| anyhow::anyhow!("Signal sequence reservation returned a non-string"))?
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid Signal sequence reservation: {error}"))
}

async fn reserve_signal_nonce(
    state_store: &crate::runtime::input::StateStoreHandle,
    actor: &arkret_sdk::ActorId,
    nonce_context: &arkret_sdk::AeadNonceContext,
    minimum: u64,
) -> anyhow::Result<u64> {
    let context = state_store.read(|store| store.signal_sequence_store_context(actor))?;
    Ok(SignalCounters::nonce(&context, nonce_context, minimum).await?)
}

/// Product payload carried inside a Signal's ciphertext.
///
/// The variants are exactly the four broadcast bodies the deleted plaintext
/// rail carried. None of this reaches the outer envelope: an implementation
/// that starts putting `signal_kind`, `strand_id` or `call_id` on the header
/// has reintroduced the metadata leak the Signal rail removed
/// (`signal.md` §6).
#[derive(Clone, Debug, PartialEq)]
pub enum SignalPayload {
    Typing {
        target_ref: arkret_models_collaboration::signal_message_stream::SignalTargetRef,
        typing: bool,
    },
    Presence {
        state: String,
        status_message: Option<String>,
        last_active_at: Option<arkret_canonical::Timestamp>,
    },
    ReadReceipt {
        strand_id: arkret_sdk::StrandId,
        event_id: arkret_sdk::EventId,
    },
    CallSignal {
        call_id: arkret_sdk::CallId,
        /// Per-call anti-rollback sequence, independent of the common Signal
        /// rail `payload_sequence`.
        sequence: u64,
        signal: arkret_sdk::CallSignalData,
    },
    MessageStream(arkret_sdk::MessageStreamFrame),
}

impl SignalPayload {
    /// Server-visible classification. It is the ONLY product signal the outer
    /// envelope exposes, and it fixes the TTL ceiling
    /// (setup 120s / moderation 60s / session 30s).
    pub fn signal_class(&self) -> arkret_wire::SignalClass {
        match self {
            // Call setup wakes a device and establishes a live session.
            Self::CallSignal { signal, .. }
                if matches!(
                    signal.kind(),
                    arkret_sdk::CallSignalKind::Invite
                        | arkret_sdk::CallSignalKind::Answer
                        | arkret_sdk::CallSignalKind::FocusJoin
                ) =>
            {
                arkret_wire::SignalClass::Setup
            }
            Self::CallSignal { signal, .. }
                if signal.kind() == arkret_sdk::CallSignalKind::Moderation
                    || matches!(
                        signal,
                        arkret_sdk::CallSignalData::MuteState(data)
                            if data.changed_by == arkret_sdk::MuteChangedBy::Moderator
                    ) =>
            {
                arkret_wire::SignalClass::Moderation
            }
            _ => arkret_wire::SignalClass::Session,
        }
    }

    /// Product lifetime of this payload, never above its class ceiling.
    ///
    /// The receiver takes the earlier of the outer `expires_at` and
    /// `sent_at + ttl_ms`, so a payload that is only meaningful for a moment
    /// (a typing indicator) can expire well before the class ceiling without
    /// widening what the header discloses.
    pub fn ttl(&self) -> jiff::SignedDuration {
        let ceiling = self.signal_class().max_ttl();
        let product = match self {
            // A typing indicator is stale almost immediately; the pre-v1 rail
            // used the same 5 seconds.
            Self::Typing { .. } => jiff::SignedDuration::from_secs(5),
            _ => ceiling,
        };
        product.min(ceiling)
    }

    /// Canonical AEAD plaintext for this payload.
    ///
    /// Every profile goes through the SDK's shared Signal plaintext entry
    /// (`sync/signal.md` §1.1): the strong type carries `kind` and
    /// `payload_sequence` by construction and [`arkret_sdk::seal_signal_plaintext`]
    /// is the only path to bytes. Nothing here serializes a type and then tops
    /// up the common minimum afterwards — that is exactly how a profile ends up
    /// emitting a body its own receiver cannot parse.
    pub fn to_plaintext(
        &self,
        actor_id: &arkret_sdk::ActorId,
        sequence: SignalSequence,
    ) -> anyhow::Result<Vec<u8>> {
        self.to_plaintext_with_limit(actor_id, sequence, self.signal_class().max_ttl())
    }

    pub(crate) fn to_plaintext_with_limit(
        &self,
        actor_id: &arkret_sdk::ActorId,
        sequence: SignalSequence,
        outer_ttl: jiff::SignedDuration,
    ) -> anyhow::Result<Vec<u8>> {
        let plaintext = |result: Result<Vec<u8>, arkret_wire::WireError>, what: &str| {
            result.map_err(|error| anyhow::anyhow!("{what} plaintext encoding failed: {error}"))
        };
        match self {
            Self::MessageStream(frame) => {
                let mut frame = frame.clone();
                match &mut frame {
                    arkret_sdk::MessageStreamFrame::Keyframe(value) => {
                        value.payload_sequence = sequence.get();
                    }
                    arkret_sdk::MessageStreamFrame::Delta(value) => {
                        value.payload_sequence = sequence.get();
                    }
                    arkret_sdk::MessageStreamFrame::Abort(value) => {
                        value.payload_sequence = sequence.get();
                    }
                }
                plaintext(arkret_sdk::seal_signal_plaintext(&frame), "message stream")
            }
            Self::CallSignal {
                call_id,
                sequence: call_sequence,
                signal,
            } => {
                // `payload_sequence` and the per-call `sequence` are independent axes;
                // this profile carries both and may omit neither.
                let payload = arkret_sdk::CallSignalPlaintext::new(
                    sequence.get(),
                    call_id.clone(),
                    *call_sequence,
                    signal.clone(),
                )?;
                plaintext(arkret_sdk::seal_signal_plaintext(&payload), "call signal")
            }
            Self::Typing { target_ref, typing } => {
                let payload =
                    arkret_sdk::TypingPlaintext::new(sequence.get(), target_ref.clone(), *typing)
                        .map_err(|error| anyhow::anyhow!("typing plaintext rejected: {error}"))?
                        .with_ttl_ms(self.ttl_ms(outer_ttl)?)
                        .map_err(|error| anyhow::anyhow!("typing ttl_ms rejected: {error}"))?;
                plaintext(arkret_sdk::seal_signal_plaintext(&payload), "typing")
            }
            Self::Presence {
                state,
                status_message,
                last_active_at,
            } => {
                let state: arkret_sdk::PresenceState =
                    serde_json::from_value(Value::String(state.clone())).map_err(|_| {
                        anyhow::anyhow!(
                            "presence state {state:?} is not a canonical presence state"
                        )
                    })?;
                let mut payload = arkret_sdk::PresencePlaintext::new(
                    sequence.get(),
                    actor_id.clone(),
                    state,
                    self.ttl_ms(outer_ttl)?,
                )
                .map_err(|error| anyhow::anyhow!("presence plaintext rejected: {error}"))?;
                if let Some(message) = status_message
                    .as_deref()
                    .map(str::trim)
                    .filter(|message| !message.is_empty())
                {
                    // Sender-side fail-closed with the same constraint the
                    // receiver enforces (<=256 code points, NFC, no controls).
                    payload = payload
                        .with_status_message(arkret_sdk::canonical::to_nfc(message))
                        .map_err(|error| {
                            anyhow::anyhow!("presence status_message rejected: {error}")
                        })?;
                }
                if let Some(last_active_at) = last_active_at {
                    payload =
                        payload.with_last_active_window(bucket_presence_timestamp(*last_active_at));
                }
                plaintext(arkret_sdk::seal_signal_plaintext(&payload), "presence")
            }
            Self::ReadReceipt {
                strand_id,
                event_id,
            } => {
                // No `ttl_ms`: the read-receipt profile does not have one. The
                // envelope `expires_at` is already the TTL, and the closed
                // schema rejects the field outright.
                let receipt = arkret_sdk::ReadReceipt::new(
                    sequence.get(),
                    actor_id.clone(),
                    event_id.clone(),
                    arkret_sdk::ReadReceiptScope::strand(
                        strand_id.as_str().to_owned(),
                        Some("discussion"),
                    ),
                )
                .map_err(|error| anyhow::anyhow!("read receipt plaintext rejected: {error}"))?;
                plaintext(arkret_sdk::seal_signal_plaintext(&receipt), "read receipt")
            }
        }
    }

    /// Product TTL in milliseconds, for the profiles whose closed schema has a
    /// `ttl_ms` field.
    fn ttl_ms(&self, outer_ttl: jiff::SignedDuration) -> anyhow::Result<u64> {
        u64::try_from(self.ttl().min(outer_ttl).as_millis())
            .map_err(|_| anyhow::anyhow!("signal ttl does not fit a plaintext ttl_ms"))
    }
}

/// One-hour epoch-aligned `<start>/<end>` bucket for `last_active_at`.
///
/// `signal-presence.schema.json` requires both halves to be RFC 3339 instants —
/// an ISO 8601 duration on the right-hand side (`<start>/PT1H`) is not the
/// registered form and would be rejected as `schema_violation` by the receiver.
fn bucket_presence_timestamp(ts: arkret_canonical::Timestamp) -> String {
    const BUCKET_SECONDS: i64 = 60 * 60;
    let start_epoch = ts.as_second() - ts.as_second().rem_euclid(BUCKET_SECONDS);
    let stamp = |epoch: i64| {
        arkret_sdk::canonical::format_timestamp_canonical(
            arkret_canonical::Timestamp::from_parts(epoch, 0).unwrap_or(ts),
        )
    };
    format!(
        "{}/{}",
        stamp(start_epoch),
        stamp(start_epoch + BUCKET_SECONDS)
    )
}

/// Immutable server-visible header of a Signal, assembled before encryption.
///
/// `scope_ref` comes from the target's accepted projection, never from
/// user-supplied payload text, and `authority_commit_id` is the accepted head of the
/// scope's independent commit stream under which live-send eligibility is checked.
#[derive(Clone, Debug)]
pub struct SignalHeader {
    pub scope_ref: arkret_sdk::ScopeRef,
    pub sender_actor_id: arkret_sdk::ActorId,
    pub sender_device_id: arkret_sdk::DeviceId,
    pub authority_commit_id: arkret_sdk::StreamCommitId,

    pub signal_class: arkret_wire::SignalClass,
    pub sent_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
}

/// Session envelopes use the same outer lifetime for presence and typing.
/// Reject a malformed advertisement instead of guessing a different limit.
pub(crate) fn session_outer_ttl(advertised: Option<u64>) -> anyhow::Result<jiff::SignedDuration> {
    let ttl = advertised.unwrap_or(120_000);
    anyhow::ensure!(
        (20_000..=120_000).contains(&ttl),
        "invalid Station session Signal limit"
    );
    Ok(jiff::SignedDuration::from_millis(ttl as i64))
}

impl SignalHeader {
    /// Header at `sent_at` with the maximum TTL its class allows.
    pub fn new(
        scope_ref: arkret_sdk::ScopeRef,
        sender_actor_id: arkret_sdk::ActorId,
        sender_device_id: arkret_sdk::DeviceId,
        authority_commit_id: arkret_sdk::StreamCommitId,

        signal_class: arkret_wire::SignalClass,
        sent_at: arkret_canonical::Timestamp,
    ) -> Self {
        Self {
            scope_ref,
            sender_actor_id,
            sender_device_id,
            authority_commit_id,

            signal_class,
            sent_at,
            expires_at: sent_at + signal_class.max_ttl(),
        }
    }
}

/// The MLS group state a Signal's content key is exported from.
#[derive(Clone, Debug)]
pub struct SignalKeyMaterial {
    /// Accepted `ak.mls.genesis` / winning `ak.mls.commit` for the scope's
    /// group, or an equivalent group-state proof hash.
    pub group_state_ref: String,
    pub epoch: u64,
    /// `canonical_id` of the ACTIVE MLS ciphersuite the group at
    /// `group_state_ref` actually negotiated.
    pub aead_profile: String,
}

/// The single `status=active` MLS ciphersuite of the registry.
///
/// `aead_profile` MUST equal the suite the scope's group actually negotiated.
/// Every other registered suite is `reserved` behind a profile gate this client
/// does not enable, so a group it can restore locally can only have negotiated
/// this one; a future activation is picked up from the registry, not from a
/// literal here.
fn sole_active_mls_ciphersuite() -> Option<&'static str> {
    let mut active = arkret_sdk::MLS_CIPHERSUITES
        .iter()
        .filter(|suite| suite.status == "active");
    let first = active.next()?;
    active.next().is_none().then_some(first.canonical_id)
}

/// Resolve the Signal key material for `realm_id` from accepted
/// local MLS state.
///
/// Fails closed when the scope has no accepted group state: v1 has no
/// plaintext branch to fall back to.
pub fn key_material_for_scope(
    state_store: &crate::state::LocalStateStore,
    realm_id: &str,
) -> Result<SignalKeyMaterial, SignalRailUnavailable> {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id).map_err(|_| SignalRailUnavailable {
            scope: realm_id.to_owned(),
        })?,
    };
    key_material_for_effective_scope(state_store, &scope)
}

pub(crate) fn key_material_for_effective_scope(
    state_store: &crate::state::LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
) -> Result<SignalKeyMaterial, SignalRailUnavailable> {
    let unavailable = || SignalRailUnavailable {
        scope: scope.effective_scope_key().unwrap_or_default().to_owned(),
    };
    let snapshot = state_store
        .mls_checkpoint_for_scope(scope)
        .ok_or_else(unavailable)?;
    let group_state_ref = state_store
        .mls_group_state_ref_for_scope(scope, &snapshot.group_id, snapshot.epoch)
        .map_err(|_| unavailable())?;
    Ok(SignalKeyMaterial {
        group_state_ref: group_state_ref.to_string(),
        epoch: snapshot.epoch,
        aead_profile: sole_active_mls_ciphersuite()
            .ok_or_else(unavailable)?
            .to_owned(),
    })
}

/// The Signal rail is unavailable for this scope.
///
/// `signal.md` §3 requires an implementation that cannot produce or verify
/// encrypted Signals for a scope to withdraw the scope capability rather than
/// fall back; there is no plaintext branch to fall back to.
#[derive(Debug, thiserror::Error)]
#[error(
    "signal rail unavailable for {scope}: sealing requires mutable persisted MLS \
     state and its account snapshot secret; v1 has no plaintext fallback"
)]
pub struct SignalRailUnavailable {
    pub scope: String,
}

/// The scope's persisted MLS group, restored at exactly one epoch.
///
/// Both Signal directions need this and neither may improvise it: the AEAD
/// content key is exported from the group at a single epoch, so opening or
/// sealing under any other epoch would use a key the scope has already rotated
/// away from.
pub struct SignalMlsSession {
    pub group: arkret_sdk::ArkretMlsGroup,
    pub snapshot: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    pub snapshot_secret: String,
}

/// Restore the scope's persisted MLS group and require it to sit at
/// `expected_epoch`.
///
/// Shared by the send path ([`encrypt_signal_payload_with_store`]) and the
/// receive path (`signal_receive_engine::MlsSignalDecryptor`) so the epoch gate
/// and the snapshot-secret lookup exist once. An epoch mismatch is fail-closed
/// on both sides: a Signal lives at most 120 seconds and the rail tolerates
/// loss by design (`signal.md` §4.5), so the straddling window is not worth
/// spending forward secrecy on.
pub fn restore_signal_mls_session(
    state_store: &crate::state::LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    scope_ref: &arkret_sdk::ScopeRef,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    expected_epoch: u64,
) -> anyhow::Result<SignalMlsSession> {
    scope_ref.authority_scope().validate_chat()?;
    let realm_id = scope_ref.require_realm_id()?;
    if state_store.realm_projection_is_invalid(realm_id.as_str()) {
        anyhow::bail!("invalid Realm projection cannot authorize Signal delivery");
    }
    let snapshot = state_store
        .mls_checkpoint_for_scope(scope_ref)
        .ok_or_else(|| anyhow::anyhow!("no accepted MLS group state for the signal scope"))?;
    if snapshot.epoch != expected_epoch {
        anyhow::bail!(
            "signal names MLS epoch {expected_epoch}, but the scope is at epoch {}",
            snapshot.epoch
        );
    }
    let snapshot_secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure_store, authority, device_id)
            .map_err(|error| anyhow::anyhow!("load Signal MLS snapshot secret: {error}"))?;
    let group =
        crate::mls::persistence::restore_envelope(&snapshot, &snapshot_secret, snapshot.epoch)
            .map_err(|error| anyhow::anyhow!("restore Signal MLS snapshot: {error}"))?;
    anyhow::ensure!(
        group.scope() == scope_ref,
        "Signal checkpoint belongs to another MLS scope"
    );
    Ok(SignalMlsSession {
        group,
        snapshot,
        snapshot_secret,
    })
}

/// Seal a Signal and durably burn the SDK-owned nonce counter before submit.
pub async fn encrypt_signal_payload_with_store(
    state_store: &crate::runtime::input::StateStoreHandle,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    header: &SignalHeader,
    material: &SignalKeyMaterial,
    plaintext: &[u8],
) -> anyhow::Result<arkret_wire::SignalEncryptedPayload> {
    let (context, minimum) = state_store.read(|store| {
        store.signal_sequence_store_context(&header.sender_actor_id)?;
        let session = restore_signal_mls_session(
            store,
            secure_store,
            &header.scope_ref,
            authority,
            &header.sender_device_id,
            material.epoch,
        )?;
        session
            .group
            .signal_nonce_reservation()
            .map_err(anyhow::Error::from)
    })?;
    // This commits before encryption and is serialized across processes/tabs.
    // After the await, restore and recheck the exact accepted state again.
    let counter =
        reserve_signal_nonce(state_store, &header.sender_actor_id, &context, minimum).await?;
    let (payload, barrier) = state_store.write(|store| {
        store.signal_sequence_store_context(&header.sender_actor_id)?;
        encrypt_signal_payload_with_reserved_nonce_in_store(
            store,
            secure_store,
            authority,
            header,
            material,
            plaintext,
            &context,
            counter,
        )
    })?;
    barrier.wait().await?;
    state_store.read(|store| {
        store.signal_sequence_store_context(&header.sender_actor_id)?;
        let snapshot = store
            .mls_checkpoint_for_scope(&header.scope_ref)
            .ok_or_else(|| anyhow::anyhow!("Signal scope lost its accepted MLS checkpoint"))?;
        anyhow::ensure!(
            snapshot.epoch == material.epoch
                && store
                    .mls_group_state_ref_for_scope(
                        &header.scope_ref,
                        &snapshot.group_id,
                        snapshot.epoch
                    )
                    .map_err(anyhow::Error::msg)?
                    .as_str()
                    == material.group_state_ref,
            "Signal scope changed while its durable reservation was committing"
        );
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(payload)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_signal_payload_with_reserved_nonce_in_store(
    state_store: &mut crate::state::LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    header: &SignalHeader,
    material: &SignalKeyMaterial,
    plaintext: &[u8],
    context: &arkret_sdk::AeadNonceContext,
    counter: u64,
) -> anyhow::Result<(
    arkret_wire::SignalEncryptedPayload,
    crate::state::LocalStatePersistBarrier,
)> {
    let realm_id = header.scope_ref.effective_scope_key()?;
    let SignalMlsSession {
        mut group,
        snapshot,
        snapshot_secret,
    } = restore_signal_mls_session(
        state_store,
        secure_store,
        &header.scope_ref,
        authority,
        &header.sender_device_id,
        material.epoch,
    )?;
    let accepted_group_state_ref = state_store
        .mls_group_state_ref_for_scope(&header.scope_ref, &group.group_id(), group.epoch())
        .map_err(anyhow::Error::msg)?;
    if material.group_state_ref != accepted_group_state_ref.as_str() {
        anyhow::bail!("Signal sender material does not name the accepted winning group state");
    }
    let key_ref = arkret_wire::SignalKeyRef {
        group_state_ref: material.group_state_ref.clone(),
    };
    let binding = arkret_wire::SignalAeadBinding {
        scope_ref: &header.scope_ref,
        sender_actor_id: &header.sender_actor_id,
        sender_endpoint: &arkret_wire::EndpointId::Device {
            device_id: header.sender_device_id.clone(),
        },
        authority_commit_id: &header.authority_commit_id,

        signal_class: header.signal_class,
        sent_at: header.sent_at,
        expires_at: header.expires_at,
        scheme: arkret_wire::signal::SIGNAL_AEAD_SCHEME,
        key_ref: &key_ref,
        purpose: arkret_wire::signal::SIGNAL_AEAD_PURPOSE,
        aead_profile: &material.aead_profile,
        epoch: material.epoch,
    };
    let sealed = group
        .encrypt_signal_payload_with_reserved_nonce(&binding, plaintext, context, counter)
        .map_err(|error| anyhow::anyhow!("seal Signal payload: {error}"))?;

    // Persist before the HTTP submit. A failed or uncertain request may skip a
    // nonce value, but it must never allow that value to be reused.
    let state = group
        .export_state_record()
        .map_err(|error| anyhow::anyhow!("export post-Signal MLS state: {error}"))?;
    let state_bytes = serde_json::to_vec(&state)
        .map_err(|error| anyhow::anyhow!("serialize post-Signal MLS state: {error}"))?;
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|error| anyhow::anyhow!("generate Signal snapshot salt: {error}"))?;
    let updated = snapshot
        .binding()
        .seal_now(
            realm_id,
            &state.group_id,
            state.epoch,
            &state_bytes,
            &snapshot_secret,
            &salt,
        )?
        .carry_epoch_started_at(&snapshot)
        .with_app_messages_observed(snapshot.app_messages_observed);
    let barrier = state_store
        .save_signal_mls_checkpoint(&header.scope_ref, updated)
        .map_err(anyhow::Error::msg)?;
    Ok((sealed.encrypted_payload, barrier))
}

/// Assemble the complete envelope and attach the sending device's proof.
///
/// `envelope_digest` covers everything except the proof, so it commits to the
/// ciphertext and the immutable header from which receivers reconstruct AAD.
pub fn seal_signal_envelope(
    header: SignalHeader,
    encrypted_payload: arkret_wire::SignalEncryptedPayload,
) -> anyhow::Result<arkret_wire::SignalEnvelope> {
    let signer = crate::event_signer::active_signer().ok_or_else(|| {
        anyhow::anyhow!("no active signer configured — cannot send a Signal without a device proof")
    })?;
    seal_signal_envelope_with_signer(header, encrypted_payload, signer.as_ref())
}

fn seal_signal_envelope_with_signer(
    header: SignalHeader,
    encrypted_payload: arkret_wire::SignalEncryptedPayload,
    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<arkret_wire::SignalEnvelope> {
    let verification_method = arkret_sdk::DidUrl::new(signer.verification_method().to_owned())
        .map_err(anyhow::Error::msg)?;
    let signer_did = arkret_sdk::Did::new(
        verification_method
            .as_str()
            .split_once('#')
            .map(|(controller, _)| controller)
            .ok_or_else(|| anyhow::anyhow!("signal signer method has no controller"))?
            .to_owned(),
    )?;
    if Some(&arkret_sdk::project_did_to_core_id(&signer_did)?)
        != header.sender_actor_id.signing_principal_id()
    {
        anyhow::bail!("signal signer does not control sender_actor_id");
    }
    let mut envelope = arkret_wire::SignalEnvelope {
        scope_ref: header.scope_ref,
        sender_actor_id: header.sender_actor_id,
        sender_endpoint: arkret_wire::EndpointId::Device {
            device_id: header.sender_device_id,
        },
        authority_commit_id: header.authority_commit_id,

        signal_class: header.signal_class,
        sent_at: header.sent_at,
        expires_at: header.expires_at,
        encrypted_payload,
        proof: arkret_wire::SignalProof {
            verification_method: verification_method.clone(),
            // `signal.md` §1: proof created_at MUST equal the outer sent_at.
            domain: None,
            audience: None,
            signature: None,
        },
    };
    let binding_bytes = envelope
        .proof_binding_bytes()
        .map_err(|error| anyhow::anyhow!("signal proof transcript failed: {error}"))?;
    use base64::Engine as _;
    envelope.proof.signature = Some(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            signer
                .sign_raw(&binding_bytes)
                .map_err(|error| anyhow::anyhow!("signal proof signing failed: {error}"))?,
        ),
    );
    envelope
        .validate_structural()
        .map_err(|error| anyhow::anyhow!("assembled signal envelope is invalid: {error}"))?;
    Ok(envelope)
}

/// Envelope fixtures for the receive-side tests of other modules.
///
/// Sealing a real Signal needs mutable persisted MLS state and its account
/// of a receive path does not have. These helpers therefore supply opaque
/// ciphertext and let [`seal_signal_envelope`] compute the envelope digest and
/// device proof exactly as production does. Only the AEAD body is fake; every
/// server-visible header and proof field is real.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Opaque ciphertext stand-in ready for [`seal_signal_envelope`].
    pub(crate) fn opaque_encrypted_payload() -> arkret_wire::SignalEncryptedPayload {
        arkret_wire::SignalEncryptedPayload {
            scheme: arkret_wire::signal::SIGNAL_AEAD_SCHEME.to_owned(),
            key_ref: arkret_wire::SignalKeyRef {
                group_state_ref: "ak:event:AZVgkcivLIz2PjwUcjuT5bTb6295nnowDbSQak0QfNCa".to_owned(),
            },
            purpose: arkret_wire::signal::SIGNAL_AEAD_PURPOSE.to_owned(),
            aead_profile: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned(),
            epoch: 4,
            nonce: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        }
    }

    /// A fully signed envelope plus the plaintext body a receiver would get
    /// out of it, using an explicit fixture signer so parallel tests cannot
    /// replace process-global account state between assembly and signing.
    pub(crate) fn sealed_signal(
        signer: &crate::event_signer::InksonEventSigner,
        payload: &SignalPayload,
        realm_id: &arkret_sdk::RealmId,
        actor_id: &arkret_sdk::DidCoreId,
        device_id: &arkret_sdk::DeviceId,
        sequence: SignalSequence,
    ) -> anyhow::Result<(arkret_wire::SignalEnvelope, Value)> {
        let sent_at = crate::clock::now_utc();
        let actor_id = crate::mls_api_helpers::local_account_actor_id(actor_id.as_str())?;
        let header = SignalHeader::new(
            arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            actor_id.clone(),
            device_id.clone(),
            arkret_sdk::StreamCommitId::from_digest([0xab; 32]),
            payload.signal_class(),
            sent_at,
        );
        let plaintext = payload.to_plaintext(&actor_id, sequence)?;
        let encrypted = opaque_encrypted_payload();
        let envelope = seal_signal_envelope_with_signer(header, encrypted, signer)?;
        Ok((envelope, serde_json::from_slice(&plaintext)?))
    }
}

#[cfg(test)]
mod tests;
