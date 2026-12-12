//! App-level call-signaling hub — the receive side of `ak.call.signal`.
//!
//! v1 removed the plaintext ephemeral bucket from Realm sync. Inbound call
//! signalling arrives on the Signal rail (`GET /_arkret/self/signal/subscribe`)
//! as encrypted `SignalEnvelope`s whose outer header exposes only the scope and
//! `signal_class`; `call_id`, `signal_kind` and the sender sequence exist only
//! after decryption.
//!
//! This module owns the cross-component plumbing that turns decrypted signals
//! into FSM/transport drive signals:
//!   * [`CallSignalHub`] is `provide_context`-ed once at the app root.
//!   * The Signal receive path calls [`route_decrypted_call_signals`], which dedups, sets
//!     `incoming_call` on a fresh `invite`, and queues every other signal type into the per-call
//!     inbox.
//!   * `CallPanel` (`views/call.rs`) pulls the hub via `use_context`, drains its `active_call_id`
//!     inbox in an effect, and applies each item to the `MediaTransport` / call FSM.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use glory::{Cage, Scope};

use crate::runtime::projection::AdmittedSignal;

/// Inbound invite presented to the user as a ring. Set on the hub when an
/// `invite` arrives for a call the local client has no active session for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingCallInfo {
    pub realm_id: String,
    pub call_id: String,
    /// Caller actor DID (`envelope.actor_id`).
    pub peer_actor: String,
    /// The caller's sending device id (`envelope.device_id`).
    pub sender_device: String,
    /// Invite requested video (`payload.data.media.video`).
    pub video: bool,
}

/// A non-invite signal queued for the active `CallPanel` to apply.
#[derive(Clone, Debug, PartialEq)]
pub struct CallSignalInboxItem {
    pub realm_id: String,
    pub call_id: String,
    pub sequence: u64,
    /// Canonical complete sender ActorId (`envelope.actor_id`).
    pub sender_actor: String,
    /// Sender device id (`envelope.device_id`).
    pub sender_device: String,
    pub signal: arkret_sdk::CallSignalData,
}

/// Dedup identity for a single inbound signal:
/// `(realm, call, sender_actor, sender_device, sequence)`. coland already delivers
/// once; this is the client-side belt-and-braces guard so a redelivered sync
/// frame (catchup overlap, reconnect replay) never double-drives the FSM.
pub type SignalDedupKey = (String, String, String, String, u64);
pub type SignalSeqKey = (String, String, String, String);

/// The cross-component signaling hub. Cloned cheaply (every field is a
/// `Signal`, which is `Copy`). Provided once at the app root and read by
/// `CallPanel` via `use_context`.
#[derive(Clone, Copy)]
pub struct CallSignalHub {
    /// Set when an inbound `invite` arrives and no active call owns it.
    /// Cleared by `CallPanel` once the ring is presented / answered, or when
    /// the call ends.
    pub incoming_call: Cage<Option<IncomingCallInfo>>,
    pub invitation_contexts: Cage<
        BTreeMap<
            String,
            (
                arkret_sdk::CallInvitationDeliveryView,
                arkret_sdk::SessionDescription,
            ),
        >,
    >,
    /// Per-call FIFO inbox of non-invite signals awaiting `CallPanel`.
    pub inbox: Cage<BTreeMap<String, VecDeque<CallSignalInboxItem>>>,
    /// Processed-signal dedup set.
    pub seen: Cage<BTreeSet<SignalDedupKey>>,
    /// Highest accepted sequence per `(realm, call, sender_actor, sender_device)`.
    pub last_seq: Cage<BTreeMap<SignalSeqKey, u64>>,
    /// Call ids the local client currently owns an active session for. An
    /// `invite` for a call already in this set is treated as a re-invite and
    /// does NOT raise a fresh ring.
    pub active_calls: Cage<BTreeSet<String>>,
}

impl CallSignalHub {
    /// Construct an empty hub. Call inside `use_context_provider`.
    pub fn new(scope: &Scope) -> Self {
        Self {
            incoming_call: scope.cage(None),
            invitation_contexts: scope.cage(BTreeMap::new()),
            inbox: scope.cage(BTreeMap::new()),
            seen: scope.cage(BTreeSet::new()),
            last_seq: scope.cage(BTreeMap::new()),
            active_calls: scope.cage(BTreeSet::new()),
        }
    }

    pub fn reset(&self) {
        self.incoming_call.revise(|value| *value = None);
        self.invitation_contexts.revise(BTreeMap::clear);
        self.inbox.revise(BTreeMap::clear);
        self.seen.revise(BTreeSet::clear);
        self.last_seq.revise(BTreeMap::clear);
        self.active_calls.revise(BTreeSet::clear);
    }

    /// Pop every queued item for `call_id` (FIFO), leaving the inbox entry
    /// empty. Used by `CallPanel`'s drain effect.
    pub fn drain_call(&mut self, call_id: &str) -> Vec<CallSignalInboxItem> {
        self.inbox.revise(|inbox| match inbox.get_mut(call_id) {
            Some(queue) => queue.drain(..).collect(),
            None => Vec::new(),
        })
    }

    /// Mark `call_id` as locally active (answered / placed) so a re-delivered
    /// `invite` does not re-ring, and clear a matching pending `incoming_call`.
    pub fn mark_active(&mut self, call_id: &str) {
        self.active_calls
            .revise(|calls| calls.insert(call_id.to_owned()));
        let clear = self
            .incoming_call
            .get()
            .as_ref()
            .is_some_and(|info| info.call_id == call_id);
        if clear {
            self.incoming_call.revise(|value| *value = None);
        }
    }

    /// Drop all per-call state (inbox + active flag) when a call ends.
    pub fn forget_call(&mut self, call_id: &str) {
        self.inbox.revise(|inbox| inbox.remove(call_id));
        self.invitation_contexts
            .revise(|contexts| contexts.remove(call_id));
        self.active_calls.revise(|calls| calls.remove(call_id));
        self.last_seq
            .revise(|sequences| sequences.retain(|key, _| key.1 != call_id));
        let clear = self
            .incoming_call
            .get()
            .as_ref()
            .is_some_and(|info| info.call_id == call_id);
        if clear {
            self.incoming_call.revise(|value| *value = None);
        }
    }
}

/// A decoded inbound `ak.call.signal` envelope, ready to route.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedCallSignal {
    pub realm_id: String,
    pub call_id: String,
    pub sequence: u64,
    pub sender_actor: String,
    pub sender_device: String,
    pub signal: arkret_sdk::CallSignalData,
}

/// Decode one already-decrypted call Signal.
///
/// Returns `None` when the plaintext is not an `ak.call.signal` body or omits
/// a required field. This product adapter is reached only from
/// [`garth::SignalReceiver`] after the envelope's structure, current sender
/// authority, proof, expiry, replay state and AEAD have all been admitted.
pub fn decode_call_signal(signal: &AdmittedSignal) -> Option<DecodedCallSignal> {
    // The closed profile the receiver already parsed. A call signal delivered
    // under any other profile is not a call signal, and `signal.md` §1.1
    // forbids recovering one by field name.
    let arkret_sdk::SignalPlaintext::CallSignal(body) = &signal.payload else {
        return None;
    };
    let arkret_sdk::ScopeRef::Realm { realm_id } = signal.scope_ref() else {
        return None;
    };
    let sender_endpoint = match signal.sender_endpoint() {
        arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id } => device_id.to_string(),
        arkret_sdk::SignalSequenceEndpoint::AgentKey { public_key_digest } => {
            public_key_digest.to_string()
        }
    };
    Some(DecodedCallSignal {
        realm_id: realm_id.as_str().to_owned(),
        call_id: body.call_id.as_str().to_owned(),
        sequence: body.sequence,
        sender_actor: signal.actor_id().to_string(),
        sender_device: sender_endpoint,
        signal: body.signal.clone(),
    })
}

/// Route every decoded call signal from one realm body into the hub:
/// dedup → `invite` raises `incoming_call` (when no active session owns the
/// call) → everything else queues into the per-call inbox.
///
/// `local_actor` is this device's canonical complete ActorId; signals this client itself
/// emitted on `local_device` are skipped. Other devices of the same Account
/// still deliver multi-device stop-ring and peer state.
///
/// Envelope admission belongs exclusively to [`garth::SignalReceiver`] and
/// Inkson's verified-governance receive gate. In particular, moderation has
/// already been evaluated independently against the Realm's current
/// governance authority before this product adapter is reached. A current server authz query
/// here would be a second, weaker authority source and could disagree with the
/// exact accepted bases that admitted the plaintext.
pub async fn route_decrypted_call_signals(
    hub: &mut CallSignalHub,
    signals: &[AdmittedSignal],
    local_actor: &str,
    local_device: &str,
) {
    for signal in signals {
        let Some(decoded) = decode_call_signal(signal) else {
            continue;
        };
        // Self-echo: skip verification + routing entirely (we trust our own
        // outbound frames and never resolve our own key here).
        if is_local_echo(&decoded, local_actor, local_device) {
            continue;
        }
        let context = if let arkret_sdk::CallSignalData::Invite(invite) = &decoded.signal {
            let Some(delivery) = signal.call_invitation.as_deref() else {
                continue;
            };
            if delivery
                .validate_for_envelope(
                    &delivery.request.envelope,
                    &delivery.invitation.holder_account_id,
                )
                .is_err()
            {
                continue;
            }
            Some((delivery.clone(), invite.offer.clone()))
        } else {
            None
        };
        if advance_signal_seq(hub, &decoded, local_actor, local_device) {
            route_decoded_signal(hub, decoded, local_actor, local_device, context);
        }
    }
}

fn is_local_echo(decoded: &DecodedCallSignal, local_actor: &str, local_device: &str) -> bool {
    !local_actor.is_empty()
        && !local_device.is_empty()
        && decoded.sender_actor == local_actor
        && decoded.sender_device == local_device
}

/// Current ring/active snapshot a routing decision is taken against. Pulled
/// out so the decision logic is a pure function, testable without a UI
/// runtime (which reactive `Cage` bindings require).
#[derive(Clone, Debug, Default)]
pub struct RouteState {
    /// call_id of the pending incoming ring, if any.
    pub ringing_call: Option<String>,
    /// Whether the ringing call (if any) has been answered on THIS device.
    pub ringing_answered_here: bool,
}

/// The action `route_decoded_signal` must apply to the hub for one signal.
#[derive(Clone, Debug, PartialEq)]
pub enum RouteDecision {
    /// Self-echo, duplicate, or a no-op re-invite — drop silently.
    Drop,
    /// Raise an incoming ring.
    Ring(IncomingCallInfo),
    /// Queue a non-invite signal into the per-call inbox.
    Enqueue(CallSignalInboxItem),
}

/// Pure routing decision for a single decoded signal. `is_duplicate` is the
/// dedup-set membership result (true ⇒ already processed), computed by the
/// caller against the hub's `seen` set. `local_actor` empty ⇒ no self-echo
/// filtering.
pub fn decide_route(
    decoded: &DecodedCallSignal,
    local_actor: &str,
    local_device: &str,
    is_duplicate: bool,
    state: &RouteState,
) -> RouteDecision {
    if is_local_echo(decoded, local_actor, local_device) {
        return RouteDecision::Drop;
    }
    if is_duplicate {
        return RouteDecision::Drop;
    }

    if let arkret_sdk::CallSignalData::Invite(invite) = &decoded.signal {
        let already_ringing = state.ringing_call.as_deref() == Some(decoded.call_id.as_str());
        // `ringing_answered_here` covers the active-session case the caller
        // folds in (a call this device owns is surfaced as answered-here).
        if already_ringing || state.ringing_answered_here {
            return RouteDecision::Drop;
        }
        return RouteDecision::Ring(IncomingCallInfo {
            realm_id: decoded.realm_id.clone(),
            call_id: decoded.call_id.clone(),
            peer_actor: decoded.sender_actor.clone(),
            sender_device: decoded.sender_device.clone(),
            video: invite.media.video,
        });
    }

    // An Answer or call_already_answered signal cannot establish the winning
    // device. The panel observes the accepted roster to resolve sibling rings.
    RouteDecision::Enqueue(CallSignalInboxItem {
        realm_id: decoded.realm_id.clone(),
        call_id: decoded.call_id.clone(),
        sequence: decoded.sequence,
        sender_actor: decoded.sender_actor.clone(),
        sender_device: decoded.sender_device.clone(),
        signal: decoded.signal.clone(),
    })
}

fn advance_signal_seq(
    hub: &mut CallSignalHub,
    decoded: &DecodedCallSignal,
    local_actor: &str,
    local_device: &str,
) -> bool {
    if is_local_echo(decoded, local_actor, local_device) {
        return true;
    }
    let key: SignalSeqKey = (
        decoded.realm_id.clone(),
        decoded.call_id.clone(),
        decoded.sender_actor.clone(),
        decoded.sender_device.clone(),
    );
    hub.last_seq.revise(|last_seq| {
        if last_seq
            .get(&key)
            .is_some_and(|prev| decoded.sequence <= *prev)
        {
            return false;
        }
        last_seq.insert(key, decoded.sequence);
        true
    })
}

/// Route a single decoded signal: compute the pure [`decide_route`] decision
/// against the hub's current state, then apply it to the hub Signals.
pub fn route_decoded_signal(
    hub: &mut CallSignalHub,
    decoded: DecodedCallSignal,
    local_actor: &str,
    local_device: &str,
    context: Option<(
        arkret_sdk::CallInvitationDeliveryView,
        arkret_sdk::SessionDescription,
    )>,
) {
    let key: SignalDedupKey = (
        decoded.realm_id.clone(),
        decoded.call_id.clone(),
        decoded.sender_actor.clone(),
        decoded.sender_device.clone(),
        decoded.sequence,
    );
    // Compute duplicate status and insert atomically: a self-echo never
    // reaches here as a duplicate (it is dropped first), so only genuine
    // routable signals consume a dedup slot.
    let is_self_echo = is_local_echo(&decoded, local_actor, local_device);
    let is_duplicate = if is_self_echo {
        false
    } else {
        !hub.seen.revise(|seen| seen.insert(key))
    };

    let ring_state = {
        let ringing = hub.incoming_call.get();
        let ringing_call = ringing.as_ref().map(|info| info.call_id.clone());
        let answered_here = hub
            .active_calls
            .with(|calls| calls.contains(&decoded.call_id));
        RouteState {
            ringing_call,
            ringing_answered_here: answered_here,
        }
    };

    match decide_route(
        &decoded,
        local_actor,
        local_device,
        is_duplicate,
        &ring_state,
    ) {
        RouteDecision::Drop => {}
        RouteDecision::Ring(info) => {
            if let Some(context) = context {
                hub.invitation_contexts
                    .revise(|values| values.insert(info.call_id.clone(), context));
                hub.incoming_call.revise(|value| *value = Some(info));
            }
        }
        RouteDecision::Enqueue(item) => {
            let call_id = item.call_id.clone();
            hub.inbox
                .revise(|inbox| inbox.entry(call_id).or_default().push_back(item));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const TEST_REALM: &str = "ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk";
    const TEST_CALL: &str = "ak:call:ASejwMK0oLxZuMdthmzN01YReWWY3mzf6iJafILErPab";
    const PEER_ACTOR: &str = "did:web:bob.example";
    const PEER_DEVICE: &str = "ak:device:01904100-0000-7000-8000-b0b0b0000001";

    /// A real signed `SignalEnvelope` and the plaintext body a receiver gets
    /// out of it.
    ///
    /// The pre-v1 fixture hand-wrote a plaintext wire envelope with
    /// `payload.{call_id,signal_kind,sequence}` on the header. That object no longer
    /// exists: `signal.md` §6 makes exactly those fields ciphertext, so the
    /// fixture now goes through the production sender path and the assertions
    /// move to the decrypted body.
    fn media(video: bool) -> arkret_sdk::CallMediaSelection {
        arkret_sdk::CallMediaSelection {
            audio: true,
            video,
            screen: Some(false),
        }
    }

    fn invite(video: bool) -> arkret_sdk::CallSignalData {
        arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
            lifetime_ms: 60_000,
            offer: arkret_sdk::SessionDescription {
                sdp_type: arkret_sdk::SessionDescriptionType::Offer,
                sdp: "v=0".to_owned(),
            },
            media: media(video),
        })
    }

    fn candidate() -> arkret_sdk::CallSignalData {
        arkret_sdk::CallSignalData::Candidate(arkret_sdk::CallCandidateSignalData {
            candidates: vec![arkret_sdk::IceCandidate {
                candidate: "candidate:1".to_owned(),
                sdp_mid: Some("0".to_owned()),
                sdp_m_line_index: Some(0),
            }],
        })
    }

    fn answer() -> arkret_sdk::CallSignalData {
        arkret_sdk::CallSignalData::Answer(arkret_sdk::CallAnswerSignalData {
            answer: arkret_sdk::SessionDescription {
                sdp_type: arkret_sdk::SessionDescriptionType::Answer,
                sdp: "v=0".to_owned(),
            },
            accepted_media: media(true),
        })
    }

    fn sealed_call_signal(
        seed: u8,
        actor: &str,
        device: &str,
        sequence: u64,
        signal: arkret_sdk::CallSignalData,
    ) -> (arkret_wire::SignalEnvelope, Value) {
        let signer = std::sync::Arc::new(crate::event_signer::build_ed25519_device_signer(
            [seed; 32], actor, device,
        ));
        crate::signal::test_support::sealed_signal(
            signer.as_ref(),
            &crate::signal::SignalPayload::CallSignal {
                call_id: arkret_sdk::CallId::new(TEST_CALL).unwrap(),
                sequence,
                signal,
            },
            &arkret_sdk::RealmId::new(TEST_REALM).unwrap(),
            &crate::mls_api_helpers::principal_core_id(actor).unwrap(),
            &arkret_sdk::DeviceId::new(device).unwrap(),
            crate::signal::SignalSequence::new(sequence),
        )
        .expect("fixture signal must seal")
    }

    /// Mirror the production receiver boundary: only a typed plaintext paired
    /// with its verified envelope-derived sequence domain reaches this product
    /// adapter. Invalid raw plaintext is rejected before this carrier exists.
    fn admitted_signal(
        envelope: &arkret_wire::SignalEnvelope,
        plaintext: Value,
    ) -> anyhow::Result<AdmittedSignal> {
        let bytes = arkret_sdk::canonical::canonical_json_bytes(&plaintext)?;
        Ok(AdmittedSignal {
            call_invitation: None,
            signer_verification_method: arkret_sdk::DidUrl::new("did:web:alice.example#device-1")
                .unwrap(),
            product_authority: None,
            authority_commit_id: envelope.authority_commit_id.clone(),

            domain: arkret_sdk::SignalSequenceDomain::from_verified_envelope(envelope, None)?,
            payload: garth::open_signal_plaintext(&bytes)?,
            expires_at: envelope.expires_at,
        })
    }

    #[test]
    fn decodes_invite_and_video_flag() {
        let (envelope, plaintext) =
            sealed_call_signal(41, PEER_ACTOR, PEER_DEVICE, 1, invite(true));

        let admitted = admitted_signal(&envelope, plaintext).expect("admitted fixture");
        let decoded = decode_call_signal(&admitted).expect("decodes");

        assert!(matches!(
            decoded.signal,
            arkret_sdk::CallSignalData::Invite(_)
        ));
        assert_eq!(decoded.call_id, TEST_CALL);
        assert_eq!(decoded.sender_actor, envelope.sender_actor_id.to_string());
        assert_eq!(decoded.sender_device, PEER_DEVICE);
        assert_eq!(decoded.realm_id, TEST_REALM);
        assert!(matches!(
            decoded.signal,
            arkret_sdk::CallSignalData::Invite(ref data) if data.media.video
        ));
    }

    #[test]
    fn call_product_does_not_convert_sidecar_to_its_realm_id() {
        let (mut envelope, plaintext) =
            sealed_call_signal(42, PEER_ACTOR, PEER_DEVICE, 2, candidate());
        // This fixture exercises only the product boundary. No envelope is
        // signed, delivered or admitted as a Sidecar Signal by this test.
        envelope.scope_ref = arkret_sdk::ScopeRef::Sidecar {
            realm_id: arkret_sdk::RealmId::new(TEST_REALM).unwrap(),
            sidecar_id: arkret_sdk::SidecarId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [41; 32],
            )),
        };
        let admitted = admitted_signal(&envelope, plaintext).expect("typed product fixture");
        assert!(decode_call_signal(&admitted).is_none());
    }

    /// Restates `decodes_canonical_ephemeral_container`: there is no
    /// `body.ephemeral.events[]` container in v1 sync, so the surviving
    /// assertion is that the dedupe sequence survives the plaintext boundary.
    #[test]
    fn decoded_signal_carries_the_in_ciphertext_sequence() {
        let (envelope, plaintext) = sealed_call_signal(42, PEER_ACTOR, PEER_DEVICE, 2, candidate());

        let admitted = admitted_signal(&envelope, plaintext).expect("admitted fixture");
        let decoded = decode_call_signal(&admitted).expect("decodes");

        assert!(matches!(
            decoded.signal,
            arkret_sdk::CallSignalData::Candidate(_)
        ));
        assert_eq!(decoded.sequence, 2);
        // The outer header exposes only the scope and the class — never the
        // call id or the signal kind (`signal.md` §6).
        let header = serde_json::to_value(&envelope).unwrap();
        assert!(header.get("call_id").is_none());
        assert!(header.get("signal_kind").is_none());
        assert_eq!(header["signal_class"], "session");
    }

    #[test]
    fn decode_skips_plaintext_that_is_not_a_call_signal() {
        let (envelope, _) = sealed_call_signal(43, PEER_ACTOR, PEER_DEVICE, 1, invite(false));

        // A typed body from another registered profile is not a call signal.
        let typing = admitted_signal(
            &envelope,
            json!({
                "kind": "ak.typing",
                "payload_sequence": "1",
                "strand_id": "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0",
                "typing": true,
                "ttl_ms": 30_000
            }),
        )
        .expect("typing fixture is a registered Signal plaintext");
        assert!(decode_call_signal(&typing).is_none());
        // A call body whose signal_kind is outside the canonical enum is
        // rejected by the closed-profile parser before the product adapter.
        assert!(
            admitted_signal(
                &envelope,
                json!({
                    "kind": "ak.call.signal",
                    "call_id": TEST_CALL,
                    "signal_kind": "sdp_offer",
                    "payload_sequence": "1"
                })
            )
            .is_err()
        );
    }

    fn decoded(signal: arkret_sdk::CallSignalData, sequence: u64) -> DecodedCallSignal {
        DecodedCallSignal {
            realm_id: "ak:realm:r".into(),
            call_id: "ak:call:1".into(),
            sequence,
            sender_actor: "did:web:bob".into(),
            sender_device: "dev-b".into(),
            signal,
        }
    }

    #[test]
    fn invite_decides_ring_then_dedup_drops() {
        let d = decoded(invite(true), 1);
        let fresh = RouteState::default();
        match decide_route(&d, "did:web:alice", "dev-a", false, &fresh) {
            RouteDecision::Ring(info) => {
                assert_eq!(info.call_id, "ak:call:1");
                assert_eq!(info.peer_actor, "did:web:bob");
                assert!(info.video);
            }
            other => panic!("expected Ring, got {other:?}"),
        }
        // Duplicate (already in `seen`) → dropped even with fresh ring state.
        assert_eq!(
            decide_route(&d, "did:web:alice", "dev-a", true, &fresh),
            RouteDecision::Drop
        );
    }

    #[test]
    fn non_invite_enqueues() {
        let d = decoded(candidate(), 2);
        match decide_route(&d, "did:web:alice", "dev-a", false, &RouteState::default()) {
            RouteDecision::Enqueue(item) => {
                assert!(matches!(
                    item.signal,
                    arkret_sdk::CallSignalData::Candidate(_)
                ));
                assert_eq!(item.call_id, "ak:call:1");
            }
            other => panic!("expected Enqueue, got {other:?}"),
        }
    }

    #[test]
    fn self_echo_dropped() {
        let mut d = decoded(answer(), 1);
        d.sender_actor = "did:web:alice".into();
        d.sender_device = "dev-a".into();
        assert_eq!(
            decide_route(&d, "did:web:alice", "dev-a", false, &RouteState::default()),
            RouteDecision::Drop
        );
    }

    #[test]
    fn full_account_echo_filter_keeps_other_devices_and_stations() {
        let actor = |station: &str| {
            arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                "ak:did_core:web:alice.example".parse().unwrap(),
                station.parse().unwrap(),
            ))
            .to_string()
        };
        let local = actor("ak:did_core:web:station-a.example");
        let mut d = decoded(answer(), 1);
        d.sender_actor = local.clone();
        let state = RouteState {
            ringing_call: Some(d.call_id.clone()),
            ringing_answered_here: false,
        };
        assert!(matches!(
            decide_route(&d, &local, "dev-a", false, &state),
            RouteDecision::Enqueue(_)
        ));
        d.sender_device = "dev-a".into();
        d.sender_actor = actor("ak:did_core:web:station-b.example");
        assert!(matches!(
            decide_route(&d, &local, "dev-a", false, &state),
            RouteDecision::Enqueue(_)
        ));
        d.sender_actor = local.clone();
        assert_eq!(
            decide_route(&d, &local, "dev-a", false, &state),
            RouteDecision::Drop
        );
    }

    #[test]
    fn invite_for_active_call_does_not_ring() {
        let d = decoded(invite(false), 9);
        let state = RouteState {
            ringing_call: None,
            ringing_answered_here: true,
        };
        assert_eq!(
            decide_route(&d, "did:web:alice", "dev-a", false, &state),
            RouteDecision::Drop
        );
    }

    #[test]
    fn candidate_answer_while_ringing_preserves_ring() {
        let d = decoded(answer(), 5);
        let state = RouteState {
            ringing_call: Some("ak:call:1".into()),
            ringing_answered_here: false,
        };
        assert!(matches!(
            decide_route(&d, "did:web:alice", "dev-a", false, &state),
            RouteDecision::Enqueue(_)
        ));
    }

    #[test]
    fn garth_admitted_call_routes_without_a_second_proof_gate() {
        let actor = "did:web:caller.example";
        let device = "ak:device:01904100-0000-7000-8000-ca11e1000001";
        let (envelope, plaintext) = sealed_call_signal(71, actor, device, 1, invite(true));

        // The product adapter receives only the envelope-derived identity and
        // already-opened body. Cryptographic admission was completed by garth.
        let admitted = admitted_signal(&envelope, plaintext).expect("admitted fixture");
        let decoded = decode_call_signal(&admitted).expect("decodes");
        match decide_route(
            &decoded,
            "did:web:me",
            "dev-a",
            false,
            &RouteState::default(),
        ) {
            RouteDecision::Ring(info) => {
                assert_eq!(info.peer_actor, envelope.sender_actor_id.to_string())
            }
            other => panic!("expected Ring, got {other:?}"),
        }
    }

    #[test]
    fn answer_after_local_accept_enqueues_not_clears() {
        // Once this device answered (`ringing_answered_here`), a peer answer
        // (SDP path) must reach the inbox, not clear a ring.
        let d = decoded(answer(), 5);
        let state = RouteState {
            ringing_call: Some("ak:call:1".into()),
            ringing_answered_here: true,
        };
        assert!(matches!(
            decide_route(&d, "did:web:alice", "dev-a", false, &state),
            RouteDecision::Enqueue(_)
        ));
    }
}
