//! Real RTC media wiring (`media-service-binding.md`).
//!
//! This module is the single source of truth for joining a call's media
//! plane. The flow is:
//!
//! 1. **CALL-1** — `media_token_exchange` POSTs `ak.self.call.media_token.exchange.issue.v1` to
//!    coland's `/_arkret/self/calls/media-tokens/issue`, then anchors + verifies the response via
//!    [`arkret_signatures::media::verify_call_media_token_outcome`] (issuer anchoring, ≤600s TTL,
//!    six-tuple binding).
//! 2. **ICE** — `ice_config` POSTs to `/_arkret/self/calls/ice-configurations/resolve` and runs
//!    [`arkret_signatures::media::verify_ice_config_outcome`] (issuer anchoring, TURN credential
//!    privacy, refresh-lead invariants).
//! 3. **MEDIA-1** — the SFrame frame key is derived from the live MLS exporter via
//!    [`arkret_crypto::sframe::derive_frame_key`]. Any non-MLS key source is unrepresentable: the
//!    helper only accepts an [`arkret_crypto::sframe::MlsExporterSource`], so a backend KMS key can
//!    never be installed (fail-closed → `e2ee_key_source_unauthorised`).
//!
//! The platform RTC transport (`crate::rtc_transport`) consumes the
//! verified [`JoinedMediaSession`] this module returns: connect URL,
//! backend token, ICE servers, and the SFrame key bytes.

/// Stable label registered on the `ak.profile.media_service_binding.v1`
/// profile for the SFrame frame key derivation (`media-service-binding.md
/// §8.1`). Re-exported from the SDK so the renderer pins exactly one value.
pub use arkret_crypto::call_recording::handoff::CaptureDekBinding;
use arkret_crypto::sframe::{FrameKeyContext, MlsExporterSource, derive_frame_key};
use arkret_sdk::{
    CallId, CallMediaDesiredMedia, CallMediaParticipantBinding, CallMediaTokenExchangeRequestBody,
    CallMediaTokenExchangeResponseBody, DeviceId, DidCoreId, MediaBackendKind, MediaBackendToken,
    MediaIceConfigurationRequestBody, MediaIceMode, MlsGovernanceBindingPayload,
    PlaintextDataClassKind, PlaintextVisibleService, ScopeRef,
};
use arkret_signatures::media::{
    IceConfig, MediaServiceAnchors, call_media_token_exchange, verify_call_media_token_outcome,
    verify_ice_config_outcome,
};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

use super::service_route::VerifiedMediaBinding;
use crate::transport::TransportClient;

/// Spec-mandated TTL ceiling for media tokens
/// (`ak.self.call.media_token.exchange.issue.v1`). Coland defaults to 300s; the
/// ceiling is 600s.
pub const MEDIA_TOKEN_TTL_MAX_SECS: u64 = arkret_sdk::MEDIA_TOKEN_TTL_MAX_SECS;

/// Error reasons surfaced by the RTC client integration. These map 1:1
/// to the error code enum landed in arkret round R3 (§0.7).
///
/// Toast layer copy is keyed by `error.call.<wire>` (see `i18n.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcClientError {
    /// Focus selected by the client is not usable by this client build.
    /// Renderer MUST display a failure card with "Retry" + "Leave call"
    /// — no silent fallback to a different focus.
    FocusUnavailableForClient,
    /// Server-reported focus disagrees with the call-state commit.
    FocusMismatch,
    /// `settings.media_service.foci[].type` not one of the five
    /// canonical enums (`livekit | mediasoup | janus | arkret_native
    /// | moq_relay`).
    UnknownFocusType,
    /// Token issuer kid does not resolve to the current
    /// `settings.media_service.service_id`.
    TokenIssuerUnauthorised,
    /// `participant_binding` failed signature / TTL / tuple validation.
    ParticipantBindingInvalid,
    /// SFU reported a `ParticipantConnected` whose identity is not in the
    /// effective `ak.component.call.roster.v1` OR-Set. Receiver MUST fail closed.
    ParticipantIdUnrecognised,
    /// Frame key source was not the MLS Exporter. Any backend-supplied
    /// key (e.g. LiveKit-side key vault) is rejected.
    E2eeKeySourceUnauthorised,
    /// Egress destination is not a Arkret-authenticated blob upload.
    /// Recording is refused.
    RecordingArtifactPipelineBypassed,
    /// Transcription artifact was produced outside the Arkret blob pipeline.
    TranscriptionArtifactPipelineBypassed,
    /// `settings.media_service` is not covered by the current epoch's MLS
    /// governance binding, so issuer anchoring must not proceed.
    MediaServiceBindingUncovered,
    /// The Realm policy did not authorize this media service to see
    /// plaintext media.
    MediaPlaintextServiceNotAuthorised,
    /// A decrypting media join was attempted before the client displayed the
    /// prominent plaintext-service warning and recorded the user's explicit
    /// confirmation.
    MediaPlaintextWarningRequired,
    /// The local MLS governance binding does not cover the current media
    /// plaintext / policy cell values.
    MlsGovernanceBindingStale,
    /// Desktop (native) build has no real media transport: this milestone
    /// ships without a bundled libwebrtc / LiveKit-Rust stack, so there is
    /// no RTP path. The call surface MUST surface this as "desktop calling
    /// is not ready yet" and keep the call FSM out of `Connected` — it never
    /// pretends a media session connected. This is a client-only reason; it
    /// never originates from a coland wire `code`.
    DesktopMediaUnavailable,
}

impl RtcClientError {
    /// Wire-form error code (matches the coland HTTP `code` field).
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::FocusUnavailableForClient => "focus_unavailable_for_client",
            Self::FocusMismatch => "focus_mismatch",
            Self::UnknownFocusType => "unknown_focus_type",
            Self::TokenIssuerUnauthorised => "token_issuer_unauthorised",
            Self::ParticipantBindingInvalid => "participant_binding_invalid",
            Self::ParticipantIdUnrecognised => "participant_id_unrecognised",
            Self::E2eeKeySourceUnauthorised => "e2ee_key_source_unauthorised",
            Self::RecordingArtifactPipelineBypassed => "recording_artifact_pipeline_bypassed",
            Self::TranscriptionArtifactPipelineBypassed => {
                "transcription_artifact_pipeline_bypassed"
            }
            Self::MediaServiceBindingUncovered => "media_service_binding_uncovered",
            Self::MediaPlaintextServiceNotAuthorised => "media_plaintext_service_not_authorised",
            Self::MediaPlaintextWarningRequired => "media_plaintext_warning_required",
            Self::MlsGovernanceBindingStale => "mls_governance_binding_stale",
            Self::DesktopMediaUnavailable => "desktop_media_unavailable",
        }
    }

    /// i18n key for the user-facing toast string.
    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::FocusUnavailableForClient => "error.call.focus_unavailable_for_client",
            Self::FocusMismatch => "error.call.focus_mismatch",
            Self::UnknownFocusType => "error.call.unknown_focus_type",
            Self::TokenIssuerUnauthorised => "error.call.token_issuer_unauthorised",
            Self::ParticipantBindingInvalid => "error.call.participant_binding_invalid",
            Self::ParticipantIdUnrecognised => "error.call.participant_id_unrecognised",
            Self::E2eeKeySourceUnauthorised => "error.call.e2ee_key_source_unauthorised",
            Self::RecordingArtifactPipelineBypassed => {
                "error.call.recording_artifact_pipeline_bypassed"
            }
            Self::TranscriptionArtifactPipelineBypassed => {
                "error.call.transcription_artifact_pipeline_bypassed"
            }
            Self::MediaServiceBindingUncovered => "error.call.media_service_binding_uncovered",
            Self::MediaPlaintextServiceNotAuthorised => {
                "error.call.media_plaintext_service_not_authorised"
            }
            Self::MediaPlaintextWarningRequired => "error.call.media_plaintext_warning_required",
            Self::MlsGovernanceBindingStale => "error.call.mls_governance_binding_stale",
            Self::DesktopMediaUnavailable => "error.call.desktop_media_unavailable",
        }
    }

    /// Parses a coland error `code` string into a typed [`RtcClientError`].
    /// Returns `None` for codes outside the media binding set —
    /// callers should fall back to the generic error path.
    pub fn from_wire(code: &str) -> Option<Self> {
        Some(match code {
            "focus_unavailable_for_client" => Self::FocusUnavailableForClient,
            "focus_mismatch" => Self::FocusMismatch,
            "unknown_focus_type" => Self::UnknownFocusType,
            "token_issuer_unauthorised" => Self::TokenIssuerUnauthorised,
            "participant_binding_invalid" => Self::ParticipantBindingInvalid,
            "participant_id_unrecognised" => Self::ParticipantIdUnrecognised,
            "e2ee_key_source_unauthorised" => Self::E2eeKeySourceUnauthorised,
            "recording_artifact_pipeline_bypassed" => Self::RecordingArtifactPipelineBypassed,
            "transcription_artifact_pipeline_bypassed" => {
                Self::TranscriptionArtifactPipelineBypassed
            }
            "media_service_binding_uncovered" => Self::MediaServiceBindingUncovered,
            "media_plaintext_service_not_authorised" => Self::MediaPlaintextServiceNotAuthorised,
            "media_plaintext_warning_required" => Self::MediaPlaintextWarningRequired,
            "mls_governance_binding_stale" => Self::MlsGovernanceBindingStale,
            "desktop_media_unavailable" => Self::DesktopMediaUnavailable,
            _ => return None,
        })
    }

    /// Map a coland API error into the typed reason, classifying the
    /// wire `code` carried by the error envelope. Unknown codes collapse
    /// to [`Self::ParticipantBindingInvalid`] so the renderer still fails
    /// closed instead of silently joining.
    fn from_api_error(error: &anyhow::Error) -> Self {
        if let Some(api_error) = error.downcast_ref::<crate::api_error::TransportClientError>()
            && let Some(typed) = Self::from_wire(api_error.error.code())
        {
            return typed;
        }
        Self::ParticipantBindingInvalid
    }
}

/// What media tracks the joining device intends to publish. Forwarded to
/// coland in the token-exchange request so the focus can pre-allocate
/// publisher slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesiredMedia {
    pub audio: bool,
    pub video: bool,
    pub screen: bool,
}

impl DesiredMedia {
    pub fn audio_video() -> Self {
        Self {
            audio: true,
            video: true,
            screen: false,
        }
    }

    pub fn audio_only() -> Self {
        Self {
            audio: true,
            video: false,
            screen: false,
        }
    }

    fn into_wire(self) -> CallMediaDesiredMedia {
        CallMediaDesiredMedia {
            audio: Some(self.audio),
            video: Some(self.video),
            screen: Some(self.screen),
        }
    }
}

/// Parameters identifying the local participant joining a call's media
/// plane. All ids are canonical protocol ids (`ak:realm:…`, `ak:call:…`,
/// `did:…`, `ak:device:…`).
#[derive(Clone, Debug)]
pub struct MediaJoinRequest {
    pub account_id: arkret_sdk::AccountId,
    pub join_context: Option<arkret_sdk::CallMediaJoinContext>,
    pub realm_id: String,
    pub call_id: String,
    pub actor_id: String,
    pub device_id: String,
    pub focus_handle: String,
    pub epoch_id: u64,
    pub desired_media: DesiredMedia,
    /// Stable media-service identities anchored by the realm's current
    /// `settings.media_service.service_id`. The SFU token issuer must
    /// resolve to one of these; an empty set fails closed.
    pub media_service_ids: Vec<String>,
    /// Evaluator-produced route material for every accepted stable service
    /// identity. A DID, DID document, URL or generic principal
    /// resolution is intentionally not accepted at this boundary.
    pub verified_media_bindings: Vec<VerifiedMediaBinding>,
    /// Local evidence that the selected `settings.media_service` event is
    /// covered by the current MLS governance binding. SFU issuer anchors
    /// are not trusted until this verifies.
    pub governance_evidence: Option<MediaGovernanceEvidence>,
    /// Whether the selected media role asks the service to receive plaintext
    /// frame keys. This is an intent bit, never authority: when true, all
    /// three canonical plaintext-media gates must pass before token exchange
    /// or frame-key publication. Keeping the intent independent from the
    /// accepted policy is what lets the client reject a backend downgrade
    /// attempt instead of silently treating an unauthorized request as an
    /// opaque relay.
    pub media_service_decryption_requested: bool,
}

impl MediaJoinRequest {
    fn typed_ids(&self) -> Result<TypedJoinIds, RtcClientError> {
        let scope = crate::transport::media::call_scope::parent_scope(&self.realm_id)
            .map_err(|_| RtcClientError::FocusMismatch)?;
        let call_id =
            CallId::new(self.call_id.clone()).map_err(|_| RtcClientError::FocusMismatch)?;
        let actor_id = crate::mls_api_helpers::principal_core_id(&self.actor_id)
            .map_err(|_| RtcClientError::FocusMismatch)?;
        if actor_id != self.account_id.principal_id {
            return Err(RtcClientError::ParticipantBindingInvalid);
        }
        let device_id =
            DeviceId::new(self.device_id.clone()).map_err(|_| RtcClientError::FocusMismatch)?;
        Ok(TypedJoinIds {
            scope,
            call_id,
            device_id,
        })
    }

    fn media_service_core_ids(&self) -> Result<Vec<DidCoreId>, RtcClientError> {
        let ids = self
            .media_service_ids
            .iter()
            .map(|service_id| DidCoreId::new(service_id.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
        if ids.is_empty() {
            // Fail closed: with no anchored media service we cannot trust
            // any issuer kid.
            return Err(RtcClientError::TokenIssuerUnauthorised);
        }
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        if unique.len() != ids.len() {
            return Err(RtcClientError::TokenIssuerUnauthorised);
        }
        Ok(ids)
    }

    fn anchors(&self) -> Result<MediaServiceAnchors, RtcClientError> {
        let ids = self.media_service_core_ids()?;
        let scope = crate::transport::media::call_scope::parent_scope(&self.realm_id)
            .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
        verified_binding_anchors(
            &self.account_id,
            &scope,
            &ids,
            &self.verified_media_bindings,
        )
    }

    fn verify_governance_evidence(&self) -> Result<(), RtcClientError> {
        let evidence = self
            .governance_evidence
            .as_ref()
            .ok_or(RtcClientError::MediaServiceBindingUncovered)?;
        evidence.verify_for_join(self)
    }
}

/// Consume only a fresh result bound to the exact active own-Station session.
pub fn verified_binding_anchors(
    account: &arkret_sdk::AccountId,
    scope: &ScopeRef,
    ids: &[DidCoreId],
    bindings: &[VerifiedMediaBinding],
) -> Result<MediaServiceAnchors, RtcClientError> {
    if ids.is_empty() || bindings.len() != ids.len() {
        return Err(RtcClientError::TokenIssuerUnauthorised);
    }
    let mut routes = Vec::new();
    for service in ids {
        let binding = bindings
            .iter()
            .find(|bound| bound.request().1 == *service)
            .ok_or(RtcClientError::TokenIssuerUnauthorised)?;
        if binding.session().account_id() != account {
            return Err(RtcClientError::TokenIssuerUnauthorised);
        }
        let value = binding
            .value()
            .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
        value
            .validate_for_request(&binding.request().0, service)
            .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
        if &value.scope_ref != scope || !value.is_reusable_at(arkret_canonical::Timestamp::now()) {
            return Err(RtcClientError::TokenIssuerUnauthorised);
        }
        routes.push((service.clone(), value.route.did.clone()));
    }
    let mut anchors =
        MediaServiceAnchors::new(routes).map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
    for binding in bindings {
        for key in &binding
            .value()
            .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?
            .signing_keys
        {
            let bytes = arkret_sdk::canonical::base64url_decode(&key.public_key_base64url)
                .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
            let bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
            anchors
                .insert_key(
                    key.verification_method.as_str().to_owned(),
                    VerifyingKey::from_bytes(&bytes)
                        .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?,
                )
                .map_err(|_| RtcClientError::TokenIssuerUnauthorised)?;
        }
    }
    Ok(anchors)
}

#[derive(Clone, Debug)]
pub struct MediaGovernanceEvidence {
    pub is_sidecar: bool,
    pub governance_binding: MlsGovernanceBindingPayload,
    pub media_service_payload: Value,
    pub policy_bundle_payload: Option<Value>,
    pub plaintext_visible_services: Option<Vec<PlaintextVisibleService>>,
    pub media_plaintext_ui_confirmed: bool,
}

impl MediaGovernanceEvidence {
    pub fn media_service_decrypts_enabled(&self) -> bool {
        policy_media_service_decrypts(self.policy_bundle_payload.as_ref())
    }

    fn verify_for_join(&self, request: &MediaJoinRequest) -> Result<(), RtcClientError> {
        if self.governance_binding.next_epoch() != request.epoch_id {
            return Err(RtcClientError::MlsGovernanceBindingStale);
        }
        let service_id = media_service_payload_service_id(&self.media_service_payload)
            .ok_or(RtcClientError::MediaServiceBindingUncovered)?;
        if !request
            .media_service_ids
            .iter()
            .any(|did| did == service_id)
        {
            return Err(RtcClientError::TokenIssuerUnauthorised);
        }
        if !media_service_payload_has_focus(&self.media_service_payload, &request.focus_handle) {
            return Err(RtcClientError::FocusMismatch);
        }

        if request.media_service_decryption_requested {
            if self.is_sidecar || !matches!(request.typed_ids()?.scope, ScopeRef::Realm { .. }) {
                return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
            }
            self.verify_plaintext_media_authorization(service_id)?;
        }
        Ok(())
    }

    fn verify_plaintext_media_authorization(&self, service_id: &str) -> Result<(), RtcClientError> {
        if !self.media_service_decrypts_enabled() {
            return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
        }
        let plaintext_payload = self
            .plaintext_visible_services
            .as_ref()
            .ok_or(RtcClientError::MediaPlaintextServiceNotAuthorised)?;
        let service_id = DidCoreId::new(service_id.to_owned())
            .map_err(|_| RtcClientError::MediaPlaintextServiceNotAuthorised)?;
        let now = arkret_canonical::Timestamp::now();
        let authorized = plaintext_payload.iter().any(|service| {
            service.service_id == service_id
                && service.expires_at.is_none_or(|exp| exp > now)
                && service
                    .data_classes
                    .iter()
                    .any(|class| matches!(class, PlaintextDataClassKind::MediaPlaintext))
        });
        if !authorized {
            return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
        }
        if !self.media_plaintext_ui_confirmed {
            return Err(RtcClientError::MediaPlaintextWarningRequired);
        }

        Ok(())
    }
}

/// A successful pass through the media join's production governance gate.
///
/// The value is intentionally opaque: callers cannot construct it without
/// validating the current Realm policy, the exact SFU DID allowlist entry and
/// the per-join plaintext warning acknowledgement. The real join path retains
/// this authorization across token and ICE verification, then uses it at the
/// single frame-key publication point.
#[derive(Debug)]
pub struct AuthorizedMediaJoin<'a> {
    request: &'a MediaJoinRequest,
    ids: TypedJoinIds,
}

impl AuthorizedMediaJoin<'_> {
    /// Publish one MLS-exporter frame key to the verified media transport.
    ///
    /// Refused joins never obtain this value and therefore cannot reach the
    /// exporter. A successful call evaluates the exporter exactly once for
    /// the local sender at this boundary.
    pub fn publish_frame_key(
        &self,
        mls_exporter: &impl MlsExporterSource,
        participant_id: &str,
        roster_device_id: &DeviceId,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RtcClientError> {
        let participant_id = arkret_wire::RtcParticipantId::new(participant_id.to_owned())
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?;
        let frame_context = FrameKeyContext::Focus {
            scope_ref: self.ids.scope.clone(),
            call_id: self.ids.call_id.clone(),
            focus_handle: self.request.focus_handle.clone(),
            epoch_id: self.request.epoch_id,
            participant_id,
            endpoint: arkret_wire::EndpointId::Device {
                device_id: roster_device_id.clone(),
            },
        };
        derive_frame_key(mls_exporter, &frame_context)
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)
    }
}

/// Validate the production join preconditions before any token request or
/// media-key publication occurs.
pub fn authorize_media_join(
    request: &MediaJoinRequest,
) -> Result<AuthorizedMediaJoin<'_>, RtcClientError> {
    let ids = request.typed_ids()?;
    request.verify_governance_evidence()?;
    Ok(AuthorizedMediaJoin { request, ids })
}

fn media_service_payload_service_id(payload: &Value) -> Option<&str> {
    payload.get("service_id").and_then(Value::as_str)
}

fn media_service_payload_has_focus(payload: &Value, focus_handle: &str) -> bool {
    payload
        .get("foci")
        .and_then(Value::as_array)
        .map(|foci| {
            foci.iter().any(|focus| {
                focus.get("focus_handle").and_then(Value::as_str) == Some(focus_handle)
            })
        })
        .unwrap_or(false)
}

fn policy_media_service_decrypts(payload: Option<&Value>) -> bool {
    payload
        .and_then(|value| {
            value
                .get("media_service_decryption_allowed")
                .or_else(|| value.pointer("/components/media_service_decryption_allowed"))
                .or_else(|| value.pointer("/media/media_service_decryption_allowed"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[derive(Debug)]
struct TypedJoinIds {
    scope: ScopeRef,
    call_id: CallId,
    device_id: DeviceId,
}

/// The verified, ready-to-connect media session. Everything here has
/// passed issuer anchoring + TTL + tuple binding; the SFrame key is the
/// MLS-exporter-derived secret the transport installs into its
/// keyprovider.
#[derive(Clone, Debug)]
pub struct JoinedMediaSession {
    pub actor_id: arkret_sdk::ActorId,
    /// SFU backend type (`livekit` / `mediasoup` / …) — already checked
    /// against [`ALLOWED_FOCUS_TYPES`].
    pub backend_kind: String,
    /// Authoritative focus handle echoed by the token issuer.
    pub focus_handle: String,
    /// Backend WebSocket connect URL (e.g. LiveKit `wss://…`).
    pub connect_url: String,
    /// Opaque backend join token (LiveKit JWT, etc.).
    pub backend_token: String,
    /// SFU-local participant identity, cross-checked against the effective
    /// `ak.component.call.roster.v1` OR-Set on `ParticipantConnected`.
    pub participant_id: String,
    /// Token issuer's signed tuple for the local participant. The call
    /// controller joins this into `ak.component.call.roster.v1` before
    /// connecting the SFU so remote streams have a durable roster to check.
    pub participant_binding: CallMediaParticipantBinding,
    /// Verified ICE configuration (STUN/TURN + turn_required + ttl).
    pub ice_config: IceConfig,
    /// 32-byte SFrame frame key derived from the MLS exporter
    /// (`ak-rtc-frame-key/v1`). Installed as the E2EE keyprovider seed.
    /// Key material — kept [`zeroize::Zeroizing`] so it is wiped on drop.
    pub frame_key: zeroize::Zeroizing<Vec<u8>>,
    /// `desired_media` echoed for the transport's publisher setup.
    pub desired_media: DesiredMedia,
    /// Local participant's own `device_id` — bound into the local sender's
    /// SFrame [`FrameKeyContext`] (`media-service-binding.md` §8.1) and used to
    /// build the per-sender key install so peers can recompute it.
    pub device_id: String,
    /// Static SFrame context fields shared by every sender in this call leg:
    /// `realm_id`, `call_id`, `focus_id`, and the MLS `epoch_id`. A remote
    /// sender's key is the same MLS group exporter (same epoch) evaluated over
    /// the remote sender's `(participant_id, device_id)`.
    pub realm_id: String,
    pub call_id: String,
    pub epoch_id: u64,
}

/// Per-sender SFrame key derivation for a joined call leg.
///
/// Every member of the call shares the same MLS group exporter secret at a
/// given epoch, so any member can reproduce *another* sender's frame key by
/// evaluating the exporter over that sender's
/// `Context = canonical_json({scope_ref, call_id, focus_id, epoch_id,
/// participant_id, device_id})` (`media-service-binding.md` §8.1). This
/// is what lets the receiver install the remote sender's key and decrypt its
/// frames — without it, two members each only know their own key and can never
/// decrypt each other.
///
/// The deriver retains the live [`CallMlsExporter`] (so the MLS group is not
/// dropped after the local key is derived at join time) plus the static
/// per-leg context. It is held behind an `Rc` and invoked from the transport's
/// `ParticipantConnected` callback to install each remote sender's key.
pub struct PerSenderFrameKeys {
    exporter: CallMlsExporter,
    scope: ScopeRef,
    call_id: CallId,
    focus_handle: String,
    epoch_id: u64,
}

impl PerSenderFrameKeys {
    /// Build the per-sender deriver from the joined leg's static context and the
    /// retained MLS exporter. `epoch_id` MUST be the exporter's live epoch so a
    /// remote key is derived under the same group secret as the local key.
    pub fn new(
        exporter: CallMlsExporter,
        scope: ScopeRef,
        call_id: CallId,
        focus_handle: String,
        epoch_id: u64,
    ) -> Self {
        Self {
            exporter,
            scope,
            call_id,
            focus_handle,
            epoch_id,
        }
    }

    /// The live MLS epoch the local key was derived at. Remote keys are derived
    /// at the same epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch_id
    }

    /// Derive the SFrame frame key for one *remote* sender, identified by its
    /// `(participant_id, device_id)` from the verified effective
    /// `ak.component.call.roster.v1` OR-Set.
    ///
    /// Fail-closed (`Err`) when the ids are malformed or the exporter rejects
    /// the context; the caller skips installing that one remote's key (its
    /// frames stay undecryptable) without affecting any other remote. The same
    /// MLS group exporter at the same epoch is used, so the bytes are identical
    /// to what the remote sender derived for itself.
    pub fn derive_remote_key(
        &self,
        participant_id: &str,
        endpoint_id: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, RtcClientError> {
        let call_id = self.call_id.clone();
        // The transport lookup value comes from the admitted roster. Keep
        // the endpoint branch when rebuilding the sender's exporter context.
        let endpoint = match DeviceId::new(endpoint_id.to_owned()) {
            Ok(device_id) => arkret_wire::EndpointId::Device { device_id },
            Err(_) => arkret_wire::EndpointId::AgentRuntime {
                verification_method: arkret_sdk::DidUrl::new(endpoint_id.to_owned())
                    .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?,
            },
        };
        let participant_id = arkret_wire::RtcParticipantId::new(participant_id.to_owned())
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?;
        let context = FrameKeyContext::Focus {
            scope_ref: self.scope.clone(),
            call_id,
            focus_handle: self.focus_handle.clone(),
            epoch_id: self.epoch_id,
            participant_id,
            endpoint,
        };
        derive_frame_key(&self.exporter, &context)
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)
    }
}

/// Fetch credentials from the exact Station of the authenticated device.
/// The returned configuration is verified against the Station's current
/// assertion method, independently of the Realm's selected SFU.
pub async fn home_ice_config(
    api: &TransportClient,
    request: &MediaJoinRequest,
    mode: MediaIceMode,
) -> Result<IceConfig, RtcClientError> {
    let ids = request.typed_ids()?;
    let http = api.http();
    let query = MediaIceConfigurationRequestBody {
        scope_ref: ids.scope,
        call_id: ids.call_id,
        actor_id: arkret_sdk::ActorId::account(request.account_id.clone()),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: ids.device_id,
        },
        mode,
    };
    let response = crate::transport::EndpointClients::from_http(http.clone())
        .media()
        .ice_config(&query)
        .await
        .map_err(|e| RtcClientError::from_api_error(&e))?;
    if response.actor_id != query.actor_id
        || response.endpoint != query.endpoint
        || response.scope_ref != query.scope_ref
        || response.call_id != query.call_id
        || response
            .validate_time_at(arkret_canonical::Timestamp::now())
            .is_err()
        || (mode == MediaIceMode::Turn && response.turn_required != Some(true))
    {
        return Err(RtcClientError::ParticipantBindingInvalid);
    }
    verify_ice_config_outcome(&response).map_err(|e| classify_protocol_error(&e))
}

pub(crate) struct VerifiedFocusCredentials {
    pub(crate) outcome: CallMediaTokenExchangeResponseBody,
    pub(crate) backend_token: String,
}

pub(crate) async fn exchange_focus_credentials(
    api: &TransportClient,
    request: &MediaJoinRequest,
) -> Result<VerifiedFocusCredentials, RtcClientError> {
    let ids = request.typed_ids()?;
    let anchors = request.anchors()?;
    let issuer = api.http().clone();

    // CALL-1 — token exchange + anchored verification.
    let mut token_request: CallMediaTokenExchangeRequestBody = call_media_token_exchange(
        ids.scope.clone(),
        ids.call_id.clone(),
        arkret_sdk::ActorId::account(request.account_id.clone()),
        arkret_wire::EndpointId::Device {
            device_id: ids.device_id.clone(),
        },
        request.focus_handle.clone(),
        request
            .join_context
            .clone()
            .ok_or(RtcClientError::FocusMismatch)?,
    );
    token_request.desired_media = Some(request.desired_media.into_wire());

    let outcome: CallMediaTokenExchangeResponseBody = async {
        crate::transport::EndpointClients::from_http(issuer.clone())
            .media()
            .token_exchange(&token_request)
            .await
    }
    .await
    .map_err(|err| RtcClientError::from_api_error(&err))?;

    let now = arkret_canonical::Timestamp::now();
    verify_call_media_token_outcome(&token_request, &outcome, &anchors, now)
        .map_err(|err| classify_protocol_error(&err))?;

    // Inkson's current RTC transports are LiveKit drivers. Consume the closed
    // backend/token union exhaustively and fail before connecting for every
    // backend that has no host driver; in particular, never stringify the
    // structured Arkret-native token into an opaque credential.
    let backend_token = match (&outcome.backend_kind, &outcome.backend_token) {
        (MediaBackendKind::Livekit, MediaBackendToken::Opaque(token)) => token.clone(),
        (
            MediaBackendKind::Mediasoup
            | MediaBackendKind::Janus
            | MediaBackendKind::ArkretNative
            | MediaBackendKind::MoqRelay,
            _,
        ) => return Err(RtcClientError::UnknownFocusType),
        (MediaBackendKind::Livekit, MediaBackendToken::ArkretNative(_)) => {
            return Err(RtcClientError::UnknownFocusType);
        }
    };

    Ok(VerifiedFocusCredentials {
        outcome,
        backend_token,
    })
}

/// Run the full media-plane join: token exchange → verify → ICE config →
/// verify → MLS-exporter SFrame key. `mls_exporter` MUST be the live
/// realm MLS group; passing a non-MLS source is impossible by the
/// [`MlsExporterSource`] bound, which is what enforces MEDIA-1.
pub async fn join_call_media(
    api: &TransportClient,
    request: &MediaJoinRequest,
    mls_exporter: &impl MlsExporterSource,
) -> Result<JoinedMediaSession, RtcClientError> {
    // Mint the opaque authorization before any external request. In
    // particular, an unauthorized decrypting role cannot obtain a backend
    // token and cannot reach the exporter-backed key publication boundary.
    let credentials = exchange_focus_credentials(api, request).await?;
    install_focus_media(api, request, mls_exporter, credentials).await
}

/// Consume the original exchange after its roster join and call epoch converge.
pub(crate) async fn install_focus_media(
    api: &TransportClient,
    request: &MediaJoinRequest,
    mls_exporter: &impl MlsExporterSource,
    credentials: VerifiedFocusCredentials,
) -> Result<JoinedMediaSession, RtcClientError> {
    let authorization = authorize_media_join(request)?;
    let VerifiedFocusCredentials {
        outcome,
        backend_token,
    } = credentials;
    if outcome.expires_at <= arkret_canonical::Timestamp::now()
        || outcome.focus_handle != request.focus_handle
        || outcome.call_id.as_str() != request.call_id
        || outcome.scope_ref != request.typed_ids()?.scope
        || outcome.actor_id != arkret_sdk::ActorId::account(request.account_id.clone())
        || !matches!(&outcome.endpoint,arkret_wire::EndpointId::Device{device_id} if device_id.as_str()==request.device_id)
    {
        return Err(RtcClientError::ParticipantBindingInvalid);
    }
    let ice_config = home_ice_config(api, request, MediaIceMode::Sfu).await?;

    // MEDIA-1 — SFrame frame key from the live MLS exporter. The
    // participant_id is the verified SFU-local handle from the
    // token binding, so the key is sender-bound per §8.1.
    let arkret_wire::EndpointId::Device { device_id } = &outcome.endpoint else {
        return Err(RtcClientError::ParticipantBindingInvalid);
    };
    let frame_key =
        authorization.publish_frame_key(mls_exporter, &outcome.participant_id, device_id)?;

    Ok(JoinedMediaSession {
        actor_id: outcome.actor_id.clone(),
        backend_kind: "livekit".to_owned(),
        focus_handle: outcome.focus_handle,
        connect_url: outcome.connect_url,
        backend_token,
        participant_binding: outcome.participant_binding,
        participant_id: outcome.participant_id,
        ice_config,
        frame_key,
        desired_media: request.desired_media,
        device_id: device_id.to_string(),
        realm_id: request.realm_id.clone(),
        call_id: request.call_id.clone(),
        epoch_id: request.epoch_id,
    })
}

/// MEDIA-2 — cross-check an SFU-reported `ParticipantConnected` identity
/// against the effective `ak.component.call.roster.v1` projection. A mismatch is
/// fail-closed; the transport MUST drop the connection.
pub fn cross_check_participant_id(
    reported_identity: &str,
    expected_identities: &std::collections::BTreeSet<String>,
) -> Result<(), RtcClientError> {
    if expected_identities.contains(reported_identity) {
        Ok(())
    } else {
        Err(RtcClientError::ParticipantIdUnrecognised)
    }
}

/// MLS exporter backing the SFrame frame-key derivation.
///
/// This wraps the live [`arkret_sdk::ArkretMlsGroup`] restored from this
/// device's persisted per-realm MLS snapshot — the same synchronised group
/// (full membership, applied Welcomes/commits) the message E2EE send/receive
/// path uses via `crate::mls::runtime`. The exported secret is therefore a
/// real RFC 9420 §8 MLS-Exporter output that every member's device can
/// reproduce, never a per-device value and never a backend KMS key (MEDIA-1).
///
/// If the realm has no synchronised MLS group on this device yet (no
/// persisted snapshot, or the device snapshot secret is unavailable / cannot
/// decrypt the snapshot), construction fails closed with
/// `e2ee_key_source_unauthorised` rather than fabricating an isolated
/// single-member group: an isolated group's exporter secret differs across
/// devices, so the media could never be decrypted by peers.
///
/// The same construction runs on wasm: the browser build links the full SDK
/// MLS stack (the chat/reaction path already restores the group and reads the
/// epoch exporter secret on wasm via `crate::mls::runtime`, with no platform
/// gate). The web call surface therefore derives the SFrame keyprovider seed
/// in-process from the realm's real MLS exporter secret — identical bytes to
/// every other member's device — instead of relying on an external host MLS
/// bridge or a self-minted key.
pub struct CallMlsExporter {
    group: arkret_sdk::ArkretMlsGroup,
}

impl CallMlsExporter {
    /// Restore the realm's live, synchronised MLS group from this device's
    /// persisted snapshot so the SFrame exporter secret matches every other
    /// member's. `snapshot` is the per-realm
    /// [`garth::mls::checkpoint::MlsLocalCheckpointEnvelope`] the caller reads from
    /// `LocalStateStore::mls_checkpoint_for` (passed by value so the caller can
    /// drop the store read-guard before this synchronous KDF runs, never
    /// holding it across an `.await`); `secure_store` provides the account
    /// MLS snapshot secret that unwraps it. This is the exact restore path
    /// `crate::mls::runtime::reaction_routing_tag_v1` (and the message
    /// send/receive helpers) use to read the current epoch's exporter
    /// secret — read-only, it neither commits nor advances the ratchet.
    ///
    /// Fails closed with [`RtcClientError::E2eeKeySourceUnauthorised`] when
    /// the realm has no synchronised group on this device (`snapshot` is
    /// `None`, the device snapshot secret is unavailable, or the snapshot
    /// cannot be decrypted). The caller surfaces this as "this realm's MLS
    /// group has not synced on this device yet, so no media key can be
    /// derived".
    pub fn for_call(
        snapshot: Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
        authority: &arkret_sdk::AccountId,
        device_id: &arkret_sdk::DeviceId,
    ) -> Result<Self, RtcClientError> {
        let snapshot = snapshot.ok_or(RtcClientError::E2eeKeySourceUnauthorised)?;
        let secret =
            crate::mls::runtime::load_device_checkpoint_secret(secure_store, authority, device_id)
                .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?;
        let group = crate::mls::persistence::restore_envelope(&snapshot, &secret, 0)
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?;
        if !matches!(group.scope(), arkret_sdk::ScopeRef::Call { .. }) {
            return Err(RtcClientError::E2eeKeySourceUnauthorised);
        }
        Ok(Self { group })
    }

    /// Match the restored private group to the exact accepted current coordinates.
    pub fn current_governance_binding(
        &self,
        checkpoint: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        current: &arkret_wire::MlsGroupValue,
    ) -> Result<MlsGovernanceBindingPayload, RtcClientError> {
        let binding = self
            .group
            .authenticated_governance_binding()
            .map_err(|_| RtcClientError::MlsGovernanceBindingStale)?;
        if current.effective_scope.effective_scope_key().ok() != Some(checkpoint.scope_key.as_str())
            || checkpoint.group_state_event_id.as_ref()
                != Some(&current.current_mls_commit_event_ref)
            || self.group.scope() != &current.effective_scope
            || self.group.epoch() != current.epoch
            || binding.effective_scope() != &current.effective_scope
            || binding.next_epoch() != current.epoch
            || binding.key_access_revision() != current.covered_key_access_revision
            || current.covered_key_access_revision != current.current_key_access_revision
        {
            return Err(RtcClientError::MlsGovernanceBindingStale);
        }
        Ok(binding)
    }

    /// Current MLS epoch of the restored realm group. Bound into the
    /// SFrame [`FrameKeyContext`] so the frame key rotates with the group
    /// epoch instead of being pinned to a hard-coded `0`.
    pub fn epoch(&self) -> u64 {
        self.group.epoch()
    }

    pub(crate) fn excludes_call_endpoints(
        &self,
        exclusions: &[(arkret_sdk::ActorId, Option<String>)],
    ) -> Result<bool, RtcClientError> {
        let leaves = self
            .group
            .verified_leaf_bindings()
            .map_err(|_| RtcClientError::E2eeKeySourceUnauthorised)?;
        Ok(exclusions.iter().all(|(actor, device)| {
            !leaves.iter().any(|leaf| {
                &leaf.actor_id == actor
                    && match (device, &leaf.endpoint) {
                        (None, _) => true,
                        (
                            Some(device),
                            arkret_models_crypto::MlsEndpointIdentity::HumanDevice {
                                device_id,
                                ..
                            },
                        ) => device == device_id.as_str(),
                        (Some(_), _) => false,
                    }
            })
        }))
    }
}

impl MlsExporterSource for CallMlsExporter {
    fn verify_call_epoch(
        &self,
        parent_scope: &arkret_sdk::ScopeRef,
        call_id: &arkret_sdk::CallId,
        epoch_id: u64,
    ) -> arkret_crypto::Result<()> {
        self.group
            .verify_call_epoch(parent_scope, call_id, epoch_id)
    }
    fn export_secret(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> arkret_crypto::Result<zeroize::Zeroizing<Vec<u8>>> {
        // Delegate to ArkretMlsGroup's own MlsExporterSource impl, which
        // bridges the MLS behavior error into the crypto-boundary error.
        <arkret_sdk::ArkretMlsGroup as MlsExporterSource>::export_secret(
            &self.group,
            label,
            context,
            length,
        )
    }
}

/// Map a Signatures owner [`arkret_signatures::Error`]'s protocol message into
/// the typed reason. The verification helpers stamp the wire code into the message
/// (`participant_binding_invalid: …` / `token_issuer_unauthorised: …` /
/// `ice_config_denied: …`); scan for the first known code substring so a
/// `Display` prefix from the `Error` enum does not shadow it.
fn classify_protocol_error(err: &arkret_signatures::Error) -> RtcClientError {
    let message = err.to_string();
    const CODES: &[RtcClientError] = &[
        RtcClientError::TokenIssuerUnauthorised,
        RtcClientError::E2eeKeySourceUnauthorised,
        RtcClientError::ParticipantIdUnrecognised,
        RtcClientError::FocusUnavailableForClient,
        RtcClientError::FocusMismatch,
        RtcClientError::UnknownFocusType,
        RtcClientError::RecordingArtifactPipelineBypassed,
        RtcClientError::MediaServiceBindingUncovered,
        RtcClientError::MediaPlaintextServiceNotAuthorised,
        RtcClientError::MediaPlaintextWarningRequired,
        RtcClientError::MlsGovernanceBindingStale,
        RtcClientError::ParticipantBindingInvalid,
    ];
    for candidate in CODES {
        if message.contains(candidate.as_wire()) {
            return *candidate;
        }
    }
    // `ice_config_denied` is the ICE-path issuer/ttl rejection; surface it
    // as a focus-unavailable failure so the renderer offers retry/leave.
    if message.contains("ice_config_denied") {
        return RtcClientError::FocusUnavailableForClient;
    }
    RtcClientError::ParticipantBindingInvalid
}

/// Create a signed token intent only at an explicit user join action.
pub fn voluntary_join_context(
    realm: &str,
    call: &str,
    authority: &arkret_sdk::AccountId,
    device: &DeviceId,
    focus: &str,
    media: DesiredMedia,
    media_service_id: &str,
) -> Result<arkret_sdk::CallMediaJoinContext, RtcClientError> {
    use arkret_sdk::*;
    let signer =
        crate::event_signer::active_signer().ok_or(RtcClientError::ParticipantBindingInvalid)?;
    let created_at = crate::clock::now_utc();
    let nonce = crate::random::base64url_token(32, "voluntary join nonce unavailable")
        .map_err(|_| RtcClientError::ParticipantBindingInvalid)?;
    let context = CallMediaJoinContext::Voluntary(CallVoluntaryJoinContext {
        kind: CallVoluntaryJoinKind::Voluntary,
        created_at,
        expires_at: created_at
            + jiff::SignedDuration::from_millis(
                arkret_wire::ProtocolTimeToleranceScenario::CallVoluntary
                    .rule()
                    .max_lifetime_ms
                    .ok_or(RtcClientError::ParticipantBindingInvalid)?,
            ),
        nonce,
        proof: (authority.station_id.as_str() != media_service_id)
            .then(|| -> std::result::Result<_, RtcClientError> {
                Ok(CallVoluntaryJoinProof {
                    verification_method: arkret_wire::DidUrl::new(
                        signer.verification_method().to_owned(),
                    )
                    .map_err(|_| RtcClientError::ParticipantBindingInvalid)?,
                    signature: String::new(),
                })
            })
            .transpose()?,
    });
    if authority.station_id.as_str() == media_service_id {
        return Ok(context);
    }
    let mut body = call_media_token_exchange(
        crate::transport::media::call_scope::parent_scope(realm)
            .map_err(|_| RtcClientError::FocusMismatch)?,
        CallId::new(call).map_err(|_| RtcClientError::FocusMismatch)?,
        ActorId::account(authority.clone()),
        arkret_wire::EndpointId::Device {
            device_id: device.clone(),
        },
        focus,
        context,
    );
    body.desired_media = Some(media.into_wire());
    let raw = serde_json::to_value(&body).map_err(|_| RtcClientError::ParticipantBindingInvalid)?;
    let input =
        arkret_models_collaboration::call_invitation::voluntary_join_signing_input_from_value(&raw)
            .map_err(|_| RtcClientError::ParticipantBindingInvalid)?;
    let CallMediaJoinContext::Voluntary(mut context) = body.join_context else {
        unreachable!()
    };
    context
        .proof
        .as_mut()
        .ok_or(RtcClientError::ParticipantBindingInvalid)?
        .signature = arkret_sdk::canonical::base64url_encode(
        signer
            .sign_raw(&input)
            .map_err(|_| RtcClientError::ParticipantBindingInvalid)?,
    );
    Ok(CallMediaJoinContext::Voluntary(context))
}

pub(crate) fn call_scope(realm_id: &str, call_id: &str) -> Option<arkret_sdk::ScopeRef> {
    arkret_sdk::ScopeRef::call(
        crate::transport::media::call_scope::parent_scope(realm_id).ok()?,
        arkret_sdk::CallId::new(call_id).ok()?,
    )
    .ok()
}

pub(crate) fn call_checkpoint(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
    store.mls_checkpoint_for_scope(&call_scope(realm_id, call_id)?)
}

pub(crate) fn current_media_governance_evidence(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
    device_id: &str,
    media_plaintext_ui_confirmed: bool,
) -> Option<MediaGovernanceEvidence> {
    let view = store.call_product_view(realm_id)?;
    let scope = call_scope(realm_id, call_id)?;
    let current = crate::current_projection::current_mls_group(&view.entries, &scope)?;
    let checkpoint = store.mls_checkpoint_for_scope(&scope)?;
    let account = store.active_authority()?;
    let device = arkret_sdk::DeviceId::new(device_id.to_owned()).ok()?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let exporter = crate::media::rtc::CallMlsExporter::for_call(
        Some(checkpoint.clone()),
        secure_store.as_ref(),
        &account,
        &device,
    )
    .ok()?;
    let governance_binding = exporter
        .current_governance_binding(&checkpoint, &current)
        .ok()?;
    let descriptor = view.media_service().ok().flatten()?;
    let is_sidecar = view.entries.iter().any(|row| {
        let arkret_wire::CurrentState::Value { selector, .. } = row;
        matches!(selector, arkret_wire::CurrentSelector::Sidecar { .. })
    });
    let policy_bundle_payload = (!is_sidecar)
        .then(|| crate::current_projection::current_realm_policy_bundle_value(&view.entries))
        .flatten();
    let plaintext_visible_services = (!is_sidecar)
        .then(|| {
            view.entries.iter().find_map(|row| {
                let arkret_wire::CurrentState::Value {
                    selector, value, ..
                } = row;
                (*selector == arkret_wire::CurrentSelector::RealmSettings)
                    .then(|| {
                        serde_json::from_value(value["plaintext_visible_services"].clone()).ok()
                    })
                    .flatten()
            })
        })
        .flatten();
    Some(MediaGovernanceEvidence {
        is_sidecar,
        governance_binding,
        media_service_payload: serde_json::to_value(descriptor).ok()?,
        policy_bundle_payload,
        plaintext_visible_services,
        media_plaintext_ui_confirmed,
    })
}

/// Seal a controlled-capture segment DEK to the authorized media service using
/// `arkret_crypto::call_recording::handoff::CaptureDekBinding::seal`
/// (`ak.rtc_capture_dek_handoff.v1`, `0807` §2.4).
pub fn seal_controlled_capture_segment_dek(
    evidence: &MediaGovernanceEvidence,
    binding: &CaptureDekBinding,
    recipient_x25519_public_key: &[u8; 32],
    segment_dek: &[u8; 32],
) -> Result<String, RtcClientError> {
    verify_controlled_capture_governance(evidence, binding)?;
    binding
        .seal(recipient_x25519_public_key, segment_dek)
        .map_err(|_| match binding.capture_kind {
            arkret_models_crypto::RecordingCaptureKind::Recording => {
                RtcClientError::RecordingArtifactPipelineBypassed
            }
            arkret_models_crypto::RecordingCaptureKind::Transcript => {
                RtcClientError::TranscriptionArtifactPipelineBypassed
            }
        })
}

fn verify_controlled_capture_governance(
    evidence: &MediaGovernanceEvidence,
    binding: &CaptureDekBinding,
) -> Result<(), RtcClientError> {
    if evidence.is_sidecar || !matches!(binding.scope_ref, ScopeRef::Realm { .. }) {
        return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
    }
    if evidence.governance_binding.next_epoch() != binding.mls_epoch {
        return Err(RtcClientError::MlsGovernanceBindingStale);
    }
    let service_id = media_service_payload_service_id(&evidence.media_service_payload)
        .ok_or(RtcClientError::MediaServiceBindingUncovered)?;
    if service_id != binding.service_id.as_str() {
        return Err(RtcClientError::TokenIssuerUnauthorised);
    }
    if !media_service_payload_has_focus(&evidence.media_service_payload, &binding.focus_handle) {
        return Err(RtcClientError::FocusMismatch);
    }
    evidence.verify_plaintext_media_authorization(service_id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlledCapturePauseReason {
    SyncDisconnected,
    SyncSequenceGap { expected: u64, observed: u64 },
    SyncKeepaliveTimeout { elapsed_ms: u64, timeout_ms: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlledCaptureCloseReason {
    StoppedByGovernance,
    SegmentSuperseded,
    AuthorizationRevoked,
    MlsEpochChanged { previous: u64, observed: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlledCapturePhase {
    Active,
    PausedLocal(ControlledCapturePauseReason),
    Closed(ControlledCaptureCloseReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlledCaptureFrameDispatch {
    /// Whether the ordinary E2EE SFrame call media leg forwarded its frame.
    pub sframe_call_media_forwarded: bool,
    /// Whether the controlled-capture leg accepted the frame for the active segment.
    pub controlled_capture_queued: bool,
}

/// Client-side controlled-capture track supply & buffer gate (`0807` §2.4).
///
/// Ordinary E2EE SFrame call media continues independently while controlled
/// capture immediately cuts off its media track supply and purges all queued
/// capture frames on sync disconnect, sequence gap, or keepalive timeout.
/// Reconnection requires catching up to current sync head and re-verifying
/// `(recording_id active, media_plaintext authorized, mls_epoch unchanged)`
/// with zero backfill of paused audio.
pub struct ControlledCaptureSupplyController {
    binding: CaptureDekBinding,
    phase: ControlledCapturePhase,
    sframe_call_media_active: bool,
    capture_track_enabled: bool,
    queued_capture_frames: std::collections::VecDeque<zeroize::Zeroizing<Vec<u8>>>,
    last_committed_sync_position: u64,
    purged_frame_count: u64,
    dropped_while_paused_count: u64,
    track_gate_hook: Option<Box<dyn FnMut(bool) + Send>>,
}

impl ControlledCaptureSupplyController {
    pub fn start(
        evidence: &MediaGovernanceEvidence,
        binding: CaptureDekBinding,
        recipient_x25519_public_key: &[u8; 32],
        segment_dek: &[u8; 32],
        initial_sync_position: u64,
    ) -> Result<(Self, String), RtcClientError> {
        let sealed_dek = seal_controlled_capture_segment_dek(
            evidence,
            &binding,
            recipient_x25519_public_key,
            segment_dek,
        )?;
        Ok((
            Self {
                binding,
                phase: ControlledCapturePhase::Active,
                sframe_call_media_active: true,
                capture_track_enabled: true,
                queued_capture_frames: std::collections::VecDeque::new(),
                last_committed_sync_position: initial_sync_position,
                purged_frame_count: 0,
                dropped_while_paused_count: 0,
                track_gate_hook: None,
            },
            sealed_dek,
        ))
    }

    pub fn with_track_gate_hook(mut self, mut hook: impl FnMut(bool) + Send + 'static) -> Self {
        hook(self.capture_track_enabled);
        self.track_gate_hook = Some(Box::new(hook));
        self
    }

    pub fn binding(&self) -> &CaptureDekBinding {
        &self.binding
    }

    pub fn phase(&self) -> ControlledCapturePhase {
        self.phase
    }

    pub fn is_sframe_call_media_active(&self) -> bool {
        self.sframe_call_media_active
    }

    pub fn is_capture_track_enabled(&self) -> bool {
        self.capture_track_enabled
    }

    pub fn queued_capture_frame_count(&self) -> usize {
        self.queued_capture_frames.len()
    }

    pub fn purged_frame_count(&self) -> u64 {
        self.purged_frame_count
    }

    pub fn dropped_while_paused_count(&self) -> u64 {
        self.dropped_while_paused_count
    }

    pub fn last_committed_sync_position(&self) -> u64 {
        self.last_committed_sync_position
    }

    fn set_capture_track_enabled(&mut self, enabled: bool) {
        self.capture_track_enabled = enabled;
        if let Some(hook) = self.track_gate_hook.as_mut() {
            hook(enabled);
        }
    }

    fn purge_queued_capture_frames(&mut self) {
        use zeroize::Zeroize as _;
        let purged = self.queued_capture_frames.len() as u64;
        for mut frame in self.queued_capture_frames.drain(..) {
            frame.zeroize();
        }
        self.purged_frame_count = self.purged_frame_count.saturating_add(purged);
    }

    fn enter_local_pause(&mut self, reason: ControlledCapturePauseReason) {
        if matches!(self.phase, ControlledCapturePhase::Closed(_)) {
            return;
        }
        self.set_capture_track_enabled(false);
        self.purge_queued_capture_frames();
        self.phase = ControlledCapturePhase::PausedLocal(reason);
    }

    fn close_segment(&mut self, reason: ControlledCaptureCloseReason) {
        self.set_capture_track_enabled(false);
        self.purge_queued_capture_frames();
        self.phase = ControlledCapturePhase::Closed(reason);
    }

    /// Dispatch one call frame across the independent E2EE SFrame call media leg
    /// and the governed controlled-capture leg.
    pub fn ingest_media_frame(
        &mut self,
        sframe_encrypted_call_frame: &[u8],
        capture_plaintext_frame: Vec<u8>,
    ) -> ControlledCaptureFrameDispatch {
        let sframe_call_media_forwarded =
            self.sframe_call_media_active && !sframe_encrypted_call_frame.is_empty();
        let mut wrapped = zeroize::Zeroizing::new(capture_plaintext_frame);
        if self.phase == ControlledCapturePhase::Active && self.capture_track_enabled {
            self.queued_capture_frames.push_back(wrapped);
            ControlledCaptureFrameDispatch {
                sframe_call_media_forwarded,
                controlled_capture_queued: true,
            }
        } else {
            use zeroize::Zeroize as _;
            wrapped.zeroize();
            self.dropped_while_paused_count = self.dropped_while_paused_count.saturating_add(1);
            ControlledCaptureFrameDispatch {
                sframe_call_media_forwarded,
                controlled_capture_queued: false,
            }
        }
    }

    /// Drain queued capture frames only while the controlled-capture track is active.
    pub fn drain_ready_capture_frames(&mut self) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
        if self.phase != ControlledCapturePhase::Active || !self.capture_track_enabled {
            return Vec::new();
        }
        self.queued_capture_frames.drain(..).collect()
    }

    /// Immediately cut off controlled-capture track supply and purge buffered
    /// capture frames on sync disconnect while keeping SFrame E2EE call media live.
    pub fn on_sync_disconnect(&mut self) {
        self.enter_local_pause(ControlledCapturePauseReason::SyncDisconnected);
    }

    /// Advance the committed sync stream position; any gap immediately pauses
    /// controlled capture and purges buffered capture frames.
    pub fn on_sync_position(&mut self, observed_position: u64) {
        if matches!(self.phase, ControlledCapturePhase::Closed(_)) {
            return;
        }
        let expected = self.last_committed_sync_position.saturating_add(1);
        if observed_position == self.last_committed_sync_position {
            return;
        }
        if observed_position != expected {
            self.enter_local_pause(ControlledCapturePauseReason::SyncSequenceGap {
                expected,
                observed: observed_position,
            });
            return;
        }
        self.last_committed_sync_position = observed_position;
    }

    /// Immediately pause controlled capture and purge buffered capture frames
    /// when the sync keepalive threshold expires.
    pub fn on_sync_keepalive_check(&mut self, elapsed_ms: u64, timeout_ms: u64) -> bool {
        if timeout_ms == 0 || elapsed_ms >= timeout_ms {
            self.enter_local_pause(ControlledCapturePauseReason::SyncKeepaliveTimeout {
                elapsed_ms,
                timeout_ms,
            });
            true
        } else {
            false
        }
    }

    /// Explicit governance stop closes the current segment permanently.
    pub fn on_governance_stop(&mut self) {
        self.close_segment(ControlledCaptureCloseReason::StoppedByGovernance);
    }

    /// Resume controlled capture after reconnecting ONLY once sync has caught up
    /// to current head and `(recording_id active, media_plaintext authorized,
    /// mls_epoch unchanged)` all still hold (`0807` §2.4). Never backfills
    /// audio generated during the pause window.
    pub fn resume_after_sync_catchup(
        &mut self,
        sync_caught_up_to_head: bool,
        head_position: u64,
        active_recording_id: Option<&arkret_wire::CallRecordingId>,
        current_evidence: &MediaGovernanceEvidence,
    ) -> Result<bool, RtcClientError> {
        match self.phase {
            ControlledCapturePhase::Active => return Ok(true),
            ControlledCapturePhase::Closed(_) => {
                return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
            }
            ControlledCapturePhase::PausedLocal(_) => {}
        }
        if !sync_caught_up_to_head || head_position < self.last_committed_sync_position {
            return Ok(false);
        }
        match active_recording_id {
            None => {
                self.close_segment(ControlledCaptureCloseReason::StoppedByGovernance);
                return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
            }
            Some(active_id) if active_id != &self.binding.recording_id => {
                self.close_segment(ControlledCaptureCloseReason::SegmentSuperseded);
                return Err(RtcClientError::MediaPlaintextServiceNotAuthorised);
            }
            Some(_) => {}
        }
        let observed_epoch = current_evidence.governance_binding.next_epoch();
        if observed_epoch != self.binding.mls_epoch {
            self.close_segment(ControlledCaptureCloseReason::MlsEpochChanged {
                previous: self.binding.mls_epoch,
                observed: observed_epoch,
            });
            return Err(RtcClientError::MlsGovernanceBindingStale);
        }
        if let Err(err) = verify_controlled_capture_governance(current_evidence, &self.binding) {
            self.close_segment(ControlledCaptureCloseReason::AuthorizationRevoked);
            return Err(err);
        }
        debug_assert!(self.queued_capture_frames.is_empty());
        self.last_committed_sync_position = head_position;
        self.phase = ControlledCapturePhase::Active;
        self.set_capture_track_enabled(true);
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
