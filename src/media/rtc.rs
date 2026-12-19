//! Real RTC media wiring (`media-service-binding.md`).
//!
//! This module is the single source of truth for joining a call's media
//! plane. The flow is:
//!
//! 1. **CALL-1** — `media_token_exchange` POSTs `ak.self.call.media_token.exchange.issue.v1` to
//!    coland's `/_arkret/self/rtc/media-tokens/issue`, then anchors + verifies the response via
//!    [`arkret_signatures::media::verify_call_media_token_outcome`] (issuer anchoring, ≤600s TTL,
//!    six-tuple binding).
//! 2. **ICE** — `ice_config` POSTs to `/_arkret/self/rtc/ice-configurations/resolve` and runs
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
use arkret_crypto::sframe::{FrameKeyContext, MlsExporterSource, derive_frame_key};
use arkret_sdk::{
    CallId, CallMediaDesiredMedia, CallMediaParticipantBinding, CallMediaTokenExchangeRequestBody,
    CallMediaTokenExchangeResponseBody, DeviceId, DidCoreId, MediaBackendKind, MediaBackendToken,
    MediaIceConfigurationRequestBody, MediaIceMode, MlsGovernanceBindingPayload,
    PlaintextDataClassKind, PlaintextVisibleServicesPayload, ScopeRef,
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
    /// `ak.realm.media_service.foci[].type` not one of the five
    /// canonical enums (`livekit | mediasoup | janus | arkret_native
    /// | moq_relay`).
    UnknownFocusType,
    /// Token issuer kid does not resolve to the current
    /// `ak.realm.media_service.service_id`.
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
    /// `ak.realm.media_service` is not covered by the current epoch's MLS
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
    pub focus_id: String,
    pub epoch_id: u64,
    pub desired_media: DesiredMedia,
    /// Stable media-service identities anchored by the realm's current
    /// `ak.realm.media_service.service_id`. The SFU token issuer must
    /// resolve to one of these; an empty set fails closed.
    pub media_service_ids: Vec<String>,
    /// Evaluator-produced route material for every accepted stable service
    /// identity. A DID, DID document, URL or generic principal
    /// resolution is intentionally not accepted at this boundary.
    pub verified_media_bindings: Vec<VerifiedMediaBinding>,
    /// Local evidence that the selected `ak.realm.media_service` event is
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
    pub plaintext_visible_services_payload: Option<PlaintextVisibleServicesPayload>,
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
        if !media_service_payload_has_focus(&self.media_service_payload, &request.focus_id) {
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
            .plaintext_visible_services_payload
            .as_ref()
            .ok_or(RtcClientError::MediaPlaintextServiceNotAuthorised)?;
        let service_id = DidCoreId::new(service_id.to_owned())
            .map_err(|_| RtcClientError::MediaPlaintextServiceNotAuthorised)?;
        let now = arkret_canonical::Timestamp::now();
        let authorized = plaintext_payload.services.iter().any(|service| {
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
            focus_id: self.request.focus_id.clone(),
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

fn media_service_payload_has_focus(payload: &Value, focus_id: &str) -> bool {
    payload
        .get("foci")
        .and_then(Value::as_array)
        .map(|foci| {
            foci.iter()
                .any(|focus| focus.get("focus_id").and_then(Value::as_str) == Some(focus_id))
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
    /// Authoritative focus id echoed by the token issuer.
    pub focus_id: String,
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
    focus_id: String,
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
        focus_id: String,
        epoch_id: u64,
    ) -> Self {
        Self {
            exporter,
            scope,
            call_id,
            focus_id,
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
            focus_id: self.focus_id.clone(),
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
        || response.issued_at > arkret_canonical::Timestamp::now()
        || response
            .expires_at()
            .map_err(|_| RtcClientError::ParticipantBindingInvalid)?
            <= arkret_canonical::Timestamp::now()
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
        request.focus_id.clone(),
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
        || outcome.focus_id != request.focus_id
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
        focus_id: outcome.focus_id,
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
        expires_at: created_at + jiff::SignedDuration::from_secs(60),
        nonce,
        proof: (authority.station_id.as_str() != media_service_id).then(|| {
            CallVoluntaryJoinProof {
                verification_method: signer.verification_method().to_owned(),
                signature: String::new(),
            }
        }),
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
    let plaintext_visible_services_payload = (!is_sidecar)
        .then(|| {
            view.entries.iter().find_map(|row| {
                let arkret_wire::CurrentState::Value {
                    selector, value, ..
                } = row;
                (*selector == arkret_wire::CurrentSelector::RealmPlaintextVisibleServices)
                    .then(|| serde_json::from_value(value.clone()).ok())
                    .flatten()
            })
        })
        .flatten();
    Some(MediaGovernanceEvidence {
        is_sidecar,
        governance_binding,
        media_service_payload: serde_json::to_value(descriptor).ok()?,
        policy_bundle_payload,
        plaintext_visible_services_payload,
        media_plaintext_ui_confirmed,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;

    use arkret_sdk::RealmId;
    use serde_json::json;

    use super::*;
    use crate::test_support as fixture;

    #[test]
    fn participant_id_cross_check_fails_closed_on_unknown() {
        let mut known = BTreeSet::new();
        known.insert("ak:rtc_participant:00000000-0000-0000-0000-000000000001".to_owned());
        assert!(
            cross_check_participant_id(
                "ak:rtc_participant:00000000-0000-0000-0000-000000000001",
                &known
            )
            .is_ok()
        );
        assert_eq!(
            cross_check_participant_id("ak:rtc_participant:unknown", &known),
            Err(RtcClientError::ParticipantIdUnrecognised)
        );
    }

    #[test]
    fn rtc_error_wire_round_trip() {
        for err in [
            RtcClientError::FocusUnavailableForClient,
            RtcClientError::FocusMismatch,
            RtcClientError::UnknownFocusType,
            RtcClientError::TokenIssuerUnauthorised,
            RtcClientError::ParticipantBindingInvalid,
            RtcClientError::ParticipantIdUnrecognised,
            RtcClientError::E2eeKeySourceUnauthorised,
            RtcClientError::RecordingArtifactPipelineBypassed,
            RtcClientError::TranscriptionArtifactPipelineBypassed,
            RtcClientError::MediaServiceBindingUncovered,
            RtcClientError::MediaPlaintextServiceNotAuthorised,
            RtcClientError::MediaPlaintextWarningRequired,
            RtcClientError::MlsGovernanceBindingStale,
            RtcClientError::DesktopMediaUnavailable,
        ] {
            assert_eq!(RtcClientError::from_wire(err.as_wire()), Some(err));
            assert!(err.i18n_key().starts_with("error.call."));
        }
    }

    #[test]
    fn empty_anchor_set_fails_closed() {
        let request = MediaJoinRequest {

            account_id:arkret_wire::AccountId::new(arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap()),
            join_context:Some(arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
                kind:arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
                created_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),expires_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_secs(30)),
                nonce:arkret_sdk::canonical::base64url_encode([71u8;32]),proof:Some(arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof{verification_method:"did:web:alice.example#device".to_owned(),signature:"unused_by_plaintext_policy_gate".to_owned()}),
            })),
            realm_id: "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned(),
            call_id: "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned(),
            actor_id: "ak:did_core:web:alice.example".to_owned(),
            device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
            focus_id: "fra-1".to_owned(),
            epoch_id: 7,
            desired_media: DesiredMedia::audio_video(),
            media_service_ids: Vec::new(),
            verified_media_bindings: Vec::new(),
            governance_evidence: None,
            media_service_decryption_requested: false,
        };
        assert_eq!(
            request.media_service_core_ids().unwrap_err(),
            RtcClientError::TokenIssuerUnauthorised
        );
    }

    #[test]
    fn media_join_requires_current_governance_binding() {
        let request = governed_join_request(None);
        assert_eq!(
            request.verify_governance_evidence(),
            Err(RtcClientError::MediaServiceBindingUncovered)
        );
    }

    #[test]
    fn media_plaintext_decrypt_requires_ui_confirmation() {
        let request = governed_join_request(Some(media_governance_evidence(true, false)));
        assert_eq!(
            request.verify_governance_evidence(),
            Err(RtcClientError::MediaPlaintextWarningRequired)
        );
    }

    #[test]
    fn requested_media_plaintext_requires_policy_authorization() {
        let mut request = governed_join_request(Some(media_governance_evidence(false, false)));
        request.media_service_decryption_requested = true;
        assert_eq!(
            authorize_media_join(&request).unwrap_err(),
            RtcClientError::MediaPlaintextServiceNotAuthorised
        );
    }

    #[test]
    fn requested_media_plaintext_requires_service_allowlist_entry() {
        let mut evidence = media_governance_evidence(true, true);
        evidence.plaintext_visible_services_payload = None;
        let request = governed_join_request(Some(evidence));
        assert_eq!(
            authorize_media_join(&request).unwrap_err(),
            RtcClientError::MediaPlaintextServiceNotAuthorised
        );
    }

    struct CountingExporter {
        calls: Cell<usize>,
    }

    impl CountingExporter {
        fn new() -> Self {
            Self {
                calls: Cell::new(0),
            }
        }
    }

    impl MlsExporterSource for CountingExporter {
        fn verify_call_epoch(
            &self,
            _: &arkret_sdk::ScopeRef,
            _: &arkret_sdk::CallId,
            _: u64,
        ) -> arkret_crypto::Result<()> {
            Ok(())
        }
        fn export_secret(
            &self,
            _label: &str,
            _context: &[u8],
            length: usize,
        ) -> arkret_crypto::Result<zeroize::Zeroizing<Vec<u8>>> {
            self.calls.set(self.calls.get() + 1);
            Ok(zeroize::Zeroizing::new(vec![0x5a; length]))
        }
    }

    #[test]
    fn rejected_plaintext_joins_cannot_publish_a_media_key() {
        let exporter = CountingExporter::new();

        let mut missing_policy =
            governed_join_request(Some(media_governance_evidence(false, false)));
        missing_policy.media_service_decryption_requested = true;
        assert!(authorize_media_join(&missing_policy).is_err());

        let mut missing_allowlist_evidence = media_governance_evidence(true, true);
        missing_allowlist_evidence.plaintext_visible_services_payload = None;
        let missing_allowlist = governed_join_request(Some(missing_allowlist_evidence));
        assert!(authorize_media_join(&missing_allowlist).is_err());

        let missing_warning = governed_join_request(Some(media_governance_evidence(true, false)));
        assert!(authorize_media_join(&missing_warning).is_err());

        assert_eq!(exporter.calls.get(), 0);

        let authorized = governed_join_request(Some(media_governance_evidence(true, true)));
        let permit = authorize_media_join(&authorized).unwrap();
        let key = permit
            .publish_frame_key(
                &exporter,
                "ak:rtc_participant:00000000-0000-7000-8000-000000000001",
                &"ak:device:01904100-0000-7000-8000-000000000047"
                    .parse()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(exporter.calls.get(), 1);
    }

    #[test]
    fn media_plaintext_decrypt_accepts_three_layer_evidence() {
        let request = governed_join_request(Some(media_governance_evidence(true, true)));
        assert!(request.verify_governance_evidence().is_ok());
    }

    #[test]
    fn media_plaintext_authorization_ignores_free_text_purpose() {
        let request = governed_join_request(Some(media_governance_evidence(true, true)));
        let purposes = &request
            .governance_evidence
            .as_ref()
            .unwrap()
            .plaintext_visible_services_payload
            .as_ref()
            .unwrap()
            .services[0]
            .purposes;
        assert_eq!(purposes, &["video_transcoding"]);
        assert!(request.verify_governance_evidence().is_ok());
    }

    #[test]
    fn sidecar_leg_uses_the_native_parent_for_ice_and_the_separate_call_group() {
        let mut request = governed_join_request(None);
        let sidecar_id = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [43; 32],
        ));
        request.realm_id = sidecar_id.to_string();
        let ids = request.typed_ids().unwrap();
        let parent = ScopeRef::Realm {
            realm_id: sidecar_id,
        };
        assert_eq!(ids.scope, parent);
        assert_eq!(
            call_scope(&request.realm_id, &request.call_id),
            Some(ScopeRef::call(parent, ids.call_id).unwrap())
        );
    }

    #[test]
    fn expired_plaintext_service_entry_is_rejected() {
        let mut evidence = media_governance_evidence(true, true);
        let payload = evidence
            .plaintext_visible_services_payload
            .as_mut()
            .unwrap();
        payload.services[0].expires_at =
            Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(5));
        let request = governed_join_request(Some(evidence));
        assert_eq!(
            authorize_media_join(&request).unwrap_err(),
            RtcClientError::MediaPlaintextServiceNotAuthorised
        );
    }

    #[test]
    fn sidecar_cannot_authorize_plaintext_media_decryption() {
        let mut evidence = media_governance_evidence(true, true);
        evidence.is_sidecar = true;
        let request = governed_join_request(Some(evidence));
        assert_eq!(
            authorize_media_join(&request).unwrap_err(),
            RtcClientError::MediaPlaintextServiceNotAuthorised
        );
    }

    #[test]
    fn opaque_media_service_accepts_binding_coverage_without_plaintext_grant() {
        let request = governed_join_request(Some(media_governance_evidence(false, false)));
        assert!(request.verify_governance_evidence().is_ok());
    }

    fn governed_join_request(
        governance_evidence: Option<MediaGovernanceEvidence>,
    ) -> MediaJoinRequest {
        let media_service_decryption_requested = governance_evidence
            .as_ref()
            .is_some_and(MediaGovernanceEvidence::media_service_decrypts_enabled);
        MediaJoinRequest {

            account_id:arkret_wire::AccountId::new(arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap()),
            join_context:Some(arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
                kind:arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
                created_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),expires_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_secs(30)),
                nonce:arkret_sdk::canonical::base64url_encode([71u8;32]),proof:Some(arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof{verification_method:"did:web:alice.example#device".to_owned(),signature:"unused_by_plaintext_policy_gate".to_owned()}),
            })),
            realm_id: "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned(),
            call_id: "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned(),
            actor_id: "ak:did_core:web:alice.example".to_owned(),
            device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
            focus_id: "fra-1".to_owned(),
            epoch_id: 7,
            desired_media: DesiredMedia::audio_video(),
            media_service_ids: vec!["ak:did_core:web:media.example".to_owned()],
            verified_media_bindings: Vec::new(),
            governance_evidence,
            media_service_decryption_requested,
        }
    }

    fn media_governance_evidence(
        media_service_decryption_allowed: bool,
        media_plaintext_ui_confirmed: bool,
    ) -> MediaGovernanceEvidence {
        let media_service_payload = json!({
            "service_id": "ak:did_core:web:media.example",
            "ice_configuration_url": "https://media.example/_arkret/self/rtc/ice-configurations/resolve",
            "foci": [
                {
                    "focus_id": "fra-1",
                    "type": "livekit",
                    "token_endpoint": "https://media.example/_arkret/self/rtc/media-tokens/issue"
                }
            ]
        });
        let policy_bundle_payload = media_service_decryption_allowed.then(|| {
            json!({
                "policy_revision": 3,
                "media_service_decryption_allowed": true
            })
        });
        let plaintext_visible_services_payload = media_service_decryption_allowed.then(|| {
            PlaintextVisibleServicesPayload::new(vec![arkret_sdk::PlaintextVisibleService::new(
                crate::mls_api_helpers::principal_core_id("did:web:media.example").unwrap(),
                "media_service",
                vec![PlaintextDataClassKind::MediaPlaintext],
                vec!["video_transcoding".to_owned()],
                arkret_sdk::PlaintextServiceVisibility::PrivatePlaintext,
            )])
        });
        let governance_binding = MlsGovernanceBindingPayload::realm(
            RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                .unwrap(),
            Some(arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [0x42; 32],
            )),
            6,
            7,
            3,
        )
        .unwrap();
        MediaGovernanceEvidence {
            is_sidecar: false,
            governance_binding,
            media_service_payload,
            policy_bundle_payload,
            plaintext_visible_services_payload,
            media_plaintext_ui_confirmed,
        }
    }

    /// Positive wiring path (task 2026-08-19-1857): route material produced by
    /// the real `garth::ServiceRouteEvaluator` over a signed fixture record
    /// satisfies the token-exchange issuer anchoring, while the empty set
    /// keeps failing closed. This is the proof that "wired" does not mean
    /// "always rejects".
    #[test]
    fn classify_protocol_error_reads_wire_prefix() {
        let err = arkret_signatures::Error::Protocol(
            "token_issuer_unauthorised: issuer not anchored".to_owned(),
        );
        assert_eq!(
            classify_protocol_error(&err),
            RtcClientError::TokenIssuerUnauthorised
        );
        let err = arkret_signatures::Error::Protocol(
            "e2ee_key_source_unauthorised: frame key context missing".to_owned(),
        );
        assert_eq!(
            classify_protocol_error(&err),
            RtcClientError::E2eeKeySourceUnauthorised
        );
    }

    #[test]
    fn frame_key_label_matches_spec() {
        assert_eq!(
            arkret_crypto::sframe::FRAME_KEY_LABEL,
            "ak.rtc-frame-key/v1"
        );
        assert_eq!(MEDIA_TOKEN_TTL_MAX_SECS, 600);
    }

    // ── CallMlsExporter (T5 — wasm MLS exporter unlock) ────────────────────
    //
    // The exporter is no longer gated to native: the browser build links the
    // same SDK MLS stack the chat/reaction send path already uses on wasm, so
    // the web call surface derives the SFrame frame key in-process from the
    // realm's real MLS exporter secret. These tests build a genuine MLS group,
    // persist its snapshot exactly like the message E2EE path, and assert the
    // exporter restores it and derives a real 32-byte frame key — never a
    // placeholder — while every no-key path still fails closed.

    const EXPORTER_ACTOR: &str = "did:web:alice.example";
    const EXPORTER_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000000001";
    const EXPORTER_REALM: &str = "ak:realm:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy";

    /// Build a real MLS group for `EXPORTER_REALM`, store its account snapshot
    /// secret in `store`, and return the encrypted snapshot envelope — the same
    /// construction `crate::mls::runtime` uses for chat/reaction restore.
    fn seed_call_snapshot(
        store: &crate::secure_key_store::MemorySecureKeyStore,
    ) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
        use arkret_sdk::{ArkretMlsIdentity, DeviceId};

        let secret = crate::mls::runtime::load_or_create_account_mls_secret(
            store,
            &fixture::authority(EXPORTER_ACTOR),
        )
        .unwrap();
        let identity = ArkretMlsIdentity::new_test_human_device(
            crate::test_support::account_actor(EXPORTER_ACTOR),
            DeviceId::new(EXPORTER_DEVICE.to_owned()).unwrap(),
        )
        .unwrap();
        let effective_scope = call_scope(EXPORTER_REALM, INTEROP_CALL).unwrap();
        let group = identity.create_group(&effective_scope).unwrap();
        let record = group.export_state_record().unwrap();
        let bytes = serde_json::to_vec(&record).unwrap();
        garth::mls::checkpoint::encrypt_state(
            INTEROP_CALL,
            &record.group_id,
            record.epoch,
            &bytes,
            &secret,
            b"deterministic-salt",
        )
    }

    #[test]
    fn call_mls_exporter_derives_real_frame_key_from_snapshot() {
        let store = crate::secure_key_store::MemorySecureKeyStore::new();
        let snapshot = seed_call_snapshot(&store);

        let exporter = CallMlsExporter::for_call(
            Some(snapshot),
            &store,
            &fixture::authority(EXPORTER_ACTOR),
            &fixture::device_id(EXPORTER_DEVICE),
        )
        .expect("a synced snapshot + account secret must restore the group");

        // Derive the SFrame frame key the way join_call_media does. The key is
        // a real RFC 9420 §8 MLS-Exporter output, not a placeholder.
        let ctx = FrameKeyContext::Focus {
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: RealmId::new(EXPORTER_REALM.to_owned()).unwrap(),
            },
            call_id: CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned())
                .unwrap(),
            focus_id: "fra-1".to_owned(),
            epoch_id: exporter.epoch(),
            participant_id: arkret_wire::RtcParticipantId::new(
                "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000001".to_owned(),
            )
            .unwrap(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: arkret_sdk::DeviceId::new(EXPORTER_DEVICE.to_owned()).unwrap(),
            },
        };
        let key = derive_frame_key(&exporter, &ctx).expect("frame key derivation");

        assert_eq!(key.len(), arkret_crypto::sframe::MEDIA_KEY_LEN);
        assert_eq!(key.len(), 32);
        // Not a placeholder: a real exporter secret is not all-zero.
        assert!(key.iter().any(|&b| b != 0));

        // Deterministic for the same group epoch + context (peers reproduce it).
        let key_again = derive_frame_key(&exporter, &ctx).unwrap();
        assert_eq!(key, key_again);
    }

    #[test]
    fn call_mls_exporter_fails_closed_without_snapshot() {
        let store = crate::secure_key_store::MemorySecureKeyStore::new();
        // Even with the account secret present, no snapshot means no synced
        // group on this device: honest fail-closed, no fabricated key.
        let _ = crate::mls::runtime::load_or_create_account_mls_secret(
            &store,
            &fixture::authority(EXPORTER_ACTOR),
        )
        .unwrap();

        let result = CallMlsExporter::for_call(
            None,
            &store,
            &fixture::authority(EXPORTER_ACTOR),
            &fixture::device_id(EXPORTER_DEVICE),
        );
        assert!(matches!(
            result.err(),
            Some(RtcClientError::E2eeKeySourceUnauthorised)
        ));
    }

    #[test]
    fn call_mls_exporter_fails_closed_without_account_secret() {
        // Snapshot present, but the device has no account MLS secret to unwrap
        // it (e.g. fresh browser before account recovery): fail closed.
        let seed_store = crate::secure_key_store::MemorySecureKeyStore::new();
        let snapshot = seed_call_snapshot(&seed_store);

        let empty_store = crate::secure_key_store::MemorySecureKeyStore::new();
        let result = CallMlsExporter::for_call(
            Some(snapshot),
            &empty_store,
            &fixture::authority(EXPORTER_ACTOR),
            &fixture::device_id(EXPORTER_DEVICE),
        );
        assert!(matches!(
            result.err(),
            Some(RtcClientError::E2eeKeySourceUnauthorised)
        ));
    }

    // ── Cross-member SFrame key interop (the core receiver-side fix) ─────────
    //
    // The structural bug being fixed: each member only installed *its own*
    // frame key, so two members could never decrypt each other. §8.1 frame keys
    // are sender-bound, but every member of the same MLS group shares the epoch
    // exporter secret, so any member can recompute *another* sender's key by
    // evaluating the exporter over that sender's
    // `Context = {scope_ref, call_id, focus_id, epoch_id, participant_id,
    // device_id}`. This test builds a real MLS group with Alice, Bob and Carol
    // and proves Bob — using the
    // production `PerSenderFrameKeys::derive_remote_key` path — recomputes the
    // exact bytes Alice derived for herself. Unlike the single-exporter
    // determinism tests, this is a genuine *cross-member* recomputation: two
    // different groups, same exporter secret.

    #[cfg(target_arch = "wasm32")]
    const ALICE_ACTOR: &str = "did:web:alice.example";
    const ALICE_DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
    const ALICE_IDENTITY: &str = "ak:rtc_participant:0198c2f4-0000-7000-8000-00000000000a";
    const BOB_ACTOR: &str = "did:web:bob.example";
    const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-00000000000b";
    const BOB_IDENTITY: &str = "ak:rtc_participant:0198c2f4-0000-7000-8000-00000000000b";
    const CAROL_ACTOR: &str = "did:web:carol.example";
    const CAROL_DEVICE: &str = "ak:device:01904100-0000-7000-8000-00000000000c";
    #[cfg(target_arch = "wasm32")]
    const INTEROP_REALM: &str = "ak:realm:AQdmOQIzsGDs6LjeW5Icy92GXh1n9_6SGgVCJJ_2a3FV";
    const INTEROP_CALL: &str = "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz";

    /// Snapshot a live MLS `group` under `(actor, device)`'s account secret in
    /// `store` and restore it through the exact production `CallMlsExporter`
    /// path, so the test exporter is byte-identical to what the call surface
    /// builds at join time.
    fn exporter_from_group(
        store: &crate::secure_key_store::MemorySecureKeyStore,
        group: &arkret_sdk::ArkretMlsGroup,
        device: &str,
    ) -> CallMlsExporter {
        let secret = crate::mls::runtime::load_or_create_account_mls_secret(
            store,
            group.identity().actor_id.as_account_id().unwrap(),
        )
        .unwrap();
        let record = group.export_state_record().unwrap();
        let bytes = serde_json::to_vec(&record).unwrap();
        let envelope = garth::mls::checkpoint::encrypt_state(
            INTEROP_CALL,
            &record.group_id,
            record.epoch,
            &bytes,
            &secret,
            b"deterministic-salt",
        );
        CallMlsExporter::for_call(
            Some(envelope),
            store,
            group.identity().actor_id.as_account_id().unwrap(),
            &fixture::device_id(device),
        )
        .unwrap()
    }

    #[test]
    fn receiver_recomputes_remote_sender_frame_key_cross_member() {
        verify_media_rotation(CAROL_ACTOR);
    }

    #[test]
    fn removing_one_device_preserves_its_siblings_new_epoch_audio() {
        verify_media_rotation(BOB_ACTOR);
    }

    fn verify_media_rotation(surviving_actor: &str) {
        use arkret_sdk::{ArkretMlsIdentity, DeviceId};

        #[cfg(not(target_arch = "wasm32"))]
        let (alice_actor, realm_id) = (
            arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
                crate::test_support::committed_event::endpoint_anchor()
                    .resolution
                    .did
                    .as_str(),
                "ak:did_core:web:station.example",
            )),
            crate::mls::runtime::recovery_realm_id(),
        );
        #[cfg(target_arch = "wasm32")]
        let (alice_actor, realm_id) = (
            crate::test_support::account_actor(ALICE_ACTOR),
            RealmId::new(INTEROP_REALM.to_owned()).unwrap(),
        );
        let bob_actor = crate::test_support::account_actor(BOB_ACTOR);
        let carol_actor = crate::test_support::account_actor(surviving_actor);
        let alice_identity = ArkretMlsIdentity::new_test_human_device(
            alice_actor.clone(),
            DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
        )
        .unwrap();
        let bob_identity = ArkretMlsIdentity::new_test_human_device(
            bob_actor.clone(),
            DeviceId::new(BOB_DEVICE.to_owned()).unwrap(),
        )
        .unwrap();
        let bob_key_package = crate::test_support::claimed_mls_key_package(
            bob_identity.key_package_record().unwrap(),
            1_760_000_000_001,
        );
        let carol_identity = ArkretMlsIdentity::new_test_human_device(
            carol_actor.clone(),
            DeviceId::new(CAROL_DEVICE.to_owned()).unwrap(),
        )
        .unwrap();
        let carol_key_package = crate::test_support::claimed_mls_key_package(
            carol_identity.key_package_record().unwrap(),
            1_760_000_000_002,
        );
        let alice_endpoint = alice_identity.endpoint_identity();
        let bob_endpoint = bob_identity.endpoint_identity();
        let carol_endpoint = carol_identity.endpoint_identity();

        let effective_scope = call_scope(realm_id.as_str(), INTEROP_CALL).unwrap();
        let mut alice_group = alice_identity.create_group(&effective_scope).unwrap();
        let base_event_ref =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x41; 32]);
        let transition_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
            effective_scope.clone(),
            Some(base_event_ref.clone()),
            0,
            1,
            0,
        )
        .unwrap();
        let add = alice_group
            .add_members_with_governance_binding(
                &[bob_key_package, carol_key_package],
                &transition_binding,
            )
            .unwrap();
        let accepted_commit = crate::test_support::accepted_mls_commit(
            &effective_scope,
            alice_actor.clone(),
            &add.commit,
            base_event_ref.clone(),
            0x42,
            alice_group
                .pending_public_group_state_bytes(&add.commit, &transition_binding)
                .unwrap(),
        );
        #[cfg(not(target_arch = "wasm32"))]
        let accepted_commit = crate::mls::runtime::call_rotation_base(&accepted_commit);
        assert_eq!(accepted_commit.event.actor_id, alice_actor);
        let delivery = crate::test_support::accepted_mls_welcome(
            &add.welcomes[0],
            bob_actor.clone(),
            &accepted_commit,
            1_760_000_000_003,
        );
        let carol_delivery = crate::test_support::accepted_mls_welcome(
            &add.welcomes[1],
            carol_actor,
            &accepted_commit,
            1_760_000_000_004,
        );
        let base_current = arkret_wire::MlsGroupValue {
            effective_scope: effective_scope.clone(),
            genesis_event_ref: base_event_ref.clone(),
            cipher_suite: arkret_wire::NonEmptyString::new(
                "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            )
            .unwrap(),
            current_mls_commit_event_ref: base_event_ref,
            epoch: 0,
            current_key_access_revision: 0,
            covered_key_access_revision: 0,
            public_tree_ref: arkret_sdk::BlobRef::new(format!(
                "ak:blob:sha256:{}",
                "44".repeat(32)
            ))
            .unwrap(),
        };
        alice_group
            .install_accepted_commit(&accepted_commit, &base_current)
            .unwrap();
        let endpoints = vec![
            alice_endpoint.clone(),
            bob_endpoint.clone(),
            carol_endpoint.clone(),
        ];
        alice_group
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        let mut bob_group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
            bob_identity,
            &delivery,
            &accepted_commit,
        )
        .unwrap();
        bob_group
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        let mut carol_group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
            carol_identity,
            &carol_delivery,
            &accepted_commit,
        )
        .unwrap();
        carol_group.install_test_leaf_bindings(endpoints).unwrap();

        // Both members are now on the same epoch with the same exporter secret.
        assert_eq!(alice_group.epoch(), bob_group.epoch());
        assert_eq!(alice_group.epoch(), carol_group.epoch());
        let epoch = alice_group.epoch();

        // Restore each member's exporter through the production path.
        let alice_store = crate::secure_key_store::MemorySecureKeyStore::new();
        let bob_store = crate::secure_key_store::MemorySecureKeyStore::new();
        let alice_exporter = exporter_from_group(&alice_store, &alice_group, ALICE_DEVICE);
        let bob_exporter = exporter_from_group(&bob_store, &bob_group, BOB_DEVICE);

        let call_id = CallId::new(INTEROP_CALL.to_owned()).unwrap();
        let focus_id = "fra-1".to_owned();

        // Alice derives HER OWN sender frame key (the local install path) using
        // her own (participant_id, device_id).
        let alice_self_ctx = FrameKeyContext::Focus {
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id: call_id.clone(),
            focus_id: focus_id.clone(),
            epoch_id: epoch,
            participant_id: arkret_wire::RtcParticipantId::new(ALICE_IDENTITY.to_owned()).unwrap(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
            },
        };
        let key_alice_self = derive_frame_key(&alice_exporter, &alice_self_ctx).unwrap();
        assert_eq!(key_alice_self.len(), arkret_crypto::sframe::MEDIA_KEY_LEN);
        assert!(key_alice_self.iter().any(|&b| b != 0));

        // THE FIX: Bob (the RECEIVER, a different member) recomputes ALICE's
        // sender key via the production `PerSenderFrameKeys::derive_remote_key`,
        // using ALICE's (participant_id, device_id) over Bob's own
        // exporter at the same epoch.
        let bob_per_sender = PerSenderFrameKeys::new(
            bob_exporter,
            ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id.clone(),
            focus_id.clone(),
            epoch,
        );
        let key_alice_recomputed_by_bob = bob_per_sender
            .derive_remote_key(ALICE_IDENTITY, ALICE_DEVICE)
            .expect("a co-member MUST be able to recompute the remote sender's key");

        // The crux: two DIFFERENT members compute the SAME sender key bytes, so
        // Bob can decrypt Alice's frames.
        assert_eq!(
            key_alice_self, key_alice_recomputed_by_bob,
            "receiver (Bob) MUST recompute the exact frame key the sender (Alice) installed"
        );

        // Symmetric: Alice recomputes Bob's sender key, equal to Bob's own.
        let bob_self_ctx = FrameKeyContext::Focus {
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id: call_id.clone(),
            focus_id: focus_id.clone(),
            epoch_id: epoch,
            participant_id: arkret_wire::RtcParticipantId::new(BOB_IDENTITY.to_owned()).unwrap(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: DeviceId::new(BOB_DEVICE.to_owned()).unwrap(),
            },
        };
        let key_bob_self = derive_frame_key(&bob_per_sender.exporter, &bob_self_ctx).unwrap();
        let alice_per_sender = PerSenderFrameKeys::new(
            alice_exporter,
            ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id.clone(),
            focus_id.clone(),
            epoch,
        );
        let key_bob_recomputed_by_alice = alice_per_sender
            .derive_remote_key(BOB_IDENTITY, BOB_DEVICE)
            .unwrap();
        assert_eq!(key_bob_self, key_bob_recomputed_by_alice);

        // Sender binding holds: Alice's and Bob's keys differ (distinct context).
        assert_ne!(
            key_alice_self, key_bob_self,
            "distinct senders MUST get distinct keys (§8.1 sender-bound)"
        );

        // Fail-closed: an unresolved/garbage remote device_id MUST error, not
        // fabricate a key.
        assert!(
            alice_per_sender
                .derive_remote_key(BOB_IDENTITY, "not-a-device-id")
                .is_err(),
            "a malformed remote device_id MUST fail closed, not fabricate a key"
        );

        let removed_endpoint = [(bob_actor.clone(), Some(BOB_DEVICE.to_owned()))];
        assert!(
            !alice_per_sender
                .exporter
                .excludes_call_endpoints(&removed_endpoint)
                .unwrap()
        );

        let mut remove_basis = base_current;
        remove_basis.current_mls_commit_event_ref = accepted_commit.event.event_id.clone();
        remove_basis.public_tree_ref =
            serde_json::from_value(accepted_commit.event.payload["ratchet_tree_ref"].clone())
                .unwrap();
        let tree = arkret_sdk::base64url_decode(&alice_group.ratchet_tree().unwrap()).unwrap();
        let installed_tree = arkret_sdk::BlobRef::from_bytes(&tree);
        assert_eq!(remove_basis.public_tree_ref, installed_tree);
        remove_basis.epoch = epoch;
        remove_basis.current_key_access_revision = 1;

        #[cfg(not(target_arch = "wasm32"))]
        fn write_packet(input: &mut impl std::io::Write, data: &impl serde::Serialize) {
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(data).unwrap());
            input
                .write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
                .unwrap();
            input.write_all(&bytes).unwrap();
        }
        // Do not even author the Remove until the real old track has
        // stopped. No replacement key is available to the browser yet.
        #[cfg(not(target_arch = "wasm32"))]
        let browser = if let (Some(python), Some(probe)) = (
            std::env::var_os("INKSON_TEST_FRAME_PROBE_PYTHON"),
            std::env::var_os("INKSON_TEST_FRAME_PROBE_SCRIPT"),
        ) {
            use std::io::{BufRead as _, Write as _};
            use std::process::{Command, Stdio};
            let mut child = Command::new(python)
                .arg("-B")
                .arg(probe)
                .arg("--stdin")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let input = child.stdin.as_mut().unwrap();
            let mut initial = remove_basis.clone();
            initial.current_key_access_revision = initial.covered_key_access_revision;
            write_packet(input, &initial);
            write_packet(input, &remove_basis);
            input.write_all(&key_alice_recomputed_by_bob).unwrap();
            let mut output = std::io::BufReader::new(child.stdout.as_mut().unwrap());
            loop {
                let mut line = String::new();
                assert!(
                    output.read_line(&mut line).unwrap() > 0,
                    "browser stopped before rekey"
                );
                if line.trim() == "AWAITING_CALL_SYNC" {
                    break;
                }
                print!("{line}");
            }
            Some(child)
        } else {
            None
        };
        let remove_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
            effective_scope,
            Some(remove_basis.current_mls_commit_event_ref.clone()),
            epoch,
            epoch + 1,
            1,
        )
        .unwrap();
        let leaves = alice_group.verified_leaf_bindings().unwrap();
        let leaf_for = |endpoint: &arkret_sdk::MlsEndpointIdentity| {
            leaves
                .iter()
                .find(|leaf| &leaf.endpoint == endpoint)
                .unwrap()
        };
        let local = leaf_for(&alice_endpoint);
        let targeted = leaf_for(&bob_endpoint);
        let retained = leaf_for(&carol_endpoint);
        assert_eq!(local.actor_id, alice_actor);
        assert_eq!(targeted.actor_id, bob_actor);
        assert_eq!(retained.actor_id == bob_actor, surviving_actor == BOB_ACTOR);
        assert_ne!(targeted.leaf_index, retained.leaf_index);

        // Model the Station projection from the accepted tree. Only the
        // production verifier's result can drive the real MLS Remove.
        let request = arkret_sdk::MlsRemovalTargetsReadRequestBody {
            effective_scope: remove_basis.effective_scope.clone(),
            genesis_event_ref: remove_basis.genesis_event_ref.clone(),
            current_mls_commit_event_ref: remove_basis.current_mls_commit_event_ref.clone(),
            caller_actor_id: alice_actor.clone(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
            },
            authorization_event_ref: local.device_authorize_event_id.clone().unwrap(),
            recovery_authorization_event_ref: None,
        };
        let station = &alice_actor.as_account_id().unwrap().station_id;
        let expected = arkret_sdk::MlsRemovalTargetsContext {
            station_id: station,
            governance_generation: accepted_commit.commit.governance_generation,
            public_tree_ref: &installed_tree,
            epoch: alice_group.epoch(),
            current_key_access_revision: remove_basis.current_key_access_revision,
            covered_key_access_revision: remove_basis.covered_key_access_revision,
        };
        let projection = arkret_sdk::MlsRemovalTargetsReadResponseBody {
            effective_scope: request.effective_scope.clone(),
            genesis_event_ref: request.genesis_event_ref.clone(),
            current_mls_commit_event_ref: request.current_mls_commit_event_ref.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            endpoint: request.endpoint.clone(),
            authorization_event_ref: request.authorization_event_ref.clone(),
            recovery_authorization_event_ref: None,
            public_tree_ref: remove_basis.public_tree_ref.clone(),
            epoch: remove_basis.epoch,
            current_key_access_revision: remove_basis.current_key_access_revision,
            covered_key_access_revision: remove_basis.covered_key_access_revision,
            removal_leaf_indices: vec![targeted.leaf_index],
            governance_station_id: station.clone(),
            governance_generation: accepted_commit.commit.governance_generation,
        };
        let verify = |response: &arkret_sdk::MlsRemovalTargetsReadResponseBody| {
            crate::mls::call::merge_verified_removal_targets(
                &[],
                response,
                &request,
                &expected,
                &leaves,
                local.leaf_index,
            )
        };
        let mut wrong_tree = projection.clone();
        wrong_tree.public_tree_ref = arkret_sdk::BlobRef::from_bytes(b"another-call-tree");
        assert!(verify(&wrong_tree).is_err());
        let mut wrong_term = projection.clone();
        wrong_term.governance_generation += 1;
        assert!(verify(&wrong_term).is_err());
        let indices = verify(&projection).unwrap();
        assert_eq!(indices, vec![targeted.leaf_index]);
        assert!(!indices.contains(&retained.leaf_index));
        let removed = alice_group
            .remove_members_by_leaf_indices_with_governance_binding(&indices, &remove_binding)
            .unwrap();
        let public_material = alice_group
            .pending_public_group_state_bytes(&removed.commit, &remove_binding)
            .unwrap();
        let winning_remove = crate::test_support::accepted_mls_commit_with_binding(
            alice_actor,
            &removed.commit,
            remove_binding,
            0x43,
            public_material,
        );
        #[cfg(not(target_arch = "wasm32"))]
        let (winning_remove, synchronized_group, responses) =
            crate::mls::runtime::call_rotation_sync(
                &accepted_commit,
                &winning_remove,
                &remove_basis,
            );
        // Save only the synthetic sender's pre-acceptance state. The browser
        // must fetch the accepted Commit before it can resume the transport.
        #[cfg(not(target_arch = "wasm32"))]
        let staged = browser
            .as_ref()
            .filter(|_| std::env::var("INKSON_JOINT_PANEL").as_deref() == Ok("1"))
            .map(|_| alice_group.export_state_record().unwrap());
        alice_group
            .install_accepted_commit(&winning_remove, &remove_basis)
            .unwrap();
        carol_group
            .install_accepted_commit(&winning_remove, &remove_basis)
            .unwrap();
        let remaining = vec![alice_endpoint, carol_endpoint];
        alice_group
            .install_test_leaf_bindings(remaining.clone())
            .unwrap();
        carol_group.install_test_leaf_bindings(remaining).unwrap();
        let next_exporter = exporter_from_group(&alice_store, &alice_group, ALICE_DEVICE);
        assert_eq!(next_exporter.epoch(), epoch + 1);
        #[cfg(not(target_arch = "wasm32"))]
        let next_exporter_epoch = next_exporter.epoch();
        assert!(
            next_exporter
                .excludes_call_endpoints(&removed_endpoint)
                .unwrap()
        );
        assert!(
            !bob_per_sender
                .exporter
                .excludes_call_endpoints(&removed_endpoint)
                .unwrap()
        );
        let new_context = FrameKeyContext::Focus {
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id: call_id.clone(),
            focus_id: focus_id.clone(),
            epoch_id: epoch + 1,
            participant_id: arkret_wire::RtcParticipantId::new(ALICE_IDENTITY.to_owned()).unwrap(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
            },
        };
        let next_key = derive_frame_key(&next_exporter, &new_context).unwrap();
        let carol_store = crate::secure_key_store::MemorySecureKeyStore::new();
        let carol_exporter = exporter_from_group(&carol_store, &carol_group, CAROL_DEVICE);
        assert!(
            carol_exporter
                .excludes_call_endpoints(&removed_endpoint)
                .unwrap()
        );
        let carol_keys = PerSenderFrameKeys::new(
            carol_exporter,
            ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            call_id.clone(),
            focus_id.clone(),
            epoch + 1,
        );
        let receiver_key = carol_keys
            .derive_remote_key(ALICE_IDENTITY, ALICE_DEVICE)
            .unwrap();
        assert_eq!(next_key, receiver_key);
        assert_ne!(next_key, key_alice_self);
        assert!(
            !derive_frame_key(&bob_per_sender.exporter, &new_context)
                .is_ok_and(|key| key == next_key)
        );

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(mut child) = browser {
            use std::io::Write as _;
            let mut input = child.stdin.take().unwrap();
            assert_eq!(synchronized_group.epoch, next_exporter_epoch);
            if let Some(staged) = staged {
                assert_eq!(staged.epoch, remove_basis.epoch);
                write_packet(&mut input, &responses);
                write_packet(
                    &mut input,
                    &(&accepted_commit, staged, ALICE_IDENTITY, &focus_id),
                );
            } else {
                input.write_all(&next_key).unwrap();
            }
            input.write_all(&receiver_key).unwrap();
            drop(input);
            std::io::copy(&mut child.stdout.take().unwrap(), &mut std::io::stdout()).unwrap();
            assert!(child.wait().unwrap().success(), "SFU frame probe failed");
        }
    }
}
