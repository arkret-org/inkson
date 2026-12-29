//! Chime-driven push registration orchestrator.
//!
//! `crate::push` has long shipped the building blocks (token source, register
//! request builder, registration-state persistence helper). What was missing
//! was a *single* end-to-end orchestrator that
//! resolves a real platform token via the active [`PushTokenProvider`],
//! posts the register-device request through the chime [`ArkretPushClient`]
//! pointed at the authenticated Station, and returns the resulting
//! [`PushRegistrationState`] for the caller to persist through its live store
//! handle.
//! The Floria gateway URL is request data only; Inkson never contacts that
//! gateway directly.
//!
//! The orchestrator deliberately does **not** silently fall back to a
//! placeholder push key. If the active provider declines (or none is
//! installed), the orchestrator returns
//! [`PushRegistrationError::NoRealToken`]. Tests / dev sandboxes that want
//! placeholder behaviour keep using `crate::push::build_register_request`
//! directly, which is still gated by `ensure_production_register_request`.
//!
//! ## Wiring sketch
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use inkson::push::{set_push_token_provider, FcmPushTokenProvider};
//! use inkson::push_registration::{register_via_chime, RegisterContext};
//!
//! set_push_token_provider(Arc::new(FcmPushTokenProvider));
//! let outcome = register_via_chime(RegisterContext {
//!     station_url: "https://station.example".into(),
//!     floria_gateway_url: "https://push.example/_arkret/edge/push/notify".into(),
//!     device_id: "dev-inkson".into(),
//!     account_id: Some(active_account.authority.clone()),
//! }, persisted_grant, holder, evidence).await?;
//! ```

use arkret_push::PushRegisterDeviceResponseBody;
use chime::{
    ArkretPushClient, ChimePushRegisterDeviceRequest, GatewayBinding, PushDeviceConfig,
    PushGatewayType, PushPreferences, PushRegistrationState, build_register_device_request,
};

use crate::identity::account_auth::grant_dpop::DpopHandle;
use crate::identity::session_refresh::grant_matches_station;
use crate::push::{
    current_platform, ensure_production_register_request, floria_gateway_url,
    registration_state_from_response,
};
use crate::secure_key_store::{UserLocalStore, default_secure_key_store};
use crate::state::PersistedSessionGrant;

/// Errors the orchestrator surfaces back to the UI / login flow.
#[derive(Debug, thiserror::Error)]
pub enum PushRegistrationError {
    /// No `PushTokenProvider` installed, or the installed one declined
    /// (permission denied, browser closed, FCM token not yet available).
    /// The caller should surface a "notifications disabled" UX rather
    /// than retrying immediately.
    #[error("no real push token available for platform `{platform}`: {reason}")]
    NoRealToken {
        platform: &'static str,
        reason: String,
    },
    /// The provider returned a token that still trips
    /// [`ensure_production_register_request`] (e.g. matches the placeholder
    /// markers). Treated as a hard fail-closed — we never want to ship a
    /// dev marker into a real gateway.
    #[error("rejected placeholder token: {0}")]
    PlaceholderTokenRejected(String),
    /// Building the register-device wire body failed (validation,
    /// gateway URL malformed, etc.).
    #[error("build register request failed: {0}")]
    BuildRequest(anyhow::Error),
    /// chime SDK reported a transport / HTTP failure.
    #[error("chime transport failure: {0}")]
    Transport(String),
    /// The account grant or its DPoP holder is unavailable.
    #[error("no coauth session grant available for chime registration")]
    MissingSessionGrant,
    /// The persisted grant is not usable for this registration.
    #[error("coauth session grant cannot be used for chime: {reason}")]
    SessionGrantMismatch { reason: String },
    /// An unexpected internal error.
    #[error("push registration failed: {0}")]
    Other(anyhow::Error),
}

/// Inputs scoped to the authenticated Station and device.
#[derive(Clone, Debug)]
pub struct RegisterContext {
    /// Station base URL — the chime client posts the
    /// register-device request here. The push gateway URL itself
    /// (floria) goes in the request body's `push_gateway` field.
    pub station_url: String,
    /// Floria gateway notify URL. Stamped into the register request as
    /// `push_gateway`. Falls back to [`floria_gateway_url`] (which is
    /// env-driven and resolves to an empty no-op in release builds
    /// without `INKSON_FLORIA_URL` set) when empty.
    pub floria_gateway_url: String,
    /// Authenticated account device ID.
    pub device_id: String,
    /// Exact owning Station-local account. If omitted, filled only from the
    /// validated persisted session grant, never inferred from a URL or DID.
    pub account_id: Option<arkret_sdk::AccountId>,
}

#[derive(Clone, Debug)]
pub struct UnregisterContext {
    pub station_url: String,
    pub device_id: String,
}

/// Outcome of a successful chime-driven registration. The caller owns
/// persistence so Glory UI paths can write through the live state handle
/// after the network await.
#[derive(Clone, Debug)]
pub struct RegisterOutcome {
    pub state: PushRegistrationState,
    pub response: PushRegisterDeviceResponseBody,
    pending: PendingWrite,
}

#[derive(Clone)]
struct ChimeSessionGrantHeaders {
    session_grant: String,
}

impl std::fmt::Debug for ChimeSessionGrantHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChimeSessionGrantHeaders([REDACTED])")
    }
}

/// Resolve a real token via the installed `PushTokenProvider`, build a
/// chime register-device request, post it through the chime SDK, and
/// return the resulting `PushRegistrationState` for the caller to persist.
///
/// On non-wasm targets the chime client uses reqwest+rustls+tokio. On
/// wasm32 the same client routes through the browser Fetch API (no rustls, no tokio runtime), so
/// the browser build drives a real HTTP POST to the Station.
pub async fn register_via_chime(
    mut ctx: RegisterContext,
    persisted_grant: Option<PersistedSessionGrant>,
    holder: Option<DpopHandle>,
    evidence: Option<crate::state::RecoveryMaterialEvidence>,
) -> Result<RegisterOutcome, PushRegistrationError> {
    let session_grant = resolve_chime_session_grant(&mut ctx, persisted_grant.as_ref())?;
    let token = resolve_real_token(&ctx).await?;
    let mut request = build_register_request(&ctx, &token)?;
    ensure_production_register_request(&request)
        .map_err(|err| PushRegistrationError::PlaceholderTokenRejected(err.to_string()))?;

    let client = chime_client(&ctx.station_url, holder, &session_grant)?;

    let mut pending = PendingWrite::load(&ctx, evidence.as_ref())
        .await
        .map_err(PushRegistrationError::Other)?;
    request.request_id = Some(
        arkret_wire::RequestId::new(
            pending
                .route
                .request_id()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("ak:request:{}", crate::operation::uuid_v7())),
        )
        .map_err(|error| PushRegistrationError::Other(error.into()))?,
    );
    let digest = request
        .registration_intent_digest()
        .map_err(|e| PushRegistrationError::Other(e.into()))?;
    let response = loop {
        request.event = Some(
            pending
                .prepare(
                    &ctx,
                    &session_grant,
                    digest.clone(),
                    request.request_id.as_ref().map(ToString::to_string),
                    Some(&request),
                )
                .await
                .map_err(PushRegistrationError::Other)?,
        );
        match client.register_device_with_request(&request).await {
            Ok(response) => break response,
            Err(error) => {
                if !pending.rebase_after_conflict(&error, None).await {
                    return Err(PushRegistrationError::Transport(error.to_string()));
                }
                // The target and signed intent remain immutable. A changed account,
                // provider or local intent makes prepare or its durable CAS fail.
                request.event = None;
            }
        }
    };

    if pending.route.revision().checked_add(1) != Some(response.body.revision) {
        return Err(PushRegistrationError::Other(anyhow::anyhow!(
            "unexpected push route revision"
        )));
    }
    let state = registration_state_from_response(&request, &response.body);

    Ok(RegisterOutcome {
        state,
        response: response.body,
        pending,
    })
}

pub(crate) struct UnregisterOutcome(PendingWrite);

impl UnregisterOutcome {
    pub(crate) async fn acknowledge_persisted(mut self) -> anyhow::Result<()> {
        self.0.commit().await
    }
}

pub(crate) async fn unregister_via_chime(
    ctx: UnregisterContext,
    persisted_grant: Option<PersistedSessionGrant>,
    holder: Option<DpopHandle>,
    registration: Option<chime::PushRegistrationState>,
    evidence: Option<crate::state::RecoveryMaterialEvidence>,
) -> Result<UnregisterOutcome, PushRegistrationError> {
    let mut grant_ctx = RegisterContext {
        station_url: ctx.station_url.clone(),
        floria_gateway_url: String::new(),
        device_id: ctx.device_id.clone(),
        account_id: registration
            .as_ref()
            .and_then(|state| state.account_id.clone()),
    };
    let session_grant = resolve_chime_session_grant(&mut grant_ctx, persisted_grant.as_ref())?;
    let mut request = crate::push::build_unregister_request(&ctx.device_id, registration.as_ref())
        .map_err(PushRegistrationError::BuildRequest)?;
    let client = chime_client(&ctx.station_url, holder, &session_grant)?;
    let mut pending = PendingWrite::load(&grant_ctx, evidence.as_ref())
        .await
        .map_err(PushRegistrationError::Other)?;
    if registration.as_ref().map(|state| state.revision)
        != Some(
            pending
                .route
                .retry_from_revision
                .unwrap_or(pending.route.revision()),
        )
    {
        return Err(PushRegistrationError::Other(anyhow::anyhow!(
            "registration revision no longer current"
        )));
    }
    let digest = request
        .registration_intent_digest()
        .map_err(|e| PushRegistrationError::Other(e.into()))?;
    loop {
        request.event = Some(
            pending
                .prepare(&grant_ctx, &session_grant, digest.clone(), None, None)
                .await
                .map_err(PushRegistrationError::Other)?,
        );
        match client.unregister_device_with_request(&request).await {
            Ok(_) => break,
            Err(error) => {
                if !pending
                    .rebase_after_conflict(&error, Some(request.push_registration_handle.as_str()))
                    .await
                {
                    return Err(PushRegistrationError::Transport(error.to_string()));
                }
                // The target and signed intent remain immutable. A changed account,
                // provider or local intent makes prepare or its durable CAS fail.
                request.event = None;
            }
        }
    }
    Ok(UnregisterOutcome(pending))
}

// Persist the signed Event before sending. An interrupted write must retry
// the same timestamp, signature, request ID and CAS expectation. The provider
// token stays outside this slot and outside the signed Event.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteState {
    id: String,
    revision: u64,
    // Preserve the original installation revision and the one-write budget
    // in the same durable CAS as the re-signed Event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_from_revision: Option<u64>,
    retry_intent_digest: Option<arkret_wire::Hash>,
    request_id: Option<String>,
    event: Option<arkret_wire::Event>,
}

impl RouteState {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    fn bind(&mut self, route: String) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.id.is_empty() || self.id == route,
            "another gateway is bound to this registration"
        );
        self.id = route;
        Ok(())
    }

    fn route_id(&self) -> anyhow::Result<&str> {
        anyhow::ensure!(!self.id.is_empty(), "no persisted push route");
        Ok(self.id.as_str())
    }

    fn pending(
        &self,
        request_id: Option<&str>,
        digest: &arkret_wire::Hash,
    ) -> anyhow::Result<Option<&arkret_wire::Event>> {
        if self.retry_from_revision.is_some() {
            anyhow::ensure!(
                self.retry_intent_digest.as_ref() == Some(digest)
                    && self.request_id.as_deref() == request_id,
                "push retry must preserve the original intent"
            );
        }
        let Some(event) = &self.event else {
            return Ok(None);
        };
        anyhow::ensure!(
            self.request_id.as_deref() == request_id
                && event
                    .payload
                    .get("registration_intent_digest")
                    .and_then(|v| v.as_str())
                    == Some(digest.as_str()),
            "another push route write is unresolved"
        );
        Ok(Some(event))
    }

    fn stage(
        &mut self,
        event: arkret_wire::Event,
        request_id: Option<String>,
    ) -> anyhow::Result<()> {
        self.event = Some(event);
        self.request_id = request_id;
        Ok(())
    }

    fn commit(&mut self) -> anyhow::Result<()> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("push revision exhausted"))?;
        self.event = None;
        self.request_id = None;
        self.retry_from_revision = None;
        self.retry_intent_digest = None;
        Ok(())
    }
}

#[derive(Clone)]
struct PendingWrite {
    key: String,
    previous: Option<Vec<u8>>,
    realm: arkret_sdk::RealmId,
    route: RouteState,
}

impl std::fmt::Debug for PendingWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingWrite([REDACTED])")
    }
}

impl PendingWrite {
    async fn load(
        ctx: &RegisterContext,
        evidence: Option<&crate::state::RecoveryMaterialEvidence>,
    ) -> anyhow::Result<Self> {
        let evidence =
            evidence.ok_or_else(|| anyhow::anyhow!("missing signed device authority"))?;
        anyhow::ensure!(
            ctx.account_id.as_ref() == Some(&evidence.account_id)
                && ctx.device_id == evidence.device_id.as_str(),
            "push authority changed"
        );
        let local = UserLocalStore::new(evidence.account_id.clone(), evidence.device_id.clone())?;
        let key = local.secret_key("push.register.inkson");
        let previous = default_secure_key_store("inkson")
            .read_secret_bytes_durable(&key)
            .await?;
        let route = match previous.as_deref().filter(|v| !v.is_empty()) {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => RouteState::default(),
        };
        Ok(Self {
            key,
            previous: previous.map(|bytes| bytes.to_vec()),
            realm: evidence.principal_control_realm_id.clone(),
            route,
        })
    }

    async fn save(&mut self) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec(&self.route)?;
        anyhow::ensure!(
            default_secure_key_store("inkson")
                .compare_exchange_secret_bytes_durable(&self.key, self.previous.as_deref(), &bytes)
                .await?,
            "concurrent push route update"
        );
        self.previous = Some(bytes);
        Ok(())
    }

    async fn prepare(
        &mut self,
        ctx: &RegisterContext,
        session: &ChimeSessionGrantHeaders,
        digest: arkret_wire::Hash,
        request_id: Option<String>,
        gateway: Option<&chime::ChimePushRegisterDeviceRequest>,
    ) -> anyhow::Result<arkret_wire::Event> {
        let account_id = ctx
            .account_id
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing push account"))?;
        let device_id = arkret_sdk::DeviceId::new(ctx.device_id.clone())?;
        let gateway_id = if let Some(request) = gateway {
            anyhow::ensure!(
                request.push_gateway == floria_gateway_url(),
                "unapproved push gateway URL"
            );
            let configured = std::env::var("INKSON_FLORIA_ID")
                .ok()
                .or_else(|| option_env!("INKSON_FLORIA_ID").map(str::to_owned))
                .ok_or_else(|| anyhow::anyhow!("missing approved INKSON_FLORIA_ID"))?;
            let id = arkret_sdk::DidCoreId::new(configured)?;
            let route = request.intent()?.push_route(&id)?;
            self.route.bind(route)?;
            Some(id)
        } else {
            None
        };
        if let Some(event) = self.route.pending(request_id.as_deref(), &digest)? {
            return Ok(event.clone());
        }
        let push_route = self.route.route_id()?.to_owned();
        let expected_server_revision = self.route.revision();
        let payload = if let Some(push_gateway_id) = gateway_id {
            let (_, public) = crate::mls::runtime::load_or_create_device_hpke_keypair_durable(
                default_secure_key_store("inkson").as_ref(),
                &account_id,
                &device_id,
            )
            .await?;
            arkret_sdk::DevicePushRoutePayload::Active(arkret_sdk::DevicePushRouteActivePayload {
                account_id: account_id.clone(),
                device_id,
                push_route,
                expected_server_revision,
                registration_intent_digest: digest,
                push_gateway_id,
                encryption_key: crate::identity::did_key::encode_x25519_multibase(&public),
                capabilities: vec!["blind_wakeup".to_owned()],
                expires_at: None,
                updated_at: None,
            })
        } else {
            arkret_sdk::DevicePushRoutePayload::Revoked(arkret_sdk::DevicePushRouteRevokedPayload {
                account_id: account_id.clone(),
                device_id,
                push_route,
                expected_server_revision,
                registration_intent_digest: digest,
                revoked: arkret_sdk::PushRouteRevokedMarker,
                updated_at: None,
            })
        };
        let op = crate::operation::TypedOperationBuilder::new_for_station::<
            arkret_sdk::event_spec::DevicePushRoute,
        >(
            self.realm.as_str(),
            account_id.principal_id.as_str(),
            account_id.station_id.clone(),
            payload,
        )
        .build_sdk_event("inkson")?;
        let event = crate::transport::auth::with_event_submitter(
            &ctx.station_url,
            session.session_grant.clone(),
            move |submitter| async move {
                anyhow::ensure!(
                    submitter.authority()? == &account_id,
                    "push account changed"
                );
                Ok(submitter
                    .author_for_direct_submission(&op)
                    .await?
                    .into_event())
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!(e.display()))?;
        self.route.stage(event.clone(), request_id)?;
        self.save().await?;
        Ok(event)
    }

    async fn rebase_after_conflict(
        &mut self,
        error: &chime::PushRegistrationError,
        push_registration_handle: Option<&str>,
    ) -> bool {
        use arkret_wire::ServiceOperationId as Op;
        use arkret_wire::recovery::{Recovery, select};
        let chime::PushRegistrationError::HttpStatus {
            status,
            error: Some(problem),
            ..
        } = error
        else {
            return false;
        };
        let Some(event) = self.route.event.as_ref() else {
            return false;
        };
        let mut evidence = std::collections::BTreeMap::new();
        let op = match (push_registration_handle, self.route.request_id.as_deref()) {
            (Some(id), None) if !id.is_empty() => {
                evidence.insert("push_registration_handle".into(), serde_json::json!(id));
                Op::EdgePushDeviceRegistrationCommandUnregisterV1
            }
            (None, Some(id)) if !id.is_empty() => {
                evidence.insert("request_id".into(), serde_json::json!(id));
                Op::EdgePushDeviceRegistrationCommandRegisterV1
            }
            _ => return false,
        };
        evidence.insert("event".into(), serde_json::json!(event));
        if select(
            op,
            "session_grant",
            *status,
            problem,
            &evidence,
            u32::from(self.route.retry_from_revision.is_some()),
        ) != Some(Recovery::Once("resync_state_and_rebase"))
        {
            return false;
        }
        let Some(revision) = problem
            .extensions
            .get("current_revision")
            .and_then(|v| {
                arkret_canonical::serde_helpers::replace_expected_int64_decimal::deserialize(v).ok()
            })
            .filter(|n| *n > self.route.revision)
        else {
            return false;
        };
        let Some(digest) = event
            .payload
            .get("registration_intent_digest")
            .and_then(|value| serde_json::from_value::<arkret_wire::Hash>(value.clone()).ok())
        else {
            return false;
        };
        self.route.retry_intent_digest = Some(digest);
        self.route.retry_from_revision = Some(self.route.revision);
        self.route.revision = revision;
        self.route.event = None;
        self.save().await.is_ok()
    }

    async fn commit(&mut self) -> anyhow::Result<()> {
        self.route.commit()?;
        self.save().await
    }
}

impl RegisterOutcome {
    pub(crate) async fn acknowledge_persisted(mut self) -> anyhow::Result<()> {
        self.pending.commit().await
    }
}

fn chime_client(
    station_url: &str,
    holder: Option<DpopHandle>,
    session_grant: &ChimeSessionGrantHeaders,
) -> Result<ArkretPushClient, PushRegistrationError> {
    let holder = holder.ok_or(PushRegistrationError::MissingSessionGrant)?;
    Ok(ArkretPushClient::new(station_url).with_dpop_session(
        session_grant.session_grant.clone(),
        move |url, grant| {
            let holder = holder.clone();
            Box::pin(async move {
                holder
                    .sdk_dpop_auth_for_access_token(grant)
                    .proof_for(&reqwest::Method::POST, url)
                    .map_err(|_| chime::PushRegistrationError::MissingField("dpop"))
            })
        },
    ))
}

fn resolve_chime_session_grant(
    ctx: &mut RegisterContext,
    persisted_grant: Option<&PersistedSessionGrant>,
) -> Result<ChimeSessionGrantHeaders, PushRegistrationError> {
    let grant = persisted_grant
        .cloned()
        .ok_or(PushRegistrationError::MissingSessionGrant)?;
    if !grant_matches_station(&grant, &ctx.station_url) {
        return Err(PushRegistrationError::SessionGrantMismatch {
            reason: "persisted grant belongs to a different Station".to_owned(),
        });
    }
    if grant.device_id.as_str() != ctx.device_id {
        return Err(PushRegistrationError::SessionGrantMismatch {
            reason: format!(
                "persisted grant device_id {} does not match {}",
                grant.device_id, ctx.device_id
            ),
        });
    }
    if ctx
        .account_id
        .as_ref()
        .is_some_and(|account| account != &grant.account_id)
    {
        return Err(PushRegistrationError::SessionGrantMismatch {
            reason: "persisted grant belongs to a different AccountId".to_owned(),
        });
    }
    ctx.account_id = Some(grant.account_id.clone());

    Ok(ChimeSessionGrantHeaders {
        session_grant: grant.session_grant.as_str().to_owned(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
async fn resolve_real_token(_ctx: &RegisterContext) -> Result<String, PushRegistrationError> {
    use crate::push::{push_token_provider, resolve_provider_push_token};

    let Some(provider) = push_token_provider() else {
        return Err(PushRegistrationError::NoRealToken {
            platform: "desktop",
            reason: "no PushTokenProvider installed via set_push_token_provider".to_owned(),
        });
    };
    let platform = provider.platform();

    match resolve_provider_push_token(None) {
        Ok(Some(token)) if !token.is_empty() => Ok(token),
        Ok(_) => Err(PushRegistrationError::NoRealToken {
            platform,
            reason: "provider returned no token (permission denied / not yet ready)".to_owned(),
        }),
        Err(err) => Err(PushRegistrationError::NoRealToken {
            platform,
            reason: err.to_string(),
        }),
    }
}

#[cfg(target_arch = "wasm32")]
async fn resolve_real_token(_ctx: &RegisterContext) -> Result<String, PushRegistrationError> {
    use crate::push::{push_token_provider, resolve_provider_push_token};

    let Some(provider) = push_token_provider() else {
        return Err(PushRegistrationError::NoRealToken {
            platform: "web",
            reason: "no PushTokenProvider installed via set_push_token_provider".to_owned(),
        });
    };
    let platform = provider.platform();

    match resolve_provider_push_token(option_env!("INKSON_VAPID_PUBLIC_KEY")).await {
        Ok(Some(token)) if !token.is_empty() => Ok(token),
        Ok(_) => Err(PushRegistrationError::NoRealToken {
            platform,
            reason: "provider returned no token (permission denied / not yet ready)".to_owned(),
        }),
        Err(err) => Err(PushRegistrationError::NoRealToken {
            platform,
            reason: err.to_string(),
        }),
    }
}

/// Build the unsigned request used for registration, before assigning its request ID.
pub fn build_register_request(
    ctx: &RegisterContext,
    push_key: &str,
) -> Result<ChimePushRegisterDeviceRequest, PushRegistrationError> {
    let push_gateway = if ctx.floria_gateway_url.trim().is_empty() {
        floria_gateway_url()
    } else {
        ctx.floria_gateway_url.clone()
    };
    let binding = GatewayBinding::new(PushGatewayType::Standard, push_gateway);
    let prefs = PushPreferences {
        enabled: true,
        allow_insecure_loopback_push_gateway: cfg!(any(
            debug_assertions,
            feature = "joint-loopback-discovery"
        )),
        gateways: vec![binding.clone()],
        ..Default::default()
    };
    let platform = current_platform();
    let config = PushDeviceConfig {
        account_id: ctx.account_id.clone(),
        device_id: ctx.device_id.as_str(),
        credential: chime::PlatformPushCredential {
            token: push_key,
            platform: Some(platform),
        },
        app_id: Some(super::APP_ID),
        domestic_app_id: None,
        visible_notification_opt_in: false,
        request_id: None,
    };
    build_register_device_request(&config, &binding, &prefs).map_err(|err| {
        PushRegistrationError::BuildRequest(anyhow::anyhow!("build register-device request: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use jiff::SignedDuration;

    use super::*;
    use crate::push::{FcmPushTokenProvider, PushTokenProvider};
    use crate::state::PersistedSessionGrant;
    // Shared hermetic state-store fixture from `local_state`.
    use crate::state::isolated_store_for_tests as isolated_store;

    /// Test-only token source that hands back a fixed real-looking
    /// token. Lets us exercise the full orchestrator without wiring a
    /// real OS keychain or browser pushManager.
    #[derive(Clone, Debug)]
    struct FixedTokenProvider {
        token: String,
        platform: &'static str,
    }

    impl PushTokenProvider for FixedTokenProvider {
        fn platform(&self) -> &'static str {
            self.platform
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn subscribe(&self, _vapid: Option<&str>) -> anyhow::Result<Option<String>> {
            Ok(Some(self.token.clone()))
        }

        #[cfg(target_arch = "wasm32")]
        fn subscribe<'a>(
            &'a self,
            _vapid: Option<&'a str>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>>
        {
            let token = self.token.clone();
            Box::pin(async move { Ok(Some(token)) })
        }
    }

    fn ctx(device: &str) -> RegisterContext {
        RegisterContext {
            station_url: "https://principal.example".to_owned(),
            floria_gateway_url: "https://push.example/_arkret/edge/push/notify".to_owned(),
            device_id: device.to_owned(),
            account_id: Some(arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            )),
        }
    }

    fn persisted_grant(device: &str) -> PersistedSessionGrant {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pem = signing
            .to_pkcs8_pem(Default::default())
            .expect("encode session grant key")
            .to_string();
        PersistedSessionGrant {
            session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
                "header.payload.signature",
            ),
            session_private_key_pem: pem,
            grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            audience_id: arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            granted_scope: Vec::new(),
            account_id: arkret_sdk::AccountId::new(
                crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            device_id: arkret_sdk::DeviceId::new(device.to_owned()).unwrap(),
            station_url: url::Url::parse("https://principal.example/").unwrap(),
            grant_expires_at: Some(
                arkret_canonical::Timestamp::now() + SignedDuration::from_hours(1),
            ),
            stored_at: arkret_canonical::Timestamp::now(),
            pending_refresh: None,
        }
    }

    #[test]
    fn crashed_rebase_preserves_intent_and_retry_budget() {
        let digest = |bytes: &[u8]| {
            arkret_wire::Hash::new(arkret_sdk::canonical::sha256_digest(bytes)).unwrap()
        };
        for id in [Some("request".to_owned()), None] {
            let route = RouteState {
                revision: 7,
                retry_from_revision: Some(3),
                retry_intent_digest: Some(digest(b"original")),
                request_id: id.clone(),
                ..Default::default()
            };
            let mut restored: RouteState =
                serde_json::from_slice(&serde_json::to_vec(&route).unwrap()).unwrap();
            assert!(
                restored
                    .pending(id.as_deref(), &digest(b"original"))
                    .unwrap()
                    .is_none()
            );
            assert!(
                restored
                    .pending(id.as_deref(), &digest(b"rotated"))
                    .is_err()
            );
            assert!(
                restored
                    .pending(Some("changed"), &digest(b"original"))
                    .is_err()
            );
            assert_eq!(restored.retry_from_revision, Some(3));
            restored.commit().unwrap();
            assert!(restored.retry_intent_digest.is_none());
            assert!(restored.retry_from_revision.is_none());
        }
    }

    #[test]
    fn build_request_uses_floria_url_as_push_gateway() {
        let request = build_register_request(
            &ctx("ak:device:01904100-0000-7000-8000-000000000004"),
            "apns:01234567890abcdef",
        )
        .expect("build");
        assert_eq!(
            request.device_id.as_str(),
            "ak:device:01904100-0000-7000-8000-000000000004"
        );
        assert_eq!(request.push_key(), "apns:01234567890abcdef");
        assert_eq!(
            request.push_gateway,
            "https://push.example/_arkret/edge/push/notify"
        );
        assert_eq!(request.app_id.as_deref(), Some("inkson"));
        assert_eq!(
            request.platform.as_deref(),
            Some(current_platform().as_str())
        );
    }

    #[test]
    fn empty_gateway_context_uses_runtime_config_or_fails_closed() {
        let mut c = ctx("ak:device:01904100-0000-7000-8000-000000000004");
        c.floria_gateway_url = "   ".to_owned();
        let configured = floria_gateway_url();
        let result = build_register_request(&c, "apns:01234567890abcdef");
        if configured.is_empty() {
            let PushRegistrationError::BuildRequest(error) = result.unwrap_err() else {
                panic!("missing runtime gateway must fail during request construction");
            };
            assert_eq!(
                error.to_string(),
                "build register-device request: missing required Arkret push field: push_gateway"
            );
        } else {
            let request = result.expect("configured runtime gateway must build");
            assert_eq!(request.push_gateway, configured);
        }
    }

    #[test]
    fn resolves_persisted_grant_for_dpop() {
        let device_id = "ak:device:01904100-0000-7000-8000-000000000005";
        let mut store = isolated_store("grant-headers");
        store.set_session_grant(Some(persisted_grant(device_id)));
        let mut context = ctx(device_id);
        context.account_id = None;

        let headers = resolve_chime_session_grant(&mut context, store.session_grant().as_ref())
            .expect("grant headers");

        assert_eq!(
            headers.session_grant,
            crate::identity::account_auth::grant_dpop::test_session_grant_secret(
                "header.payload.signature"
            )
            .as_str()
        );
        assert_eq!(
            context
                .account_id
                .as_ref()
                .map(|account| account.principal_id.as_str()),
            Some("ak:did_core:web:alice.example")
        );
    }

    #[test]
    fn missing_grant_fails_closed_before_register() {
        let mut context = ctx("ak:device:01904100-0000-7000-8000-000000000004");
        let store = isolated_store("missing-grant");
        let err =
            resolve_chime_session_grant(&mut context, store.session_grant().as_ref()).unwrap_err();
        assert!(matches!(err, PushRegistrationError::MissingSessionGrant));
    }

    #[test]
    fn same_principal_other_station_registration_cannot_reuse_grant() {
        let device = "ak:device:01904100-0000-7000-8000-000000000005";
        let mut context = ctx(device);
        context.account_id.as_mut().unwrap().station_id =
            arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
        let error =
            resolve_chime_session_grant(&mut context, Some(&persisted_grant(device))).unwrap_err();
        assert!(matches!(
            error,
            PushRegistrationError::SessionGrantMismatch { .. }
        ));
    }

    #[test]
    fn placeholder_resolved_token_is_rejected_by_guard() {
        // Even if a buggy provider hands back a placeholder marker, the
        // production guard MUST reject it before we POST.
        let request = build_register_request(
            &ctx("ak:device:01904100-0000-7000-8000-000000000004"),
            "desktop:inkson-dev-placeholder-token",
        )
        .unwrap();
        let err = ensure_production_register_request(&request).unwrap_err();
        assert!(err.to_string().contains("placeholder"));
    }

    #[test]
    fn fcm_provider_advertises_correct_platform_via_trait_object() {
        // Sanity: the orchestrator depends on the trait surface, so a
        // concrete provider must satisfy `Send + Sync` and expose its
        // platform without panicking.
        let provider: Arc<dyn PushTokenProvider> = Arc::new(FcmPushTokenProvider);
        assert_eq!(provider.platform(), "fcm");
    }

    #[test]
    fn fixed_provider_subscribe_returns_token_native() {
        // Native test only — the wasm `subscribe` returns an async
        // future that requires a runtime to drive.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let provider = FixedTokenProvider {
                token: "fcm:real-token".to_owned(),
                platform: "fcm",
            };
            let token = provider.subscribe(None).unwrap().unwrap();
            assert_eq!(token, "fcm:real-token");
        }
    }
}
