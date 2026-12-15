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
//! }, persisted_grant, holder).await?;
//! ```

use arkret_models_integration::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};
use chime::{
    ArkretPushClient, ChimePushRegisterDeviceRequest, GatewayBinding, PushDeviceConfig,
    PushGatewayType, PushPreferences, PushRegistrationState, build_register_device_request,
};

use crate::identity::account_auth::grant_dpop::DpopHandle;
use crate::identity::session_refresh::grant_matches_station;
use crate::push::token_source::current_platform;
use crate::push::{
    ensure_production_register_request, floria_gateway_url, registration_state_from_response,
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
    pending: (String, Vec<u8>),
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
/// wasm32 the same client routes through reqwest's fetch-backed wasm32
/// backend (no rustls, no tokio runtime), so the browser build drives a
/// real HTTP POST to the Station.
pub async fn register_via_chime(
    mut ctx: RegisterContext,
    persisted_grant: Option<PersistedSessionGrant>,
    holder: Option<DpopHandle>,
) -> Result<RegisterOutcome, PushRegistrationError> {
    let session_grant = resolve_chime_session_grant(&mut ctx, persisted_grant.as_ref())?;
    let token = resolve_real_token(&ctx).await?;
    let mut request = build_request(&ctx, &token)?;
    ensure_production_register_request(&request)
        .map_err(|err| PushRegistrationError::PlaceholderTokenRejected(err.to_string()))?;

    let client = chime_client(&ctx.station_url, holder, &session_grant)?;

    let pending = prepare_intent(&mut request)
        .await
        .map_err(PushRegistrationError::Other)?;
    let response = client
        .register_device_with_request(&request)
        .await
        .map_err(|err| PushRegistrationError::Transport(err.to_string()))?;

    let state = registration_state_from_response(&request, &response.body);

    Ok(RegisterOutcome {
        state,
        response: response.body,
        pending,
    })
}

pub async fn unregister_via_chime(
    ctx: UnregisterContext,
    persisted_grant: Option<PersistedSessionGrant>,
    holder: Option<DpopHandle>,
    registration: Option<chime::PushRegistrationState>,
) -> Result<PushUnregisterDeviceResponseBody, PushRegistrationError> {
    let mut grant_ctx = RegisterContext {
        station_url: ctx.station_url.clone(),
        floria_gateway_url: String::new(),
        device_id: ctx.device_id.clone(),
        account_id: registration
            .as_ref()
            .and_then(|state| state.account_id.clone()),
    };
    let session_grant = resolve_chime_session_grant(&mut grant_ctx, persisted_grant.as_ref())?;
    let request = crate::push::build_unregister_request(&ctx.device_id, registration.as_ref())
        .map_err(PushRegistrationError::BuildRequest)?;
    let client = chime_client(&ctx.station_url, holder, &session_grant)?;
    let response = client
        .unregister_device_with_request(&request)
        .await
        .map_err(|err| PushRegistrationError::Transport(err.to_string()))?;
    Ok(response.body)
}

// The protected slot holds only a request ID and digest, never a provider token.
// A changed request cannot silently replace an unresolved operation.
async fn prepare_intent(
    request: &mut ChimePushRegisterDeviceRequest,
) -> anyhow::Result<(String, Vec<u8>)> {
    let local = UserLocalStore::new(
        request
            .account_id
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing push account"))?,
        arkret_sdk::DeviceId::new(request.device_id.clone())?,
    )?;
    let key = local.secret_key("push.register.inkson");
    let store = default_secure_key_store("inkson");
    let digest = arkret_sdk::canonical::canonical_sha256(request)?;
    let old = store.read_secret_bytes_durable(&key).await?;
    let bytes = if let Some(bytes) = old.as_deref().filter(|v| !v.is_empty()) {
        bytes.to_vec()
    } else {
        let bytes = serde_json::to_vec(&(
            format!("ak:request:{}", crate::operation::uuid_v7()),
            &digest,
        ))?;
        anyhow::ensure!(
            store
                .compare_exchange_secret_bytes_durable(&key, old.as_deref(), &bytes)
                .await?,
            "concurrent push registration"
        );
        bytes
    };
    let (request_id, saved_digest): (String, String) = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        saved_digest == digest,
        "another push registration is unresolved"
    );
    request.request_id = Some(request_id);
    Ok((key, bytes))
}

impl RegisterOutcome {
    pub(crate) async fn acknowledge_persisted(&self) -> anyhow::Result<()> {
        let (key, bytes) = &self.pending;
        default_secure_key_store("inkson")
            .compare_exchange_secret_bytes_durable(key, Some(bytes), b"")
            .await?;
        Ok(())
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
            holder
                .sdk_dpop_auth_for_access_token(grant)
                .proof_for(&reqwest::Method::POST, url)
                .map_err(|_| chime::PushRegistrationError::MissingField("dpop"))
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

    match resolve_provider_push_token(None).await {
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

fn build_request(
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
        allow_insecure_loopback_push_gateway: true,
        gateways: vec![binding.clone()],
        ..Default::default()
    };
    let platform = current_platform();
    let config = PushDeviceConfig {
        account_id: ctx.account_id.clone(),
        device_id: ctx.device_id.as_str(),
        push_key: Some(push_key),
        platform: Some(platform),
        app_id: Some("inkson"),
        domestic_app_id: None,
        registration_id: None,
        display_name: Some("inkson"),
        visible_notification_opt_in: false,
        idempotency_key: None,
        request_id: None,
    };
    build_register_device_request(&config, &binding, &prefs).map_err(|err| {
        PushRegistrationError::BuildRequest(anyhow::anyhow!("build register-device request: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;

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
            grant_expires_at: Some(Utc::now() + Duration::hours(1)),
            stored_at: Utc::now(),
            pending_refresh: None,
        }
    }

    #[test]
    fn build_request_uses_floria_url_as_push_gateway() {
        let request = build_request(&ctx("dev_inkson"), "apns:01234567890abcdef").expect("build");
        assert_eq!(request.device_id, "dev_inkson");
        assert_eq!(request.push_key, "apns:01234567890abcdef");
        assert_eq!(
            request.push_gateway,
            "https://push.example/_arkret/edge/push/notify"
        );
        assert_eq!(request.app_id.as_deref(), Some("inkson"));
        assert_eq!(request.platform.as_deref(), Some(current_platform()));
    }

    #[test]
    fn empty_gateway_context_uses_runtime_config_or_fails_closed() {
        let mut c = ctx("dev_inkson");
        c.floria_gateway_url = "   ".to_owned();
        let configured = floria_gateway_url();
        let result = build_request(&c, "apns:01234567890abcdef");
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
        let mut context = ctx("dev_inkson");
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
        let request =
            build_request(&ctx("dev_inkson"), "desktop:inkson-dev-placeholder-token").unwrap();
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
