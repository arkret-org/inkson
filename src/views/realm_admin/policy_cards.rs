//! Compact flat-bordered policy cards for `G-17` (Preview Policy, Asset
//! Privacy Policy, Search Policy, Media Service, Scope Read Receipt Policy)
//! built on `settings::widgets` (`event content-card`) and seeded from the
//! verified current cut in [`crate::state::LocalStateStore`].

use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::{InksonContext, View, widgets};
use crate::state::LocalStateStore;
use crate::transport::auth::with_event_submitter;
use crate::views::settings::widgets::{action, card, choice, input, status, switch_toggle};

// These events replace whole values. Refuse to discard settings that the
// compact editor cannot represent, including additional media endpoints.
fn editable_policy(value: &serde_json::Value, selector: &arkret_sdk::CurrentSelector) -> bool {
    use arkret_sdk::CurrentSelector;
    match selector {
        CurrentSelector::RealmPreviewPolicy => serde_json::from_value::<
            arkret_sdk::PreviewPolicyPayloadValue,
        >(value.clone())
        .is_ok_and(|v| {
            v.history.is_none()
                && v.token.is_none()
                && v.audiences == ["invited"]
                && crate::operation::ak_ops::PREVIEW_POLICY_MODES.contains(&v.preview_kind.as_str())
                && v.fields
                    .iter()
                    .all(|field| matches!(field.as_str(), "title" | "avatar_blob_ref" | "summary"))
        }),
        CurrentSelector::RealmAssetPrivacyPolicy => serde_json::from_value::<
            arkret_sdk::RealmAssetPrivacyPolicyValue,
        >(value.clone())
        .is_ok_and(|v| {
            v.upload_ids.is_empty()
                && v.download_proxy_ids.is_empty()
                && v.ohttp_gateway_ids.is_empty()
                && v.max_plaintext_metadata.is_empty()
                && v.download_mode != Some(arkret_sdk::AssetDownloadMode::ClientMirror)
                && (v.allowed_modes.is_empty()
                    || (v.allowed_modes.len() == 1 && v.download_mode == Some(v.allowed_modes[0])))
        }),
        CurrentSelector::RealmSearchPolicy => {
            serde_json::from_value::<arkret_sdk::SearchPolicy>(value.clone()).is_ok_and(|v| {
                v.allowed_service_ids.is_empty()
                    && v.index_retention_ms.is_none()
                    && v.leakage_class.is_none()
                    && v.token_rotation_cadence_ms.is_none()
                    && v.revocation_behavior
                        != Some(arkret_sdk::SearchRevocationBehavior::DropStale)
                    && !v
                        .enabled_profile_refs
                        .contains(&arkret_sdk::SearchProfileRef::ForwardPrivate)
                    && v.data_classes.iter().all(|class| {
                        matches!(
                            class,
                            arkret_sdk::SearchDataClass::BlindTokens
                                | arkret_sdk::SearchDataClass::EncryptedIndex
                        )
                    })
            })
        }
        CurrentSelector::RealmMediaService => serde_json::from_value::<
            arkret_sdk::RealmMediaServiceValue,
        >(value.clone())
        .is_ok_and(|v| {
            v.modes.is_none()
                && v.ice_configuration_url.is_none()
                && v.default_call_mode.is_none()
                && v.allowed_call_modes.is_none()
                && v.foci.len() == 1
                && v.foci.iter().all(|f| {
                    f.focus_kind == arkret_sdk::MediaBackendKind::Livekit
                        && f.region.is_none()
                        && f.capabilities.is_empty()
                        && f.health_url.is_none()
                        && f.cascade_group.is_none()
                })
        }),
        _ => false,
    }
}

fn can_replace_policy(
    context: &InksonContext,
    realm: &str,
    selector: arkret_sdk::CurrentSelector,
) -> bool {
    context.state_store.read(|store| {
        let Some(view) = store.current_product_view() else {
            return false;
        };
        view.complete_cut
            && view.realm_id == realm
            && view.entries.iter().all(|entry| {
                let arkret_sdk::CurrentState::Value {
                    selector: current,
                    value,
                    ..
                } = entry;
                current != &selector || editable_policy(value, current)
            })
    })
}

fn parsed_preview_kind(value: serde_json::Value) -> Option<String> {
    let policy: arkret_sdk::PreviewPolicyPayloadValue = serde_json::from_value(value).ok()?;
    crate::operation::ak_ops::PREVIEW_POLICY_MODES
        .contains(&policy.preview_kind.as_str())
        .then_some(policy.preview_kind)
}

fn read_preview_mode(store: &LocalStateStore, realm_id: &str) -> String {
    store
        .current_product_view()
        .filter(|v| v.realm_id == realm_id)
        .and_then(|v| {
            v.entries.into_iter().find_map(|entry| match entry {
                arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::RealmPreviewPolicy,
                    value,
                    ..
                } => parsed_preview_kind(value),
                _ => None,
            })
        })
        .unwrap_or_else(|| "none".to_owned())
}

fn read_asset_privacy_defaults(store: &LocalStateStore, realm_id: &str) -> (String, bool, bool) {
    store
        .current_product_view()
        .filter(|v| v.realm_id == realm_id)
        .and_then(|v| {
            v.entries.into_iter().find_map(|entry| match entry {
                arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::RealmAssetPrivacyPolicy,
                    value,
                    ..
                } => {
                    let parsed =
                        serde_json::from_value::<arkret_sdk::RealmAssetPrivacyPolicyValue>(value)
                            .ok()?;
                    let mode_str = match parsed
                        .download_mode
                        .unwrap_or(arkret_sdk::AssetDownloadMode::ProviderProxy)
                    {
                        arkret_sdk::AssetDownloadMode::Direct => "direct",
                        arkret_sdk::AssetDownloadMode::OhttpRelay => "ohttp_relay",
                        _ => "provider_proxy",
                    };
                    Some((
                        mode_str.to_owned(),
                        parsed.direct_download_allowed.unwrap_or(false),
                        parsed.client_digest_check_required.unwrap_or(true),
                    ))
                }
                _ => None,
            })
        })
        .unwrap_or_else(|| ("provider_proxy".to_owned(), false, true))
}

fn read_search_defaults(store: &LocalStateStore, realm_id: &str) -> (bool, bool) {
    store
        .current_product_view()
        .filter(|v| v.realm_id == realm_id)
        .and_then(|v| {
            v.entries.into_iter().find_map(|entry| match entry {
                arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::RealmSearchPolicy,
                    value,
                    ..
                } => {
                    let parsed = serde_json::from_value::<arkret_sdk::SearchPolicy>(value).ok()?;
                    Some((
                        parsed
                            .enabled_profile_refs
                            .contains(&arkret_sdk::SearchProfileRef::ClientIndex),
                        parsed
                            .enabled_profile_refs
                            .contains(&arkret_sdk::SearchProfileRef::BlindIndex),
                    ))
                }
                _ => None,
            })
        })
        .unwrap_or((true, false))
}

fn read_media_defaults(
    store: &LocalStateStore,
    realm_id: &str,
) -> (String, String, String, String, bool, bool) {
    store
        .current_product_view()
        .filter(|v| v.realm_id == realm_id)
        .and_then(|v| {
            v.entries.into_iter().find_map(|entry| match entry {
                arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::RealmMediaService,
                    value,
                    ..
                } => {
                    let parsed =
                        serde_json::from_value::<arkret_sdk::RealmMediaServiceValue>(value).ok()?;
                    let focus = parsed.foci.first();
                    Some((
                        parsed.service_id.to_string(),
                        focus
                            .map(|f| f.focus_id.as_str().to_owned())
                            .unwrap_or_else(|| "primary".to_owned()),
                        focus.map(|f| f.token_endpoint.clone()).unwrap_or_default(),
                        focus.map(|f| f.connect_url.clone()).unwrap_or_default(),
                        parsed.recording_supported.unwrap_or(false),
                        parsed.transcription_supported.unwrap_or(false),
                    ))
                }
                _ => None,
            })
        })
        .unwrap_or_else(|| {
            (
                String::new(),
                "primary".to_owned(),
                String::new(),
                String::new(),
                false,
                false,
            )
        })
}

/// `Realm Settings -> Access`: Join Preview Policy (`ak.realm.preview_policy`).
pub(super) fn preview_policy_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
) -> View {
    let initial_mode = context
        .state_store
        .read(|store| read_preview_mode(store, &realm_id));
    let mode = scope.cage(initial_mode);
    let busy = scope.cage(false);
    let status_msg = scope.cage(String::new());
    let weak = scope.downgrade();

    let mode_options = vec![
        (
            "none".to_owned(),
            crate::i18n::tr("realm_admin.policy.preview_disabled"),
        ),
        (
            "directory_card".to_owned(),
            crate::i18n::tr("realm_admin.policy.preview_metadata"),
        ),
        (
            "stripped_state".to_owned(),
            crate::i18n::tr("realm_admin.policy.preview_summary"),
        ),
    ];

    let mode_picker = choice(
        scope,
        context.clone(),
        "realm-preview-policy-mode",
        "realm_admin.policy.preview_title",
        mode,
        mode_options,
        scope.bond(move || !busy.get()),
        move |next| mode.revise(|m| *m = next),
    );

    let save_ctx = context.clone();
    let save_realm = realm_id;
    let save_btn = action(
        scope,
        context.clone(),
        "realm-preview-policy-save",
        "common.save",
        "btn sm primary",
        scope.bond(move || !busy.get()),
        move || {
            let Some(owner) = weak.upgrade() else { return };
            let ctx = save_ctx.clone();
            let realm = save_realm.clone();
            if !can_replace_policy(
                &ctx,
                &realm,
                arkret_sdk::CurrentSelector::RealmPreviewPolicy,
            ) {
                status_msg.revise(|s| *s = crate::i18n::tr("realm_admin.policy.uneditable"));
                return;
            }
            let chosen_mode = mode.get_untracked();
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let fields = match chosen_mode.as_str() {
                    "none" => vec!["title".into()],
                    "directory_card" => vec!["title".into(), "avatar_blob_ref".into()],
                    _ => vec!["title".into(), "avatar_blob_ref".into(), "summary".into()],
                };
                let audiences = vec!["invited".into()];
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_realm_preview_policy(
                            &submitter,
                            &realm,
                            &actor,
                            &chosen_mode,
                            audiences,
                            fields,
                            None,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => status_msg.revise(|s| *s = crate::i18n::tr("common.saved")),
                    Err(err) => status_msg.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    card(
        scope,
        context,
        "realm_admin.policy.preview_title",
        vec![
            mode_picker,
            widgets::line("actions", vec![save_btn]),
            status(status_msg),
        ],
    )
}

/// `Realm Settings -> Security`: Asset Privacy Policy (`ak.realm.asset_privacy_policy`).
pub(super) fn asset_privacy_policy_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
) -> View {
    let (init_mode, init_direct, init_digest) = context
        .state_store
        .read(|store| read_asset_privacy_defaults(store, &realm_id));
    let download_mode = scope.cage(init_mode);
    let direct_allowed = scope.cage(init_direct);
    let digest_required = scope.cage(init_digest);
    let busy = scope.cage(false);
    let status_msg = scope.cage(String::new());
    let weak = scope.downgrade();

    let mode_options = vec![
        (
            "direct".to_owned(),
            crate::i18n::tr("realm_admin.policy.asset_direct"),
        ),
        (
            "provider_proxy".to_owned(),
            crate::i18n::tr("realm_admin.policy.asset_proxy"),
        ),
        (
            "ohttp_relay".to_owned(),
            crate::i18n::tr("realm_admin.policy.asset_ohttp"),
        ),
    ];

    let mode_picker = choice(
        scope,
        context.clone(),
        "realm-asset-privacy-mode",
        "realm_admin.policy.asset_privacy_title",
        download_mode,
        mode_options,
        scope.bond(move || !busy.get()),
        move |next| download_mode.revise(|v| *v = next),
    );

    let save_ctx = context.clone();
    let save_btn = action(
        scope,
        context.clone(),
        "realm-asset-privacy-save",
        "common.save",
        "btn sm primary",
        scope.bond(move || !busy.get()),
        move || {
            let Some(owner) = weak.upgrade() else { return };
            let ctx = save_ctx.clone();
            let realm = realm_id.clone();
            if !can_replace_policy(
                &ctx,
                &realm,
                arkret_sdk::CurrentSelector::RealmAssetPrivacyPolicy,
            ) {
                status_msg.revise(|s| *s = crate::i18n::tr("realm_admin.policy.uneditable"));
                return;
            }
            let parsed_mode = match download_mode.get_untracked().as_str() {
                "direct" => arkret_sdk::AssetDownloadMode::Direct,
                "ohttp_relay" => arkret_sdk::AssetDownloadMode::OhttpRelay,
                _ => arkret_sdk::AssetDownloadMode::ProviderProxy,
            };
            let direct = direct_allowed.get_untracked();
            let digest = digest_required.get_untracked();
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_realm_asset_privacy_policy(
                            &submitter,
                            &realm,
                            &actor,
                            parsed_mode,
                            direct,
                            digest,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => status_msg.revise(|s| *s = crate::i18n::tr("common.saved")),
                    Err(err) => status_msg.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    card(
        scope,
        context.clone(),
        "realm_admin.policy.asset_privacy_title",
        vec![
            mode_picker,
            switch_toggle(
                scope,
                context.clone(),
                "realm-asset-direct-allowed",
                "realm_admin.policy.asset_direct_allowed",
                direct_allowed,
                scope.bond(move || !busy.get()),
                move |v| direct_allowed.revise(|c| *c = v),
            ),
            switch_toggle(
                scope,
                context,
                "realm-asset-digest-check",
                "realm_admin.policy.asset_digest_check",
                digest_required,
                scope.bond(move || !busy.get()),
                move |v| digest_required.revise(|c| *c = v),
            ),
            widgets::line("actions", vec![save_btn]),
            status(status_msg),
        ],
    )
}

/// `Realm Settings -> Security`: Encrypted Search Policy (`ak.realm.search_policy`).
pub(super) fn search_policy_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
) -> View {
    let (init_client, init_blind) = context
        .state_store
        .read(|store| read_search_defaults(store, &realm_id));
    let client_index = scope.cage(init_client);
    let blind_index = scope.cage(init_blind);
    let busy = scope.cage(false);
    let status_msg = scope.cage(String::new());
    let weak = scope.downgrade();

    let save_ctx = context.clone();
    let save_btn = action(
        scope,
        context.clone(),
        "realm-search-policy-save",
        "common.save",
        "btn sm primary",
        scope.bond(move || !busy.get()),
        move || {
            let Some(owner) = weak.upgrade() else { return };
            let ctx = save_ctx.clone();
            let realm = realm_id.clone();
            if !can_replace_policy(&ctx, &realm, arkret_sdk::CurrentSelector::RealmSearchPolicy) {
                status_msg.revise(|s| *s = crate::i18n::tr("realm_admin.policy.uneditable"));
                return;
            }
            let mut profiles = Vec::new();
            let mut classes = Vec::new();
            if client_index.get_untracked() {
                profiles.push(arkret_sdk::SearchProfileRef::ClientIndex);
                classes.push(arkret_sdk::SearchDataClass::EncryptedIndex);
            }
            if blind_index.get_untracked() {
                profiles.push(arkret_sdk::SearchProfileRef::BlindIndex);
                classes.push(arkret_sdk::SearchDataClass::BlindTokens);
            }
            if classes.is_empty() {
                classes.push(arkret_sdk::SearchDataClass::EncryptedIndex);
            }
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_realm_search_policy(
                            &submitter, &realm, &actor, profiles, classes,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => status_msg.revise(|s| *s = crate::i18n::tr("common.saved")),
                    Err(err) => status_msg.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    card(
        scope,
        context.clone(),
        "realm_admin.policy.search_title",
        vec![
            switch_toggle(
                scope,
                context.clone(),
                "realm-search-client-index",
                "realm_admin.policy.search_client_index",
                client_index,
                scope.bond(move || !busy.get()),
                move |v| client_index.revise(|c| *c = v),
            ),
            switch_toggle(
                scope,
                context,
                "realm-search-blind-index",
                "realm_admin.policy.search_blind_index",
                blind_index,
                scope.bond(move || !busy.get()),
                move |v| blind_index.revise(|c| *c = v),
            ),
            widgets::line("actions", vec![save_btn]),
            status(status_msg),
        ],
    )
}

/// `Realm Settings -> Security`: Media Service (`ak.realm.media_service`).
pub(super) fn media_service_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
) -> View {
    let (init_did, init_focus, init_token, init_conn, init_rec, init_trans) = context
        .state_store
        .read(|store| read_media_defaults(store, &realm_id));
    let service_did = scope.cage(init_did);
    let focus_id = scope.cage(init_focus);
    let token_url = scope.cage(init_token);
    let connect_url = scope.cage(init_conn);
    let recording = scope.cage(init_rec);
    let transcription = scope.cage(init_trans);
    let busy = scope.cage(false);
    let status_msg = scope.cage(String::new());
    let weak = scope.downgrade();

    let save_ctx = context.clone();
    let save_btn = action(
        scope,
        context.clone(),
        "realm-media-service-save",
        "common.save",
        "btn sm primary",
        scope.bond(move || {
            !busy.get()
                && !service_did.get().trim().is_empty()
                && !token_url.get().trim().is_empty()
                && !connect_url.get().trim().is_empty()
        }),
        move || {
            let Some(owner) = weak.upgrade() else { return };
            let parsed_service =
                match arkret_sdk::DidCoreId::new(service_did.get_untracked().trim().to_owned()) {
                    Ok(id) => id,
                    Err(err) => {
                        status_msg.revise(|s| *s = err.to_string());
                        return;
                    }
                };
            let ctx = save_ctx.clone();
            let realm = realm_id.clone();
            if !can_replace_policy(&ctx, &realm, arkret_sdk::CurrentSelector::RealmMediaService) {
                status_msg.revise(|s| *s = crate::i18n::tr("realm_admin.policy.uneditable"));
                return;
            }
            let f_id = focus_id.get_untracked();
            let t_url = token_url.get_untracked();
            let c_url = connect_url.get_untracked();
            let rec = recording.get_untracked();
            let trans = transcription.get_untracked();
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_realm_media_service(
                            &submitter,
                            &realm,
                            &actor,
                            parsed_service,
                            &f_id,
                            arkret_sdk::MediaBackendKind::Livekit,
                            &t_url,
                            &c_url,
                            rec,
                            trans,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => status_msg.revise(|s| *s = crate::i18n::tr("common.saved")),
                    Err(err) => status_msg.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    card(
        scope,
        context.clone(),
        "realm_admin.policy.media_service_title",
        vec![
            input(
                scope,
                context.clone(),
                "realm-media-service-id",
                "realm_admin.policy.media_service_id",
                service_did,
                scope.bond(move || !busy.get()),
            ),
            input(
                scope,
                context.clone(),
                "realm-media-token-url",
                "realm_admin.policy.media_token_url",
                token_url,
                scope.bond(move || !busy.get()),
            ),
            input(
                scope,
                context.clone(),
                "realm-media-connect-url",
                "realm_admin.policy.media_connect_url",
                connect_url,
                scope.bond(move || !busy.get()),
            ),
            switch_toggle(
                scope,
                context.clone(),
                "realm-media-recording",
                "realm_admin.policy.media_recording",
                recording,
                scope.bond(move || !busy.get()),
                move |v| recording.revise(|c| *c = v),
            ),
            switch_toggle(
                scope,
                context,
                "realm-media-transcription",
                "realm_admin.policy.media_transcription",
                transcription,
                scope.bond(move || !busy.get()),
                move |v| transcription.revise(|c| *c = v),
            ),
            widgets::line("actions", vec![save_btn]),
            status(status_msg),
        ],
    )
}

/// `Realm Settings -> Chats`: Read Receipt Policy (`ak.scope.read_receipt_policy`).
pub(super) fn read_receipt_policy_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
) -> View {
    let (init_disclosure, init_visibility) = context.state_store.read(|store| {
        if let Some(policy) = store.read_receipt_policy_for_realm(&realm_id) {
            let d = match policy.disclosure {
                arkret_sdk::ReadReceiptDisclosure::Required => "required",
                arkret_sdk::ReadReceiptDisclosure::Disabled => "disabled",
                arkret_sdk::ReadReceiptDisclosure::Optional => "optional",
            };
            let v = match policy.visibility {
                arkret_sdk::ReadReceiptVisibility::Public => "public",
                arkret_sdk::ReadReceiptVisibility::Private => "private",
                arkret_sdk::ReadReceiptVisibility::Members => "members",
            };
            (d.to_owned(), v.to_owned())
        } else {
            ("optional".to_owned(), "members".to_owned())
        }
    });
    let disclosure = scope.cage(init_disclosure);
    let visibility = scope.cage(init_visibility);
    let busy = scope.cage(false);
    let status_msg = scope.cage(String::new());
    let weak = scope.downgrade();

    let disclosure_options = vec![
        (
            "optional".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_optional"),
        ),
        (
            "required".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_required"),
        ),
        (
            "disabled".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_disabled"),
        ),
    ];
    let visibility_options = vec![
        (
            "members".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_vis_members"),
        ),
        (
            "public".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_vis_public"),
        ),
        (
            "private".to_owned(),
            crate::i18n::tr("realm_admin.policy.receipts_vis_private"),
        ),
    ];

    let disclosure_picker = choice(
        scope,
        context.clone(),
        "realm-read-receipts-disclosure",
        "realm_admin.policy.receipts_disclosure_label",
        disclosure,
        disclosure_options,
        scope.bond(move || !busy.get()),
        move |next| disclosure.revise(|v| *v = next),
    );
    let visibility_picker = choice(
        scope,
        context.clone(),
        "realm-read-receipts-visibility",
        "realm_admin.policy.receipts_visibility_label",
        visibility,
        visibility_options,
        scope.bond(move || !busy.get()),
        move |next| visibility.revise(|v| *v = next),
    );

    let save_ctx = context.clone();
    let save_btn = action(
        scope,
        context.clone(),
        "realm-read-receipt-policy-save",
        "common.save",
        "btn sm primary",
        scope.bond(move || !busy.get()),
        move || {
            let Some(owner) = weak.upgrade() else { return };
            let ctx = save_ctx.clone();
            let realm = realm_id.clone();
            let d = match disclosure.get_untracked().as_str() {
                "required" => arkret_sdk::ReadReceiptDisclosure::Required,
                "disabled" => arkret_sdk::ReadReceiptDisclosure::Disabled,
                _ => arkret_sdk::ReadReceiptDisclosure::Optional,
            };
            let v = match visibility.get_untracked().as_str() {
                "public" => arkret_sdk::ReadReceiptVisibility::Public,
                "private" => arkret_sdk::ReadReceiptVisibility::Private,
                _ => arkret_sdk::ReadReceiptVisibility::Members,
            };
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_scope_read_receipt_policy(
                            &submitter, &realm, &actor, d, v,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => status_msg.revise(|s| *s = crate::i18n::tr("common.saved")),
                    Err(err) => status_msg.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    card(
        scope,
        context,
        "realm_admin.policy.read_receipts_title",
        vec![
            disclosure_picker,
            visibility_picker,
            widgets::line("actions", vec![save_btn]),
            status(status_msg),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_editor_protects_custom_preview_and_asset_rules() {
        let preview = serde_json::json!({"preview_kind": "directory_card", "fields": ["title"], "audiences": ["invited"]});
        assert_eq!(
            parsed_preview_kind(preview.clone()).as_deref(),
            Some("directory_card")
        );
        let mut both = preview.clone();
        both["mode"] = serde_json::json!("directory_card");
        assert!(parsed_preview_kind(both.clone()).is_none());
        both.as_object_mut().unwrap().remove("preview_kind");
        assert!(parsed_preview_kind(both).is_none());
        let mut unknown = preview.clone();
        unknown["preview_kind"] = serde_json::json!("unknown");
        assert!(parsed_preview_kind(unknown).is_none());
        assert!(editable_policy(
            &preview,
            &arkret_sdk::CurrentSelector::RealmPreviewPolicy
        ));
        let mut custom = preview;
        custom["audiences"] = serde_json::json!(["realm_member"]);
        assert!(!editable_policy(
            &custom,
            &arkret_sdk::CurrentSelector::RealmPreviewPolicy
        ));
        let asset = serde_json::json!({"download_mode": "provider_proxy", "allowed_modes": ["provider_proxy", "direct"]});
        assert!(!editable_policy(
            &asset,
            &arkret_sdk::CurrentSelector::RealmAssetPrivacyPolicy
        ));
    }
}
