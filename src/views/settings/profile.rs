//! Account identity, staged avatar cropping, and the server-issued invite locator.
use controller::SettingsController;
use glory::prelude::{Length, Style, image};

use super::model::session_identity_labels;
use super::*;

fn avatar_picker(
    scope: &Scope,
    context: Rc<InksonContext>,
    controller: SettingsController,
    key: &str,
    label_key: &str,
) -> View {
    let select = controller.clone();
    let pending = controller.pending_avatar_crop;
    let epoch = controller.avatar_selection_epoch;
    let status = controller.avatar_upload_status;
    let uploading = controller.avatar_uploading;
    let removing = controller.avatar_removing;
    let state = controller.avatar_file_read.clone().on_begin(move || {
        epoch.revise(|epoch| epoch.advance());
        status.revise(|value| *value = crate::i18n::tr("settings.avatar.processing"));
    });
    crate::components::avatar_uploader::image_file_picker_labeled_with_state(
        context.clone(),
        key.to_owned(),
        context.translated(scope, label_key).into(),
        scope
            .bond(move || !uploading.get() && !removing.get())
            .into(),
        Rc::new(move |image| {
            select
                .clone()
                .stage_avatar_crop(image.bytes, image.media_type)
        }),
        Rc::new(move |error| {
            pending.revise(|crop| *crop = None);
            status.revise(|value| *value = error);
        }),
        state,
    )
}

pub(super) fn page(scope: &Scope, context: Rc<InksonContext>) -> View {
    let controller = SettingsController::new(scope, context.clone());
    controller::avatar_selection_boundary(scope, controller.clone());
    let hydrate = controller.clone();
    let hydrate_context = context.clone();
    let generation = context.session_generation.get();
    let account = context.active_account.get();
    let token = context.token.get();
    let base = context.base_url.get();
    let account_avatar = context.account_avatar();
    let avatar_ticket = account_avatar.begin_read();
    spawn(scope, async move {
        let result = with_authed_sdk_client(&base, token, |http| async move {
            crate::transport::account::account_viewer(&http).await
        })
        .await;
        if !hydrate_context.session_matches(generation, &account)
            || !avatar_ticket
                .as_ref()
                .is_some_and(|ticket| account_avatar.is_current(ticket))
        {
            return;
        }
        match result {
            Ok(viewer) => {
                if let Some(ticket) = avatar_ticket.as_ref() {
                    let avatar = viewer
                        .profile
                        .as_ref()
                        .and_then(|profile| profile.avatar_blob_ref.as_ref())
                        .map(ToString::to_string);
                    account_avatar.resolve(ticket, avatar);
                }
                if let Some(profile) = viewer.profile {
                    let profile = profile.into_inner();
                    hydrate
                        .profile_display_name
                        .revise(|value| *value = profile.display_name);
                    hydrate.profile_bio.revise(|value| {
                        *value = profile
                            .profile_fields
                            .get("biography")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    });
                }
            }
            Err(error) => tracing::warn!(?error, "settings profile hydration failed"),
        }
    });
    let name = controller.profile_display_name;
    let bio = controller.profile_bio;
    let text_busy = controller.profile_text_saving;
    let profile_enabled = scope.bond(move || !text_busy.get());
    let save = controller.clone();
    let save_context = context.clone();
    let file_picker = avatar_picker(
        scope,
        context.clone(),
        controller.clone(),
        "settings-avatar-input",
        "settings.avatar.upload",
    );
    let cancel_read = controller.clone();
    let reading = controller.avatar_reading;
    let cancel_read_control = reactive(reading, {
        let context = context.clone();
        move |scope, reading| {
            if !reading {
                return empty();
            }
            let cancel_read = cancel_read.clone();
            action(
                scope,
                context.clone(),
                "settings-avatar-read-cancel",
                "settings.avatar.cancel_crop",
                "secondary",
                true,
                move || cancel_read.clone().cancel_avatar_crop(),
            )
        }
    });
    // All account avatar surfaces read the same root-owned canonical state.
    let avatar_bridge_context = context.clone();
    let avatar_bridge = controller.profile_avatar_blob_ref;
    scope.effect(move || {
        let display = avatar_bridge_context.account_avatar_display();
        if avatar_bridge.get_untracked() != display {
            avatar_bridge.revise(|value| *value = display);
        }
    });
    let _avatar_state = controller.clone();
    let avatar_context = context.clone();
    let avatar_ref = controller.profile_avatar_blob_ref;
    let nonce = controller.avatar_refresh_nonce;
    let avatar = reactive(
        scope.bond(move || (avatar_ref.get(), nonce.get())),
        move |scope, (blob_ref, _)| {
            let context = avatar_context.clone();
            let principal = context
                .principal_id
                .get()
                .map(|value| value.to_string())
                .unwrap_or_default();
            crate::components::identity_avatar(
                scope,
                context,
                crate::components::IdentityAvatarProps {
                    seed: principal,
                    alt_text: crate::i18n::tr("settings.avatar.account_alt"),
                    blob_ref: (!blob_ref.is_empty()).then_some(blob_ref),
                    class: "avatar-img lg settings-avatar settings-avatar-preview settings-account-avatar".into(),
                    test_id: Some("settings-avatar-preview".into()),
                },
            )
        },
    );
    let crop_state = controller.clone();
    let crop_context = context.clone();
    let pending = controller.pending_avatar_crop;
    let uploading = controller.avatar_uploading;
    let removing = controller.avatar_removing;
    let reading = controller.avatar_reading;
    let zoom = controller.avatar_crop_zoom;
    let pan_x = controller.avatar_crop_x;
    let pan_y = controller.avatar_crop_y;
    let crop_enabled = scope.bond(move || !uploading.get() && !removing.get() && !reading.get());
    let cancel_enabled = scope.bond(move || !uploading.get() && !removing.get());
    let crop = reactive(pending, move |scope, selection| {
        let Some(selection) = selection else {
            return empty();
        };
        let context = crop_context.clone();
        let upload = crop_state.clone();
        let upload_context = context.clone();
        let cancel = crop_state.clone();
        let mut controls: Vec<View> = [
            (
                "settings-avatar-crop-zoom",
                "settings.avatar.zoom",
                zoom,
                100.0,
                300.0,
            ),
            (
                "settings-avatar-crop-x",
                "settings.avatar.pan_x",
                pan_x,
                -100.0,
                100.0,
            ),
            (
                "settings-avatar-crop-y",
                "settings.avatar.pan_y",
                pan_y,
                -100.0,
                100.0,
            ),
        ]
        .into_iter()
        .map(|(key, label, value, min, max)| {
            let selected = scope.bond(move || f64::from(value.get()));
            stack(
                "form-field",
                vec![
                    plain(context.translated(scope, label)),
                    Box::new(
                        sapid::slider(key)
                            .unstyled()
                            .class("avatar-crop-slider")
                            .name(context.translated(scope, label))
                            .value(selected)
                            .min(min)
                            .max(max)
                            .step(5.0)
                            .enabled(crop_enabled)
                            .on_value_change(move |next| {
                                value.revise(|value| {
                                    *value = (next.round() as i32).clamp(min as i32, max as i32)
                                })
                            }),
                    ),
                ],
            )
        })
        .collect();
        controls.insert(
            0,
            paragraph(
                "muted settings-avatar-source-size",
                format!(
                    "{} x {} / {}",
                    selection.dimensions.0, selection.dimensions.1, selection.media_type
                ),
            ),
        );
        controls.push(line(
            "actions",
            vec![
                avatar_picker(
                    scope,
                    context.clone(),
                    crop_state.clone(),
                    "settings-avatar-replace-input",
                    "settings.avatar.replace_image",
                ),
                action(
                    scope,
                    context.clone(),
                    "settings-avatar-crop-save",
                    "settings.avatar.upload_cropped",
                    "secondary",
                    crop_enabled,
                    move || {
                        if uploading.get_untracked()
                            || removing.get_untracked()
                            || reading.get_untracked()
                        {
                            return;
                        }
                        let Some(selection) = pending.get() else {
                            return;
                        };
                        uploading.revise(|value| *value = true);
                        upload.clone().upload_cropped_avatar(
                            upload_context.base_url.get(),
                            upload_context.token.get(),
                            upload_context.account_primary_handle.get(),
                            selection,
                            crate::avatar_crop::AvatarCrop {
                                zoom: zoom.get() as f32 / 100.0,
                                pan_x: pan_x.get() as f32 / 100.0,
                                pan_y: pan_y.get() as f32 / 100.0,
                            },
                        );
                    },
                ),
                action(
                    scope,
                    context.clone(),
                    "settings-avatar-crop-cancel",
                    "settings.avatar.cancel_crop",
                    "secondary",
                    cancel_enabled,
                    move || cancel.clone().cancel_avatar_crop(),
                ),
            ],
        ));
        let preview =
            match crate::content::scoped_image_url(scope, &context, &selection.preview_data_url) {
                Ok(source) => Box::new(
                    image()
                        .class("settings-avatar-crop-image")
                        .source(source)
                        .alt(context.translated(scope, "settings.avatar.selected_alt"))
                        .style(scope.bond(move || {
                            let scale = f64::from(zoom.get());
                            Style::new()
                                .position(glory::style::Position::Absolute)
                                .width(Length::Percent(scale))
                                .height(Length::Percent(scale))
                                .left(Length::Percent(
                                    (100.0 - scale) / 2.0 + f64::from(pan_x.get()) / 4.0,
                                ))
                                .top(Length::Percent(
                                    (100.0 - scale) / 2.0 + f64::from(pan_y.get()) / 4.0,
                                ))
                                .object_fit(glory::style::ObjectFit::Cover)
                        })),
                ) as View,
                Err(error) => paragraph("form-hint-warn", error),
            };
        let mut body = Some(glory::ui::group().fill(vec![
            stack("settings-avatar-crop-stage", vec![preview]),
            stack("settings-avatar-crop-controls", controls),
        ]));
        let close = crop_state.clone();
        Box::new(
            sapid::dialog("settings-avatar-crop")
                .unstyled()
                .class("settings-avatar-crop-dialog settings-avatar-crop-editor")
                .name(context.translated(scope, "settings.avatar.edit_dialog"))
                .open(true)
                .show_trigger(false)
                .show_close(false)
                .on_open_change(move |open| {
                    if !open && !uploading.get_untracked() && !removing.get_untracked() {
                        close.clone().cancel_avatar_crop();
                    }
                })
                .content(move || {
                    body.take()
                        .map(|value| Box::new(value) as View)
                        .unwrap_or_else(empty)
                }),
        ) as View
    });
    let clear = controller.clone();
    let clear_context = context.clone();
    let text_status = controller.profile_text_status;
    let upload_status = controller.avatar_upload_status;
    let cache_status = controller.avatar_cache_status;
    let identity = identity_grid(scope, context.clone());
    let session = session_panel(scope, context.clone());
    let applications = application_sessions(scope, context.clone());
    let invite = invite_locator::panel(context.clone(), controller.clone());

    stack(
        "settings-card-grid",
        vec![
            stack(
                "event settings-card-span-2 settings-avatar-card",
                vec![
                    line(
                        "event-head",
                        vec![plain(
                            context.translated(scope, "settings.account.identity"),
                        )],
                    ),
                    stack(
                        "settings-profile-fields",
                        vec![
                            input(
                                scope,
                                context.clone(),
                                "settings-profile-display-name",
                                "settings.profile.display_name",
                                name,
                                profile_enabled,
                            ),
                            field(
                                scope,
                                context.clone(),
                                "settings-profile-biography",
                                "settings.profile.biography",
                                bio,
                                profile_enabled,
                                true,
                                move |next| bio.revise(|value| *value = next),
                            ),
                            line(
                                "actions",
                                vec![action(
                                    scope,
                                    context.clone(),
                                    "settings-profile-save",
                                    "settings.profile.save",
                                    "primary",
                                    profile_enabled,
                                    move || {
                                        save.clone().save_profile_text(
                                            save_context.base_url.get(),
                                            save_context.token.get(),
                                            save_context.account_primary_handle.get(),
                                        )
                                    },
                                )],
                            ),
                            status(text_status),
                        ],
                    ),
                    stack(
                        "settings-avatar-actions",
                        vec![
                            avatar,
                            stack(
                                "settings-avatar-controls",
                                vec![
                                    file_picker,
                                    cancel_read_control,
                                    crop,
                                    reactive(avatar_ref, move |scope, blob| {
                                        if blob.trim().is_empty() {
                                            return empty();
                                        }
                                        let clear = clear.clone();
                                        let clear_context = clear_context.clone();
                                        action(
                                            scope,
                                            context.clone(),
                                            "settings-avatar-clear",
                                            "settings.avatar.clear",
                                            "secondary",
                                            crop_enabled,
                                            move || {
                                                if uploading.get_untracked()
                                                    || removing.get_untracked()
                                                {
                                                    return;
                                                }
                                                removing.revise(|value| *value = true);
                                                clear.clone().cancel_avatar_crop();
                                                clear.clone().remove_avatar(
                                                    clear_context.base_url.get(),
                                                    clear_context.token.get(),
                                                    clear_context.account_primary_handle.get(),
                                                );
                                            },
                                        )
                                    }),
                                    status(upload_status),
                                    status(cache_status),
                                ],
                            ),
                        ],
                    ),
                    identity,
                ],
            ),
            invite,
            applications,
            session,
        ],
    )
}

fn application_sessions(scope: &Scope, context: Rc<InksonContext>) -> View {
    let active = context.active_account;
    let generation = context.session_generation;
    let token = context.token;
    reactive(
        scope.bond(move || (generation.get(), active.get(), !token.get().is_empty())),
        move |scope, (epoch, account, signed_in)| {
            let Some(owner) = account.as_ref().filter(|_| signed_in) else {
                return empty();
            };
            let station = owner.server_url.to_string();
            let principal = owner.principal_id().clone();
            let state = scope.cage(None);
            let reader = context.clone();
            let expected = account.clone();
            spawn(scope, async move {
                let result =
                    crate::identity::account_auth::provider_sessions_url(&station, &principal)
                        .await;
                if state.is_alive() && reader.session_matches(epoch, &expected) {
                    state.revise(|value| *value = Some(result.map_err(|error| error.to_string())));
                }
            });
            let actions = context.clone();
            stack(
                "event settings-card",
                vec![
                    paragraph(
                        "event-head",
                        context.translated(scope, "settings.app_sessions.title"),
                    ),
                    reactive(state, move |scope, result| {
                        let key = match result {
                            None => "settings.app_sessions.loading",
                            Some(Ok(None)) => "settings.app_sessions.unavailable",
                            Some(Err(_)) => "settings.app_sessions.failed",
                            Some(Ok(Some(url))) => {
                                let ctx = actions.clone();
                                let account = account.clone();
                                return action(
                                    scope,
                                    actions.clone(),
                                    "settings-app-sessions-open",
                                    "settings.app_sessions.open",
                                    "secondary",
                                    true,
                                    move || {
                                        if ctx.session_matches(epoch, &account)
                                            && !ctx.token.get_untracked().is_empty()
                                            && let Err(error) = crate::identity::account_auth::open_oidc_authorize_url(url.as_str())
                                        {
                                            crate::components::feedback::toast_error(
                                                "feedback.external_link_failed",
                                                vec![],
                                                Some(error.to_string()),
                                            );
                                        }
                                    },
                                );
                            }
                        };
                        paragraph("muted", actions.translated(scope, key))
                    }),
                ],
            )
        },
    )
}

fn session_panel(scope: &Scope, context: Rc<InksonContext>) -> View {
    let busy = context.account_busy;
    let token = context.token;
    let enabled = scope.bond(move || !busy.get() && !token.get().is_empty());
    let logout = context.clone();
    stack(
        "event settings-card-span-2 settings-session-card",
        vec![
            stack(
                "settings-session-details",
                vec![
                    line(
                        "event-head",
                        vec![plain(
                            context.translated(scope, "settings.account.session_title"),
                        )],
                    ),
                    paragraph(
                        "muted",
                        context.translated(scope, "settings.account.sign_out_hint"),
                    ),
                ],
            ),
            action(
                scope,
                context.clone(),
                "settings-account-sign-out",
                "app.account.sign_out_current",
                "btn secondary",
                enabled,
                move || crate::app::logout(logout.clone()),
            ),
            reactive(context.account_error, |_, error| match error {
                Some(error) => paragraph("error", error),
                None => empty(),
            }),
        ],
    )
}

fn identity_grid(scope: &Scope, context: Rc<InksonContext>) -> View {
    let source_context = context.clone();
    reactive(
        scope.bond(move || {
            (
                source_context.token.get(),
                source_context.principal_id.get(),
                source_context.device_id.get(),
                source_context.personal_handles.get(),
                source_context.personal_handles_status.get(),
                source_context.base_url.get(),
                source_context.locale.get(),
            )
        }),
        move |scope, (token, principal, device, handles, handle_status, server, _)| {
            let principal = principal.map(|value| value.to_string()).unwrap_or_default();
            let labels = session_identity_labels(
                !token.trim().is_empty(),
                &principal,
                &device,
                &handles,
                &handle_status,
            );
            let identity_row = |key: &'static str,
                                label_key: &str,
                                display: String,
                                full: String,
                                copy_key: &'static str,
                                feedback_key: &'static str| {
                let class = format!("settings-account-{key}");
                let control = identity_copy_control(
                    scope,
                    context.clone(),
                    key,
                    copy_key,
                    full,
                    feedback_key,
                );
                line(
                    "metric settings-identity-row",
                    vec![
                        paragraph(
                            "settings-identity-label",
                            context.translated(scope, label_key),
                        ),
                        line(
                            "settings-identity-value",
                            vec![
                                Box::new(
                                    glory::ui::text()
                                        .class(format!("mono {class}"))
                                        .content(display),
                                ),
                                control,
                            ],
                        ),
                    ],
                )
            };
            stack(
                "metric-grid settings-account-identity-grid",
                vec![
                    identity_row(
                        "did",
                        "app.account.did",
                        labels.principal.clone(),
                        labels.principal,
                        "settings.account.copy_did",
                        "feedback.copied_did",
                    ),
                    identity_row(
                        "handles",
                        "settings.account.handles",
                        labels.handles_label,
                        labels.handles_title,
                        "settings.account.copy_handles",
                        "feedback.copied_handles",
                    ),
                    identity_row(
                        "device",
                        "settings.account.current_device",
                        short_protocol_id(&labels.device),
                        labels.device,
                        "settings.account.copy_device_id",
                        "feedback.copied_device_id",
                    ),
                    line(
                        "metric settings-identity-row",
                        vec![
                            paragraph(
                                "settings-identity-label",
                                context.translated(scope, "app.account.server"),
                            ),
                            paragraph(
                                "settings-account-server",
                                crate::config::normalize_server_url(&server),
                            ),
                        ],
                    ),
                ],
            )
        },
    )
}
fn identity_copy_control(
    scope: &Scope,
    context: Rc<InksonContext>,
    field: &str,
    label_key: &'static str,
    value: String,
    success_key: &'static str,
) -> View {
    let key = format!("settings-account-copy-{field}");
    let label = context.tr(label_key);
    #[cfg(target_arch = "wasm32")]
    {
        let owner = scope.downgrade();
        crate::components::button_hint(
            context.clone(),
            format!("settings-account-{field}-hint"),
            label,
            value.clone(),
            move |target| {
                let Some(scope) = owner.upgrade() else {
                    return target.button(
                        glory::ui::button()
                            .name(context.tr(label_key))
                            .enabled(false),
                    );
                };
                target.button(identity_copy_button(
                    &scope,
                    context.clone(),
                    &key,
                    label_key,
                    value.clone(),
                    success_key,
                ))
            },
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let name = format!("{label}: {value}");
        Box::new(
            identity_copy_button(scope, context, &key, label_key, value, success_key).name(name),
        )
    }
}

fn identity_copy_button(
    scope: &Scope,
    context: Rc<InksonContext>,
    key: &str,
    label_key: &str,
    value: String,
    success_key: &'static str,
) -> glory::ui::Button {
    let owner = scope.downgrade();
    glory::ui::button()
        .class(format!("btn ghost icon settings-identity-copy {key}"))
        .name(context.translated(scope, label_key))
        .fill(crate::components::ui_icon("copy"))
        .on(glory::render::EventKind::Activate, move |_| {
            let Some(scope) = owner.upgrade() else {
                return;
            };
            let context = context.clone();
            let value = value.clone();
            let owner = scope.downgrade();
            let generation = context.session_generation.get_untracked();
            let account = context.active_account.get_untracked();
            spawn(&scope, async move {
                let result = crate::components::platform_io::copy_text(&value).await;
                if owner.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                match result {
                    Ok(()) => crate::components::feedback::toast_success(success_key, vec![]),
                    Err(error) => tracing::warn!(%error,"identity clipboard write failed"),
                }
            });
        })
}
