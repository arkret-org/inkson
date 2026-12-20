use super::*;

impl SettingsController {
    pub(in super::super) fn new(scope: &Scope, context: Rc<InksonContext>) -> Self {
        let avatar_reading = scope.cage(false);
        Self {
            invite_locator: scope.cage(InviteLocatorState::default()),
            account_avatar: context.account_avatar(),
            profile_avatar_blob_ref: scope.cage(context.account_avatar_display()),
            avatar_upload_status: scope.cage(String::new()),
            avatar_uploading: scope.cage(false),
            avatar_cache_status: scope.cage(String::new()),
            avatar_removing: scope.cage(false),
            avatar_reading,
            avatar_file_read: crate::components::avatar_uploader::ImageReadState::new(
                scope,
                avatar_reading,
            ),
            settings_session: SettingsSessionSignals {
                active_account: context.active_account,
                base_url: context.base_url,
                token: context.token,
                generation: context.session_generation,
            },
            avatar_selection_epoch: scope.cage(AvatarSelectionEpoch::default()),
            pending_avatar_crop: scope.cage(None),
            avatar_crop_zoom: scope.cage(125),
            avatar_crop_x: scope.cage(0),
            avatar_crop_y: scope.cage(0),
            avatar_refresh_nonce: scope.cage(0),
            profile_display_name: scope.cage(context.account_primary_handle.get()),
            profile_bio: scope.cage(String::new()),
            profile_text_status: scope.cage(String::new()),
            profile_text_saving: scope.cage(false),
            mimi_directory: scope.cage(String::new()),
            mimi_receipt: scope.cage(String::new()),
            mimi_directory_loading: scope.cage(false),
            mimi_query_loading: scope.cage(false),
            mimi_proxy_loading: scope.cage(false),
            mimi_proxy_receipt: scope.cage(String::new()),
            push_state: context.push_state,
            theme: context.theme,
            state_store: context.state_store.clone(),
            owner: scope.downgrade(),
            context,
        }
    }

    /// Publish display name and biography through the same create/update authoring
    /// path as avatar changes. Local mirrors advance only after acceptance.
    pub(in super::super) fn save_profile_text(
        self,
        base: String,
        api_token: String,
        first_profile_display_name: String,
    ) {
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            profile_display_name,
            profile_bio,
            profile_text_status,
            profile_text_saving,
            state_store,
            ..
        } = self;
        let display_name = profile_display_name.get().trim().to_owned();
        let biography = profile_bio.get().trim().to_owned();
        if display_name.is_empty() {
            profile_text_status.revise(|value| {
                *value = crate::i18n::tr("settings.profile.display_name_required");
            });
            return;
        }
        if let Err(error) = arkret_sdk::validate_single_line_display_text(&display_name, 128) {
            profile_text_status.revise(|value| {
                *value = format!(
                    "{}: {error}",
                    crate::i18n::tr("settings.profile.invalid_display_name")
                )
            });
            return;
        }
        profile_text_saving.revise(|value| {
            *value = true;
        });
        profile_text_status.revise(|value| {
            *value = crate::i18n::tr("settings.profile.saving");
        });
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    let authority_evidence =
                        state_store.read(|store| store.recovery_material_evidence());
                    let result = async {
                        crate::transport::auth::with_event_submitter(
                            &base,
                            api_token,
                            move |submitter| async move {
                                crate::transport::account::update_profile(
                                    &submitter,
                                    authority_evidence.as_ref(),
                                    &first_profile_display_name,
                                    Some(&display_name),
                                    Some(&biography),
                                    None,
                                )
                                .await
                            },
                        )
                        .await
                        .map_err(|error| anyhow::anyhow!(error.display()))
                    }
                    .await;
                    profile_text_saving.revise(|value| {
                        *value = false;
                    });
                    match result {
                        Ok(_) => {
                            profile_text_status.revise(|value| {
                                *value = crate::i18n::tr("settings.profile.saved");
                            });
                        }
                        Err(error) => {
                            profile_text_status.revise(|value| {
                                *value = format!(
                                    "{}: {error}",
                                    crate::i18n::tr("settings.profile.save_failed")
                                )
                            });
                        }
                    }
                });
            }
        };
    }

    /// Invalidate in-flight reads before clearing the staged editor.
    pub(in super::super) fn cancel_avatar_crop(self) {
        self.avatar_file_read.cancel();
        let reading = self.avatar_reading;
        reading.revise(|value| {
            *value = false;
        });
        let epoch = self.avatar_selection_epoch;
        epoch.revise(|value| value.advance());
        let pending = self.pending_avatar_crop;
        pending.revise(|value| {
            *value = None;
        });
        let status = self.avatar_upload_status;
        status.revise(|value| {
            *value = String::new();
        });
    }

    /// Read the picked image and stage it for cropping.
    ///
    /// Every rejection path clears the staged selection as well as the
    /// reading flag: a half-staged crop would offer a Save button with
    /// nothing behind it.
    pub(in super::super) fn stage_avatar_crop(self, bytes: Vec<u8>, content_type: String) {
        #[cfg(feature = "spec-conformance")]
        tracing::warn!(
            bytes = bytes.len(),
            owner_alive = self.owner.upgrade().is_some(),
            "Avatar crop staging started"
        );
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            avatar_upload_status,
            avatar_selection_epoch,
            avatar_reading,
            pending_avatar_crop,
            avatar_crop_zoom,
            avatar_crop_x,
            avatar_crop_y,
            ..
        } = self;
        if self.avatar_uploading.get() || self.avatar_removing.get() {
            return;
        }
        avatar_reading.revise(|value| {
            *value = true;
        });
        let started_session = settings_session.capture();
        let mut selection_epoch = avatar_selection_epoch.get();
        selection_epoch.advance();
        avatar_selection_epoch.revise(|value| {
            *value = selection_epoch;
        });
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    let result = Ok::<_, String>(bytes);
                    if avatar_selection_epoch.get() != selection_epoch
                        || !settings_session.is_current(&started_session)
                    {
                        #[cfg(feature = "spec-conformance")]
                        tracing::warn!(
                            session_current = settings_session.is_current(&started_session),
                            "Avatar crop staging retired before publication"
                        );
                        return;
                    }
                    avatar_reading.revise(|value| {
                        *value = false;
                    });
                    let bytes = match result {
                        Ok(b) => b.to_vec(),
                        Err(err) => {
                            pending_avatar_crop.revise(|value| {
                                *value = None;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                            return;
                        }
                    };
                    if !content_type.starts_with("image/") {
                        pending_avatar_crop.revise(|value| {
                            *value = None;
                        });
                        avatar_upload_status.revise(|value| {
                            *value = format!(
                                "{}: {}",
                                crate::i18n::tr("settings.avatar.error"),
                                crate::i18n::tr("settings.avatar.invalid_image"),
                            )
                        });
                        return;
                    }
                    let dimensions = match crate::avatar_crop::image_dimensions(&bytes) {
                        Ok(dimensions) => dimensions,
                        Err(err) => {
                            pending_avatar_crop.revise(|value| {
                                *value = None;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                            return;
                        }
                    };
                    let preview_data_url = avatar_preview_data_url(&bytes, &content_type);
                    pending_avatar_crop.revise(|value| {
                        *value = Some(PendingAvatarCrop {
                            bytes,
                            media_type: content_type,
                            preview_data_url,
                            dimensions,
                        })
                    });
                    #[cfg(feature = "spec-conformance")]
                    tracing::warn!("Avatar crop staging published");
                    avatar_crop_zoom.revise(|value| {
                        *value = 125;
                    });
                    avatar_crop_x.revise(|value| {
                        *value = 0;
                    });
                    avatar_crop_y.revise(|value| {
                        *value = 0;
                    });
                    avatar_upload_status.revise(|value| {
                        *value = crate::i18n::tr("settings.avatar.crop_ready");
                    });
                });
            }
        };
    }

    /// Crop, upload and publish the staged avatar.
    pub(in super::super) fn upload_cropped_avatar(
        self,
        base: String,
        api_token: String,
        first_profile_display_name: String,
        selection: PendingAvatarCrop,
        crop: crate::avatar_crop::AvatarCrop,
    ) {
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            account_avatar,
            theme,
            profile_avatar_blob_ref,
            avatar_upload_status,
            avatar_uploading,
            pending_avatar_crop,
            avatar_refresh_nonce,
            state_store,
            ..
        } = self;
        let started_session = settings_session.capture();
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    let bytes = match crate::avatar_crop::crop_avatar_jpeg(&selection.bytes, crop) {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            avatar_uploading.revise(|value| {
                                *value = false;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                            return;
                        }
                    };
                    let api = match crate::transport::auth::authed_api(&base, api_token.clone()) {
                        Ok(api) => api,
                        Err(err) => {
                            avatar_uploading.revise(|value| {
                                *value = false;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                            return;
                        }
                    };
                    let clients = match api.sdk_http_client() {
                        Ok(http) => crate::transport::EndpointClients::from_http(http),
                        Err(err) => {
                            avatar_uploading.revise(|value| {
                                *value = false;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                            return;
                        }
                    };
                    let upload_result = clients.blob().upload_bytes(bytes, "image/jpeg").await;
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    match upload_result {
                        Ok(resp) => {
                            let blob_ref = resp.blob_ref.to_string();
                            let authority_evidence =
                                state_store.read(|store| store.recovery_material_evidence());
                            // Publish publicly first; only then refresh the
                            // local mirror so a failed profile update does not
                            // display an avatar that never became active.
                            let profile_result = async {
                                let profile_blob_ref = blob_ref.clone();
                                crate::transport::auth::with_event_submitter(
                                    &base,
                                    api_token.clone(),
                                    move |submitter| async move {
                                        crate::transport::account::update_profile(
                                            &submitter,
                                            authority_evidence.as_ref(),
                                            &first_profile_display_name,
                                            None,
                                            None,
                                            Some(&profile_blob_ref),
                                        )
                                        .await
                                    },
                                )
                                .await
                                .map_err(|error| anyhow::anyhow!(error.display()))
                            }
                            .await;
                            if !settings_session.is_current(&started_session) {
                                return;
                            }
                            match profile_result {
                                Ok(_) => {
                                    // Public acceptance is canonical before the private mirror is
                                    // attempted.
                                    if !account_avatar
                                        .accepted(&started_session, Some(blob_ref.clone()))
                                    {
                                        return;
                                    }
                                    state_store.write(|store| {
                                        store.save_plain_local_data(
                                            "avatar_blob_ref",
                                            blob_ref.clone(),
                                        )
                                    });
                                    profile_avatar_blob_ref
                                        .revise(|value| *value = blob_ref.clone());
                                    avatar_refresh_nonce.revise(|value| *value += 1);
                                    let local_theme = theme.get();
                                    let mirror_result = push_client_ui_account_data_with_avatar(
                                        base.clone(),
                                        api_token.clone(),
                                        local_theme,
                                        Some(blob_ref),
                                        settings_session,
                                        started_session.clone(),
                                    )
                                    .await;
                                    if !settings_session.is_current(&started_session) {
                                        return;
                                    }
                                    avatar_uploading.revise(|value| *value = false);
                                    pending_avatar_crop.revise(|value| *value = None);
                                    match mirror_result {
                                        Ok(()) => {
                                            avatar_upload_status.revise(|value| value.clear());
                                            crate::components::feedback::toast_success("feedback.avatar_updated", vec![]);
                                        }
                                        Err(error) => avatar_upload_status.revise(|value| {
                                            *value = format!("Avatar updated; preference synchronization failed: {error}");
                                        }),
                                    }
                                }
                                Err(err) => {
                                    avatar_uploading.revise(|value| {
                                        *value = false;
                                    });
                                    avatar_upload_status.revise(|value| {
                                        *value = format!(
                                            "{}: {}",
                                            crate::i18n::tr("settings.avatar.error"),
                                            err,
                                        )
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            avatar_uploading.revise(|value| {
                                *value = false;
                            });
                            avatar_upload_status.revise(|value| {
                                *value =
                                    format!("{}: {err}", crate::i18n::tr("settings.avatar.error"),)
                            });
                        }
                    }
                });
            }
        };
    }
}
