use super::*;

impl SettingsController {
    /// Remove the account avatar.
    ///
    /// Publishes the public tombstone before the actor-private mirror. Both
    /// Events share one stream head; authoring them in the opposite order
    /// lets the mirror advance the frontier after the profile Event was built.
    pub(in super::super) fn remove_avatar(
        self,
        base: String,
        api_token: String,
        first_profile_display_name: String,
    ) {
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            account_avatar,
            theme,
            profile_avatar_blob_ref,
            avatar_removing,
            avatar_cache_status,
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
                    let authority_evidence =
                        state_store.read(|store| store.recovery_material_evidence());
                    let result = async {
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
                                    Some(""),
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
                    match result {
                        Ok(_) => {
                            if !account_avatar.accepted(&started_session, None) {
                                return;
                            }
                            state_store
                                .write(|store| store.save_plain_local_data("avatar_blob_ref", ""));
                            profile_avatar_blob_ref.revise(|value| value.clear());
                            avatar_refresh_nonce.revise(|value| *value += 1);
                            let local_theme = theme.get();
                            let mirror_result = push_client_ui_account_data_with_avatar(
                                base,
                                api_token,
                                local_theme,
                                Some(String::new()),
                                settings_session,
                                started_session.clone(),
                            )
                            .await;
                            if !settings_session.is_current(&started_session) {
                                return;
                            }
                            pending_avatar_crop.revise(|value| *value = None);
                            avatar_removing.revise(|value| *value = false);
                            avatar_cache_status.revise(|value| {
                                *value = match mirror_result {
                                    Ok(()) => crate::i18n::tr("settings.avatar.removed"),
                                    Err(error) => format!(
                                        "Avatar removed; preference synchronization failed: {error}"
                                    ),
                                };
                            });
                        }
                        Err(err) => {
                            avatar_removing.revise(|value| {
                                *value = false;
                            });
                            avatar_cache_status.revise(|value| {
                                *value = format!("Avatar removal failed: {err}");
                            });
                            tracing::warn!("avatar profile clear failed: {err}");
                        }
                    }
                });
            }
        };
    }

    /// Serialize writes and fence their completion against the live session roots.
    pub(in super::super) fn manage_invites(
        self,
        cursor: Option<String>,
        revoke: Option<arkret_sdk::InviteLocatorId>,
    ) {
        let started = self.settings_session.capture();
        let base = started.base_url().to_owned();
        let token = started.session_credential().to_owned();
        let mut state = self.invite_locator.get_untracked();
        if token.trim().is_empty() || !started.has_account() {
            return;
        }
        if state.session.as_ref() != Some(&started) {
            if cursor.is_some() || revoke.is_some() {
                return;
            }
            state = InviteLocatorState {
                session: Some(started.clone()),
                ..Default::default()
            };
        }
        if state.busy
            || (cursor.is_some() && cursor != state.next_cursor)
            || revoke
                .as_ref()
                .is_some_and(|id| !state.entries.iter().any(|entry| &entry.locator_id == id))
        {
            return;
        }
        let Some(scope) = self.owner.upgrade() else {
            return;
        };
        state.busy = true;
        if revoke.as_ref().is_some_and(|id| id.as_str() == state.id) {
            state.token.clear();
        }
        self.invite_locator.revise(|value| *value = state);
        let session = self.settings_session;
        super::super::widgets::spawn(&scope, async move {
            let stamp = started.clone();
            let target = revoke.clone();
            let result = with_authed_sdk_client(&base, token, |client| async move {
                anyhow::ensure!(session.is_current(&stamp), "stale locator session");
                if let Some(locator_id) = target {
                    client
                        .revoke_invite_locator(&arkret_sdk::InviteLocatorRevokeRequestBody {
                            locator_id,
                        })
                        .await?;
                    return Ok(None);
                }
                let page = client
                    .list_invite_locators(&arkret_wire::cursor::PageQuery {
                        cursor,
                        limit: Some(32),
                    })
                    .await?;
                Ok(Some(page))
            })
            .await;
            if !session.is_current(&started) {
                return;
            }
            self.invite_locator.revise(|state| {
                state.busy = false;
                match result {
                    Ok(Some(page)) => {
                        state.entries = page.locators;
                        state.next_cursor = page.next_cursor;
                        state.status.clear();
                    }
                    Ok(None) => {
                        state
                            .entries
                            .retain(|entry| Some(&entry.locator_id) != revoke.as_ref());
                        if revoke.as_ref().is_some_and(|id| id.as_str() == state.id) {
                            state.id.clear();
                            state.pending_issue = None;
                        }
                        state.status = crate::i18n::tr("settings.invite_locator.revoked");
                    }
                    Err(_) => {
                        state.status = crate::i18n::tr(if revoke.is_some() {
                            "settings.invite_locator.revoke_failed"
                        } else {
                            "settings.invite_locator.refresh_failed"
                        })
                    }
                }
            });
        });
    }

    pub(in super::super) fn change_invite_locator(self, revoke: bool) {
        let started = self.settings_session.capture();
        let base = started.base_url().to_owned();
        let token = started.session_credential().to_owned();
        if token.trim().is_empty() || !started.has_account() {
            return;
        }
        let session = self.settings_session;
        self.run_invite_locator(revoke, move |old, keys| async move {
            with_authed_sdk_client(&base, token, |client| async move {
                // Authentication preparation may await a different active account.
                if !session.is_current(&started) {
                    anyhow::bail!("invite locator session changed before dispatch");
                }
                if revoke {
                    client
                        .revoke_invite_locator(&arkret_sdk::InviteLocatorRevokeRequestBody {
                            locator_id: arkret_sdk::InviteLocatorId::new(old)?,
                        })
                        .await?;
                    Ok(None)
                } else if old.is_empty() {
                    issue_invite_locator(client, &keys.issue).await.map(Some)
                } else {
                    rotate_invite_locator(client, old, &keys).await.map(Some)
                }
            })
            .await
            .map_err(|e| e.display())
        });
    }

    pub(in super::super) fn run_invite_locator<F, Fut>(self, revoke: bool, operation: F)
    where
        F: FnOnce(String, super::super::invite_locator::LocatorIssueKeys) -> Fut + 'static,
        Fut: std::future::Future<
                Output = std::result::Result<
                    Option<arkret_sdk::InviteLocatorIssueResponseBody>,
                    String,
                >,
            > + 'static,
    {
        let started = self.settings_session.capture();
        let mut state = self.invite_locator.get_untracked();
        if state.session.as_ref() != Some(&started) {
            state = InviteLocatorState {
                session: Some(started.clone()),
                ..Default::default()
            };
        }
        if state.busy || (revoke && state.id.is_empty()) {
            return;
        }
        state.busy = true;
        state.token.clear();
        state.status = crate::i18n::tr(if revoke {
            "settings.invite_locator.revoking"
        } else if state.id.is_empty() {
            "settings.invite_locator.issuing"
        } else {
            "settings.invite_locator.rotating"
        });
        let keys = if revoke {
            Default::default()
        } else {
            state.pending_issue.get_or_insert_default().clone()
        };
        let old = state.id.clone();
        self.invite_locator.revise(|value| {
            *value = state;
        });
        let Some(scope) = self.owner.upgrade() else {
            return;
        };
        super::super::widgets::spawn(&scope, async move {
            if !self.settings_session.is_current(&started) {
                return;
            }
            let result = operation(old, keys).await;
            let refresh = matches!(&result, Ok(Some(_)));
            if !self.settings_session.is_current(&started) {
                return;
            }
            self.invite_locator.revise(|state| {
                state.busy = false;
                if result.is_ok() {
                    state.pending_issue = None;
                }
                match result {
                    Ok(Some(outcome)) => {
                        state.id = outcome.locator_id.to_string();
                        state.token = outcome.locator_token;
                        state.status.clear();
                    }
                    Ok(None) => {
                        state
                            .entries
                            .retain(|row| row.locator_id.as_str() != state.id);
                        state.id.clear();
                        state.token.clear();
                        state.status = crate::i18n::tr("settings.invite_locator.revoked");
                    }
                    Err(error) => {
                        state.status = format!(
                            "{}: {error}",
                            crate::i18n::tr(if revoke {
                                "settings.invite_locator.revoke_failed"
                            } else {
                                "settings.invite_locator.refresh_failed"
                            })
                        );
                    }
                }
            });
            if refresh {
                self.manage_invites(None, None);
            }
        });
    }

    /// MIMI interop probe: read the provider directory.
    pub(in super::super) fn refresh_mimi_directory(self, base: String, api_token: String) {
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            mimi_directory_loading,
            mimi_directory,
            ..
        } = self;
        if mimi_directory_loading.get() {
            return;
        }
        mimi_directory_loading.revise(|value| {
            *value = true;
        });
        let started_session = settings_session.capture();
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    let result = with_authed_sdk_client(&base, api_token, |http| async move {
                        let binding =
                            crate::station_connection::load_accepted(http.base_url().as_str())
                                .await?;
                        // The user-selected own Station is an explicit target scope.
                        // No remote directory can choose a transport or trust anchor.
                        // This only reads the accepted own Station; no remote provider
                        // target is fetched. HTTPS and metadata/link-local refusal remain.
                        let policy =
                            arkret_sdk::network_policy::OutboundPolicy::controlled_network(false);
                        Ok(http
                            .mimi_provider_directory_from_own_station(
                                &binding,
                                None,
                                &[],
                                jiff::SignedDuration::from_mins(5),
                                policy,
                            )
                            .await?)
                    })
                    .await;
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    match result {
                        Ok(directory) => {
                            let directory = directory.directory();
                            let features = serde_json::to_string_pretty(&directory.mimi.features)
                                .unwrap_or_else(|_| "[]".to_owned());
                            mimi_directory.revise(|value| {
                                *value = format!(
                                    "provider {}\nfeatures {}",
                                    directory.mimi.provider_id, features,
                                )
                            });
                        }
                        Err(err) => {
                            let message = format!("MIMI directory: {}", err.display());
                            mimi_directory.revise(|value| {
                                *value = message.clone();
                            });
                            crate::components::feedback::toast_error(
                                "feedback.mimi_failed",
                                vec![],
                                Some(message),
                            );
                        }
                    }
                    mimi_directory_loading.revise(|value| {
                        *value = false;
                    });
                });
            }
        };
    }

    /// MIMI interop probe: resolve a fixed identifier commitment.
    pub(in super::super) fn query_mimi_identifiers(self, base: String, api_token: String) {
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            mimi_query_loading,
            mimi_receipt,
            ..
        } = self;
        if mimi_query_loading.get() {
            return;
        }
        mimi_query_loading.revise(|value| {
            *value = true;
        });
        let started_session = settings_session.capture();
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    let result = with_authed_sdk_client(&base, api_token, |http| async move {
                        let request = arkret_sdk::MimiIdentifierQueryRequestBody {
                            identifiers: vec![arkret_sdk::MimiIdentifier {
                                kind: arkret_sdk::MimiIdentifierKind::MimiUri,
                                identifier_commitment: arkret_sdk::Hash::new(
                                    arkret_sdk::canonical::sha256_digest(
                                        b"mimi://remote.example/alice",
                                    ),
                                )?,
                            }],
                            requester_id: None,
                            privacy_profile: Some(
                                arkret_sdk::NonEmptyString::new("private_identifier_query")
                                    .map_err(anyhow::Error::msg)?,
                            ),
                        };
                        http.mimi_identifier_query(&request)
                            .await
                            .map_err(anyhow::Error::from)
                    })
                    .await;
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    match result {
                        Ok(response) => {
                            let first = response
                                .matches
                                .first()
                                .map(|value| {
                                    serde_json::to_string(value)
                                        .unwrap_or_else(|_| "invalid-result".to_owned())
                                })
                                .unwrap_or_else(|| "none".to_owned());
                            mimi_receipt.revise(|value| {
                                *value = format!(
                                    "identifier results {} first {}",
                                    response.matches.len(),
                                    first
                                )
                            });
                        }
                        Err(err) => {
                            let message =
                                format!("MIMI identifier query failed: {}", err.display());
                            mimi_receipt.revise(|value| {
                                *value = message.clone();
                            });
                            crate::components::feedback::toast_error(
                                "feedback.mimi_failed",
                                vec![],
                                Some(message),
                            );
                        }
                    }
                    mimi_query_loading.revise(|value| {
                        *value = false;
                    });
                });
            }
        };
    }

    /// MIMI interop probe: proxy-download a fixed asset reference.
    pub(in super::super) fn proxy_download_mimi_asset(
        self,
        base: String,
        api_token: String,
        actor: String,
    ) {
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            settings_session,
            mimi_proxy_loading,
            mimi_proxy_receipt,
            ..
        } = self;
        if mimi_proxy_loading.get() {
            return;
        }
        mimi_proxy_loading.revise(|value| {
            *value = true;
        });
        let started_session = settings_session.capture();
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    let result = with_authed_sdk_client(&base, api_token, |http| async move {
                        let request = arkret_sdk::MimiProxyDownloadRequestBody {
                            asset_ref: arkret_sdk::NonEmptyString::new(
                                "ak:blob:AQEBXcivZtAfVX6mPxNTjxlkhIhAo1DFMR0e_IrROLuR",
                            )
                            .map_err(anyhow::Error::msg)?,
                            requester_id: crate::mls_api_helpers::principal_core_id(&actor)?,
                            strand_id: None,
                            ohttp_context: None,
                            range: None,
                        };
                        http.mimi_proxy_download(&request)
                            .await
                            .map_err(anyhow::Error::from)
                    })
                    .await;
                    if !settings_session.is_current(&started_session) {
                        return;
                    }
                    match result {
                        Ok(response) => {
                            mimi_proxy_receipt.revise(|value| {
                                *value = format!(
                                    "proxy-download {} headers {}",
                                    response.download_ref,
                                    response.download_request_headers.len()
                                )
                            });
                        }
                        Err(err) => {
                            let message = format!("MIMI proxy download failed: {}", err.display());
                            mimi_proxy_receipt.revise(|value| {
                                *value = message.clone();
                            });
                            crate::components::feedback::toast_error(
                                "feedback.mimi_failed",
                                vec![],
                                Some(message),
                            );
                        }
                    }
                    mimi_proxy_loading.revise(|value| {
                        *value = false;
                    });
                });
            }
        };
    }
}
