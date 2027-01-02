//! Network commands for the Realm admin panel.
//!
//! Every write the panel can issue lives here as one named command. The rsx
//! above keeps the synchronous half — read the form, validate it, close the
//! dialog — and hands the command a value; it no longer carries a hundred-line
//! `async move` block inside an `onclick`.

use glory::Cage;

use super::*;
use crate::presentation::SharedStateStore;

/// Signals the admin panel's writes fold their outcome back into.
#[derive(Clone)]
pub(super) struct RealmAdminController {
    pub(super) context: std::rc::Rc<crate::presentation::InksonContext>,
    pub(super) status_msg: Cage<String>,
    pub(super) sync_cursor: Cage<String>,
    pub(super) state_store: SharedStateStore,
    pub(super) metadata_alias: Cage<String>,
    pub(super) admin_grant_id: Cage<String>,
    pub(super) capability_grant_pending: Cage<bool>,
    pub(super) capability_grant_id: Cage<String>,
}

use crate::presentation::revise_if_mounted;

impl RealmAdminController {
    /// Realm or Space profile update, optionally setting the Realm alias in
    /// the same governance checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn save_metadata(
        self,
        base_url: String,
        api_token: String,
        actor_id: String,
        subject: MetadataWriteSubject,
        patch: Value,
        alias: String,
        accepted: AcceptedRealmProfile,
    ) {
        self.context.clone().spawn_session_write(async move {
            let MetadataWriteSubject {
                home_realm_id,
                subject_id,
                kind,
                profile_basis,
                event_kind,
                updates_alias,
            } = subject;
            let state = self.state_store.handle();
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    // The immutable Realm id fixes the digest suite; current
                    // governance and admission remain Station decisions.
                    let digest_suite = arkret_sdk::RealmId::new(home_realm_id.clone())?
                        .digest_suite_code()
                        .digest_suite();
                    let sub = if kind == RealmTreeNodeKind::Realm {
                        sub.with_state_store(state.clone())
                    } else {
                        sub
                    };
                    let profile_result = match kind {
                        RealmTreeNodeKind::Realm => {
                            crate::transport::realm_write::update_realm_metadata(
                                &sub,
                                &home_realm_id,
                                &actor_id,
                                digest_suite,
                                profile_basis.as_ref(),
                                patch,
                            )
                            .await
                        }
                        RealmTreeNodeKind::Space => {
                            crate::transport::realm_write::update_space_metadata(
                                &sub,
                                &home_realm_id,
                                &subject_id,
                                &actor_id,
                                patch,
                            )
                            .await
                        }
                    }?;
                    if kind == RealmTreeNodeKind::Realm {
                        let commit = profile_result.commit.as_ref()
                            .ok_or_else(|| anyhow::anyhow!("Missing accepted Realm profile Commit"))?;
                        anyhow::ensure!(
                            profile_result.is_committed()
                                && commit.event_ref.as_str() == profile_result.event_id
                                && matches!(&commit.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id.as_str() == home_realm_id),
                            "Realm profile has no matching accepted Commit"
                        );
                        // Profile and alias are independent Events. Retain the
                        // profile receipt even if the alias subsequently fails.
                        let authority = sub.authority()?;
                        state.write(|store| {
                            anyhow::ensure!(store.active_authority().as_ref() == Some(authority),
                                "Realm profile receipt crossed its Account fence");
                            crate::views::realm_admin::metadata::store_accepted_realm_profile(
                                store,
                                &home_realm_id,
                                arkret_wire::CurrentRevision {
                                    commit_id: commit.commit_id.clone(),
                                    stream_position: commit.stream_position,
                                },
                                &accepted.title,
                                accepted.summary.as_deref(),
                                accepted.avatar_blob_ref.as_deref(),
                            );
                            Ok::<_, anyhow::Error>(())
                        })?;
                    }
                    if kind == RealmTreeNodeKind::Realm && !alias.is_empty() {
                        crate::transport::realm_write::set_realm_alias(
                            &sub,
                            &home_realm_id,
                            &actor_id,
                            Some(&alias),
                        )
                        .await?;
                    }
                    Ok::<_, anyhow::Error>(profile_result)
                },
            )
            .await;
            match result {
                Ok(_) => {
                    revise_if_mounted(self.status_msg, |value| {
                        *value = if updates_alias {
                            format!("{event_kind} profile and Realm alias updated")
                        } else {
                            format!("{event_kind} profile updated")
                        };
                    });
                }
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("profile update failed: {}", err.display());
                }),
            }
        });
    }

    pub(super) fn remove_alias(
        self,
        base_url: String,
        api_token: String,
        actor_id: String,
        home_realm_id: String,
    ) {
        self.context.clone().spawn_session_write(async move {
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    crate::transport::realm_write::set_realm_alias(
                        &sub,
                        &home_realm_id,
                        &actor_id,
                        None,
                    )
                    .await
                },
            )
            .await;
            match result {
                Ok(_) => {
                    revise_if_mounted(self.metadata_alias, |value| {
                        *value = String::new();
                    });
                    revise_if_mounted(self.status_msg, |value| {
                        *value = "Realm alias removed".to_owned();
                    });
                }
                Err(error) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("alias removal failed: {}", error.display());
                }),
            }
        });
    }

    /// Join rule, history-access tightening and the principal-admission join
    /// policy, all under one governance checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_policy(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        actor_id: String,
        rule: String,
        tighten_access: bool,
        join_policy: Option<arkret_models_kernel::events_payloads::JoinPolicyPayload>,
    ) {
        self.context.clone().spawn_session_write(async move {
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    // Do not resurrect the retired Seal frontier to select a
                    // digest suite already encoded by the typed Realm id.
                    let digest_suite = arkret_sdk::RealmId::new(realm_id.clone())?
                        .digest_suite_code()
                        .digest_suite();
                    crate::transport::realm_write::set_realm_policy_events(
                        &sub,
                        &realm_id,
                        &actor_id,
                        digest_suite,
                        &rule,
                        tighten_access,
                        join_policy,
                    )
                    .await
                },
            )
            .await;
            match result {
                Ok(resp) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!(
                        "policy: join={}, history_access_tightened={}",
                        resp.join_rule, resp.history_access_tightened
                    );
                }),
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("policy failed: {}", err.display());
                }),
            }
        });
    }

    /// Forced MLS self-update commit. The identity guard already ran in the
    /// handler, so the account handed over here is the one that clicked.
    pub(super) fn rotate_mls_epoch(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        device_id: String,
        account: crate::config::ActiveAccountContext,
        secure_store: std::sync::Arc<dyn crate::secure_key_store::SecureKeyStore + Send + Sync>,
    ) {
        self.context.clone().spawn_session_write(async move {
            let built = self
                .state_store
                .read(|store| {
                    crate::mls::runtime::force_epoch_rotation_commit(
                        store,
                        secure_store.as_ref(),
                        &realm_id,
                        &account.authority,
                        &account.device_id,
                    )
                })
                .map_err(|err| err.user_message());
            let staged = match built {
                Ok(staged) => staged,
                Err(err) => {
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!("rotate failed: {err}");
                    });
                    return;
                }
            };
            let commit_event = match self.state_store.read(|store| {
                crate::mls::group_events::mls_commit_event_from_store(
                    store,
                    &realm_id,
                    &account.authority,
                    &staged,
                )
            }) {
                Ok(event) => event,
                Err(err) => {
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!("rotate failed: {err}");
                    });
                    return;
                }
            };
            let next_epoch = staged.envelope.epoch;
            let state_store_handle = self.state_store.handle();
            let submit_device_id = account.device_id.clone();
            let result =
                crate::transport::auth::with_authed_api(&base_url, api_token, |api| async move {
                    let submitter = api.event_submitter()?;
                    let authored = submitter
                        .author_for_direct_submission(&commit_event)
                        .await?;
                    submitter
                        .submit_mls_commit(
                            authored,
                            Vec::new(),
                            submit_device_id,
                            Vec::new(),
                            &state_store_handle,
                            staged.public_material,
                            staged.staged_checkpoint,
                        )
                        .await
                })
                .await;
            match result {
                Ok(_) => {
                    // A self-update is also the spec-defined recovery commit
                    // when a historical membership transition changed the
                    // frontier without changing the current MLS roster. Never
                    // clear the send gate merely because the Event is
                    // effective: require this accepted Commit and exact
                    // complete-hint/MLS-roster agreement.
                    let roster_aligned = self.state_store.read(|store| {
                        crate::mls::admission_reconcile::
                            realm_mls_roster_matches_complete_membership_hint(
                                store,
                                secure_store.as_ref(),
                                &realm_id,
                                account.principal_id().as_str(),
                                &device_id,
                            )
                    });
                    if roster_aligned {
                        self.state_store.write(|store| {
                            store.resolve_member_add_mls_bindings(&realm_id);
                            // Removal also requires the accepted target revision in
                            // the installed cut. The sync worker checks it independently.
                        });
                    }
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!("rotated to epoch {next_epoch}");
                    });
                }
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("rotate failed: {}", err.display());
                }),
            }
        });
    }

    pub(super) fn leave_realm(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        actor_id: String,
    ) {
        self.context.clone().spawn_session_write(async move {
            let realm_for_msg = realm_id.clone();
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    crate::transport::realm_write::leave_realm(&sub, &realm_id, &actor_id).await
                },
            )
            .await;
            match result {
                Ok(_) => {
                    self.state_store
                        .write(|store| store.forget_realm_tree_projection(&realm_for_msg));
                    self.sync_cursor.revise(|value| {
                        *value = String::new();
                    });
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!("left {realm_for_msg}; local cache cleared");
                    });
                }
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("leave failed: {}", err.display());
                }),
            }
        });
    }

    /// Admit one capability grant at a time and expose its actual outcome.
    pub(super) fn submit_capability_grant(
        self,
        base_url: String,
        api_token: String,
        envelope: crate::operation::LocalOperation,
    ) {
        if self.capability_grant_pending.get() {
            return;
        }
        revise_if_mounted(self.capability_grant_pending, |value| {
            *value = true;
        });
        revise_if_mounted(self.status_msg, |value| {
            *value = crate::i18n::tr("realm_admin.grant_capability_pending");
        });
        let op_id = envelope.local_operation_id().to_string();
        self.context.clone().spawn_session_write(async move {
            let result =
                crate::transport::auth::with_authed_api(&base_url, api_token, |api| async move {
                    api.event_submitter()?.submit_sdk_event(&envelope).await
                })
                .await;
            match result {
                Ok(resp) => {
                    if let Ok(event_id) = arkret_sdk::EventId::new(resp.event_id.clone()) {
                        let grant_id = arkret_sdk::GrantId::from_event_id(&event_id).to_string();
                        revise_if_mounted(self.capability_grant_id, |value| {
                            *value = grant_id.clone();
                        });
                        revise_if_mounted(self.status_msg, |value| {
                            *value = format!(
                                "{} {}",
                                crate::i18n::tr("realm_admin.capability_granted"),
                                short_protocol_id(&grant_id)
                            );
                        });
                    } else {
                        revise_if_mounted(self.status_msg, |value| {
                            *value = format!(
                                "capability grant accepted: event_id={}",
                                short_protocol_id(&resp.event_id)
                            );
                        });
                    }
                }
                Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!(
                            "capability grant {} queued for retry",
                            short_protocol_id(&op_id)
                        );
                    });
                }
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("capability grant failed: {}", err.display());
                }),
            }
            revise_if_mounted(self.capability_grant_pending, |value| {
                *value = false;
            });
        });
    }

    /// `ak.realm.admin` grant. The grant id is minted from the accepted
    /// Event, so the revoke field fills itself in on success.
    pub(super) fn grant_realm_admin(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        actor_id: String,
        subject: arkret_sdk::AccountId,
        issuer_root_basis: crate::operation::ak_ops::IssuerRealmAuthorityBasis,
    ) {
        self.context.clone().spawn_session_write(async move {
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    crate::transport::realm_write::grant_realm_admin(
                        &sub,
                        &realm_id,
                        &actor_id,
                        &subject,
                        &issuer_root_basis,
                    )
                    .await
                },
            )
            .await;
            match result {
                Ok(resp) => {
                    if let Ok(event_id) = arkret_sdk::EventId::new(resp.event_id.clone()) {
                        revise_if_mounted(self.admin_grant_id, |value| {
                            *value = arkret_sdk::GrantId::from_event_id(&event_id).to_string();
                        });
                    }
                    revise_if_mounted(self.status_msg, |value| {
                        *value = format!(
                            "granted ak.realm.admin: event_id={}",
                            short_protocol_id(&resp.event_id)
                        );
                    });
                }
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("set admin failed: {}", err.display());
                }),
            }
        });
    }

    /// Read the target Grant and its exact revision from the governing
    /// Station, then author one capability revoke from that same row. Missing,
    /// duplicate or cross-Realm rows fail before Event construction.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn revoke_capability_from_effective_row(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        actor_id: String,
        subject: arkret_sdk::ActorId,
        grant_id: String,
        reason: Option<String>,
        status_label: &'static str,
    ) {
        self.context.clone().spawn_session_write(async move {
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    let realm = arkret_sdk::RealmId::new(realm_id.clone())?;
                    let grants = crate::transport::realm_read::effective_grants(
                        sub.http(),
                        &realm,
                        &subject,
                    )
                    .await?;
                    let row = crate::operation::ak_ops::effective_grant_row_for_revoke(
                        &grants, &grant_id,
                    )?;
                    let event = crate::operation::ak_ops::capability_revoke_from_effective_row(
                        realm.as_str(),
                        &actor_id,
                        row,
                        reason.as_deref(),
                    )?
                    .build_sdk_event("inkson")?;
                    sub.submit_sdk_event(&event).await
                },
            )
            .await;
            match result {
                Ok(resp) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!(
                        "{status_label}: event_id={}",
                        short_protocol_id(&resp.event_id)
                    );
                }),
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("{status_label} failed: {}", err.display());
                }),
            }
        });
    }

    pub(super) fn archive_realm(
        self,
        base_url: String,
        api_token: String,
        realm_id: String,
        actor_id: String,
    ) {
        self.context.clone().spawn_session_write(async move {
            let realm_for_msg = realm_id.clone();
            let result = crate::transport::auth::with_event_submitter(
                &base_url,
                api_token,
                |sub| async move {
                    crate::transport::realm_write::archive_realm(&sub, &realm_id, &actor_id).await
                },
            )
            .await;
            match result {
                Ok(_) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("archive event submitted ({realm_for_msg})");
                }),
                Err(err) => revise_if_mounted(self.status_msg, |value| {
                    *value = format!("archive failed: {}", err.display());
                }),
            }
        });
    }
}

/// Which subject a metadata save is addressed to, and how it reports itself.
pub(super) struct MetadataWriteSubject {
    pub(super) home_realm_id: String,
    pub(super) subject_id: String,
    pub(super) kind: RealmTreeNodeKind,
    pub(super) profile_basis: Option<(arkret_wire::CurrentRevision, arkret_sdk::RealmProfile)>,
    pub(super) event_kind: &'static str,
    pub(super) updates_alias: bool,
}

/// The values a successful Realm profile save writes back into local state.
pub(super) struct AcceptedRealmProfile {
    pub(super) title: String,
    pub(super) summary: Option<String>,
    pub(super) avatar_blob_ref: Option<String>,
}
