use super::*;

impl AdminPage {
    pub(super) fn new(scope: &Scope, context: Rc<InksonContext>, realm: String) -> Self {
        Self {
            metadata_title: scope.cage((String::new)()),
            metadata_summary: scope.cage((String::new)()),
            metadata_avatar_blob_ref: scope.cage((String::new)()),
            metadata_alias: scope.cage((String::new)()),
            metadata_loaded_for: scope.cage((String::new)()),
            metadata_loaded_subject: scope.cage(Option::<MetadataSubject>::None),
            join_rule: scope.cage("public".to_owned()),
            principal_admission_enabled: scope.cage(false),
            principal_admission_methods: scope.cage("did:webvh".to_owned()),
            principal_admission_allowed_ids: scope.cage((String::new)()),
            principal_admission_denied_ids: scope.cage((String::new)()),
            tighten_history_access: scope.cage(false),
            status_msg: scope.cage((String::new)()),
            cap_grant_id: scope.cage((String::new)()),
            cap_tag: scope.cage(CapabilityActionId::MESSAGE_CREATE.to_owned()),
            cap_subject: scope.cage((String::new)()),
            cap_revoke_reason: scope.cage("rotation policy".to_owned()),
            capability_grant_pending: scope.cage(false),
            archive_confirm_open: scope.cage(false),
            danger_confirm_text: scope.cage((String::new)()),
            leave_confirm_open: scope.cage(false),
            security_diagnostics_open: scope.cage(false),
            advanced_access_open: scope.cage(false),
            admin_subject_id: scope.cage((String::new)()),
            admin_grant_id: scope.cage((String::new)()),
            cap_constraint_kind: scope.cage("none".to_owned()),
            cap_temporal_not_before: scope.cage((String::new)()),
            cap_temporal_expires_at: scope.cage((String::new)()),
            cap_allowed_write_fields: scope.cage((String::new)()),
            move_detail_open: scope.cage(Option::<String>::None),
            context,
            realm,
        }
    }
    pub(super) fn command(&self) -> RealmAdminController {
        RealmAdminController {
            context: self.context.clone(),
            status_msg: self.status_msg,
            sync_cursor: self.context.sync_cursor,
            state_store: self.context.state_store.clone(),
            metadata_alias: self.metadata_alias,
            admin_grant_id: self.admin_grant_id,
            capability_grant_pending: self.capability_grant_pending,
            capability_grant_id: self.cap_grant_id,
        }
    }
    #[allow(unused_variables)]
    pub(super) fn save_profile(&self) {
        let context = self.context.clone();
        let base_url = context.base_url.get();
        let token = context.token;
        let sync_cursor = context.sync_cursor;
        let frontier_state = context.frontier_state;
        let selected_realm_id = self.realm.clone();
        let principal_id = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let device_id = context.device_id.get();
        let state_store = context.state_store.clone();
        let controller = self.command();
        let metadata_subject = context
            .state_store
            .read(|store| metadata_subject_for(store, &self.realm));
        if metadata_subject.kind == RealmTreeNodeKind::Realm
            && !super::super::realm_write_ready(&context, &metadata_subject.home_realm_id)
        {
            return;
        }
        if metadata_subject.kind == RealmTreeNodeKind::Realm
            && self.metadata_loaded_subject.get_untracked().as_ref() != Some(&metadata_subject)
        {
            self.status_msg.revise(|message| {
                *message =
                    "Profile changed. Reopen Profile and review the current values before saving."
                        .into();
            });
            return;
        }
        let metadata_event_kind = if metadata_subject.kind == RealmTreeNodeKind::Realm {
            event_kind_str::REALM_PROFILE
        } else {
            event_kind_str::SPACE_UPDATE
        };
        let issuer_authority_basis = context.state_store.read(|store| {
            store.active_authority().and_then(|issuer| {
                capability_issuer_basis(
                    &self.realm,
                    &store.realm_current_state_entries(&self.realm),
                    &issuer,
                )
            })
        });
        let metadata_title = self.metadata_title;
        let metadata_summary = self.metadata_summary;
        let metadata_avatar_blob_ref = self.metadata_avatar_blob_ref;
        let metadata_alias = self.metadata_alias;
        let status_msg = self.status_msg;
        let action = {
            let base = base_url.clone();
            let subject_id = selected_realm_id.clone();
            let subject_kind = metadata_subject.kind;
            let home_realm_id = metadata_subject.home_realm_id.clone();
            let stored_summary = metadata_subject.summary.trim().to_owned();
            let actor_principal_id = principal_id.clone();
            move |_| {
                let base = base.clone();
                let subject_id = subject_id.clone();
                let home_realm_id = home_realm_id.clone();
                let api_token = token.get();
                let title = metadata_title.get().trim().to_owned();
                let summary = metadata_summary.get().trim().to_owned();
                let avatar_blob_ref = metadata_avatar_blob_ref.get().trim().to_owned();
                let alias = metadata_alias.get().trim().to_owned();
                let updates_alias = subject_kind == RealmTreeNodeKind::Realm && !alias.is_empty();
                if title.is_empty() {
                    status_msg.revise(|value| {
                        *value = "profile update failed: title is required by spec".to_owned();
                    });
                    return;
                }
                // The SDK `BlobRef` newtype is the gate:
                // an `ak:blob:` prefix test admits values
                // `common-ids.schema.json` rejects, and the
                // publish path already re-validates through the
                // same type.
                if !avatar_blob_ref.is_empty()
                    && arkret_sdk::BlobRef::new(avatar_blob_ref.clone()).is_err()
                {
                    status_msg.revise(|value|{*value="profile update failed: avatar_blob_ref must be a canonical blob reference".to_owned();});
                    return;
                }
                // Realm/Space metadata events are authored by the
                // account/principal DID, not the device DID, or the server
                // rejects them with `actor_session_mismatch`.
                let actor_id = actor_principal_id.trim().to_owned();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "profile update failed: account is not connected".to_owned();
                    });
                    return;
                }
                let mut patch = serde_json::Map::new();
                patch.insert("title".to_owned(), json!(title));
                // `summary` is an ordinary optional member, not a
                // redactable content-carrier slot: only `content` /
                // `encrypted_content` are registered in
                // `redactable-field-registry.json`, so
                // `event-and-patch.md` §4.2.4 makes `$op: unset` the
                // non-terminal clear path here, exactly as for
                // `avatar_blob_ref` below. A Realm profile is a full
                // restatement of the singleton `ak.realm.profile` facet,
                // where the same op reads as "no summary".
                if !summary.is_empty() {
                    patch.insert("summary".to_owned(), json!(summary));
                } else if !stored_summary.is_empty() {
                    patch.insert("summary".to_owned(), json!({ "$op": "unset" }));
                }
                patch.insert(
                    "avatar_blob_ref".to_owned(),
                    if avatar_blob_ref.is_empty() {
                        json!({ "$op": "unset" })
                    } else {
                        json!(avatar_blob_ref)
                    },
                );
                let patch = Value::Object(patch);
                let accepted_title = title.clone();
                let accepted_summary = (!summary.is_empty()).then_some(summary.clone());
                let accepted_avatar =
                    (!avatar_blob_ref.is_empty()).then_some(avatar_blob_ref.clone());
                controller.save_metadata(
                    base,
                    api_token,
                    actor_id,
                    MetadataWriteSubject {
                        home_realm_id,
                        subject_id,
                        kind: subject_kind,
                        profile_basis: metadata_subject.profile_basis,
                        event_kind: metadata_event_kind,
                        updates_alias,
                    },
                    patch,
                    alias,
                    AcceptedRealmProfile {
                        title: accepted_title,
                        summary: accepted_summary,
                        avatar_blob_ref: accepted_avatar,
                    },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn remove_alias(&self) {
        let context = self.context.clone();
        let base_url = context.base_url.get();
        let token = context.token;
        let sync_cursor = context.sync_cursor;
        let frontier_state = context.frontier_state;
        let selected_realm_id = self.realm.clone();
        let principal_id = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let device_id = context.device_id.get();
        let state_store = context.state_store.clone();
        let controller = self.command();
        let metadata_subject = context
            .state_store
            .read(|store| metadata_subject_for(store, &self.realm));
        let metadata_event_kind = if metadata_subject.kind == RealmTreeNodeKind::Realm {
            event_kind_str::REALM_PROFILE
        } else {
            event_kind_str::SPACE_UPDATE
        };
        let issuer_authority_basis = context.state_store.read(|store| {
            store.active_authority().and_then(|issuer| {
                capability_issuer_basis(
                    &self.realm,
                    &store.realm_current_state_entries(&self.realm),
                    &issuer,
                )
            })
        });
        let status_msg = self.status_msg;
        let action = {
            let base = base_url.clone();
            let home_realm_id = metadata_subject.home_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            move |_| {
                let base = base.clone();
                let home_realm_id = home_realm_id.clone();
                let actor_id = actor_principal_id.trim().to_owned();
                let api_token = token.get();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "alias removal failed: account is not connected".to_owned();
                    });
                    return;
                }
                controller.remove_alias(base, api_token, actor_id, home_realm_id);
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn apply_policy(&self) {
        let context = self.context.clone();
        let base_url = context.base_url.get();
        let token = context.token;
        let sync_cursor = context.sync_cursor;
        let frontier_state = context.frontier_state;
        let selected_realm_id = self.realm.clone();
        let principal_id = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let device_id = context.device_id.get();
        let state_store = context.state_store.clone();
        let controller = self.command();
        let metadata_subject = context
            .state_store
            .read(|store| metadata_subject_for(store, &self.realm));
        let metadata_event_kind = if metadata_subject.kind == RealmTreeNodeKind::Realm {
            event_kind_str::REALM_PROFILE
        } else {
            event_kind_str::SPACE_UPDATE
        };
        let issuer_authority_basis = context.state_store.read(|store| {
            store.active_authority().and_then(|issuer| {
                capability_issuer_basis(
                    &self.realm,
                    &store.realm_current_state_entries(&self.realm),
                    &issuer,
                )
            })
        });
        let join_rule = self.join_rule;
        let principal_admission_enabled = self.principal_admission_enabled;
        let principal_admission_methods = self.principal_admission_methods;
        let principal_admission_allowed_ids = self.principal_admission_allowed_ids;
        let principal_admission_denied_ids = self.principal_admission_denied_ids;
        let tighten_history_access = self.tighten_history_access;
        let status_msg = self.status_msg;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let actor = actor.clone();
                let api_token = token.get();
                let rule = join_rule.get();
                let tighten_access = tighten_history_access.get();
                let join_policy = match build_principal_admission_join_policy(
                    principal_admission_enabled.get(),
                    &principal_admission_methods.get(),
                    &principal_admission_allowed_ids.get(),
                    &principal_admission_denied_ids.get(),
                ) {
                    Ok(policy) => policy,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("policy failed: {err}");
                        });
                        return;
                    }
                };
                controller.apply_policy(
                    base,
                    api_token,
                    realm,
                    actor,
                    rule,
                    tighten_access,
                    join_policy,
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn rotate(&self) {
        let context = self.context.clone();
        let base_url = context.base_url.get();
        let token = context.token;
        let sync_cursor = context.sync_cursor;
        let frontier_state = context.frontier_state;
        let selected_realm_id = self.realm.clone();
        let principal_id = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let device_id = context.device_id.get();
        let state_store = context.state_store.clone();
        let controller = self.command();
        let metadata_subject = context
            .state_store
            .read(|store| metadata_subject_for(store, &self.realm));
        let metadata_event_kind = if metadata_subject.kind == RealmTreeNodeKind::Realm {
            event_kind_str::REALM_PROFILE
        } else {
            event_kind_str::SPACE_UPDATE
        };
        let issuer_authority_basis = context.state_store.read(|store| {
            store.active_authority().and_then(|issuer| {
                capability_issuer_basis(
                    &self.realm,
                    &store.realm_current_state_entries(&self.realm),
                    &issuer,
                )
            })
        });
        let status_msg = self.status_msg;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            let device = device_id.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let actor_id = actor_principal_id.trim().to_owned();
                let device = device.clone();
                let api_token = token.get();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "rotate failed: account is not connected".to_owned();
                    });
                    return;
                }
                // Build the forced self-update commit + the
                // canonical ak.mls.commit event locally.
                let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
                let Some(account) = context.active_account.get() else {
                    status_msg.revise(|value| {
                        *value = "rotate failed: active account context is unavailable".to_owned();
                    });
                    return;
                };
                if account.principal_id().as_str() != actor_id
                    || account.device_id.as_str() != device
                {
                    status_msg.revise(|value| {
                        *value = "rotate failed: active account authority changed".to_owned();
                    });
                    return;
                }
                controller.rotate_mls_epoch(base, api_token, realm, device, account, secure_store);
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn leave(&self) {
        let context = self.context.clone();
        let base_url = context.base_url.get();
        let token = context.token;
        let sync_cursor = context.sync_cursor;
        let frontier_state = context.frontier_state;
        let selected_realm_id = self.realm.clone();
        let principal_id = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let device_id = context.device_id.get();
        let state_store = context.state_store.clone();
        let controller = self.command();
        let metadata_subject = context
            .state_store
            .read(|store| metadata_subject_for(store, &self.realm));
        let metadata_event_kind = if metadata_subject.kind == RealmTreeNodeKind::Realm {
            event_kind_str::REALM_PROFILE
        } else {
            event_kind_str::SPACE_UPDATE
        };
        let issuer_authority_basis = context.state_store.read(|store| {
            store.active_authority().and_then(|issuer| {
                capability_issuer_basis(
                    &self.realm,
                    &store.realm_current_state_entries(&self.realm),
                    &issuer,
                )
            })
        });
        let status_msg = self.status_msg;
        let leave_confirm_open = self.leave_confirm_open;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                // Membership events are authored by the account/principal DID
                // (the authenticated session actor), not the device DID, or the server
                // rejects them with `actor_session_mismatch`.
                let actor_id = actor_principal_id.trim().to_owned();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "Leave Realm failed: account is not connected".to_owned();
                    });
                    return;
                }
                leave_confirm_open.revise(|value| {
                    *value = false;
                });
                controller.leave_realm(base, api_token, realm, actor_id);
            }
        };
        action(());
    }
}
