use super::*;

impl AdminPage {
    #[allow(unused_variables)]
    pub(super) fn grant(&self) {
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
        let cap_tag = self.cap_tag;
        let cap_subject = self.cap_subject;
        let capability_grant_pending = self.capability_grant_pending;
        let cap_constraint_kind = self.cap_constraint_kind;
        let cap_temporal_not_before = self.cap_temporal_not_before;
        let cap_temporal_expires_at = self.cap_temporal_expires_at;
        let cap_allowed_write_fields = self.cap_allowed_write_fields;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            let issuer_authority_basis = issuer_authority_basis.clone();
            move |_| {
                if capability_grant_pending.get() {
                    return;
                }
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let tag_val = cap_tag.get().trim().to_owned();
                let subject_val = cap_subject.get().trim().to_owned();
                if tag_val.is_empty() || subject_val.is_empty() {
                    status_msg.revise(|value| {
                        *value =
                            "fill tag + subject DID before submitting capability grant".to_owned();
                    });
                    return;
                }
                // Capability events are authored by the account/principal DID,
                // not the device DID, or the server returns
                // `actor_session_mismatch`.
                let actor_id = actor_principal_id.trim().to_owned();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "capability grant failed: account is not connected".to_owned();
                    });
                    return;
                }
                let Some(issuer_authority_basis) = issuer_authority_basis.clone() else {
                    status_msg.revise(|value|{*value="capability grant blocked: verified Realm delegation-root basis is unavailable"
                                            .to_owned();});
                    return;
                };
                // The subject is closed against the Realm roster (or pasted
                // as the full selector); a bare principal is never completed
                // with this client's Station.
                let subject_account = match state_store
                    .read(|store| resolve_realm_member_account(store, &realm, &subject_val))
                {
                    Ok(subject) => subject,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("capability grant failed: {err}");
                        });
                        return;
                    }
                };
                let field_access =
                    match capability_field_access(&tag_val, &cap_allowed_write_fields.get()) {
                        Ok(constraint) => constraint,
                        Err(key) => {
                            status_msg.revise(|value| *value = crate::i18n::tr(key));
                            return;
                        }
                    };
                // Pull the active constraint from the editor
                // signals into the canonical `grant-constraint`
                // shape (`{constraint_kind, effect, …}`). Empty
                // input yields no constraint. `expires_at` is the
                // grant's own validity bound, so it is threaded
                // through the builder directly (not as a
                // constraint) while the temporal constraint keeps
                // only `not_before`.
                let kind = cap_constraint_kind.get();
                let expires_at_val = cap_temporal_expires_at.get().trim().to_owned();
                let expires_at_opt = if kind == "temporal" && !expires_at_val.is_empty() {
                    Some(expires_at_val.clone())
                } else {
                    None
                };
                let mut constraint_json: serde_json::Value = if kind == "temporal" {
                    let nb = cap_temporal_not_before.get();
                    let nb_trim = nb.trim();
                    if nb_trim.is_empty() && expires_at_opt.is_none() {
                        serde_json::Value::Null
                    } else {
                        let mut constraint = serde_json::Map::new();
                        constraint.insert(
                            "constraint_kind".into(),
                            serde_json::Value::String("temporal".to_owned()),
                        );
                        constraint.insert(
                            "effect".into(),
                            serde_json::Value::String("allow".to_owned()),
                        );
                        if !nb_trim.is_empty() {
                            constraint.insert(
                                "not_before".into(),
                                serde_json::Value::String(nb_trim.to_owned()),
                            );
                        }
                        if let Some(ea) = expires_at_opt.as_deref() {
                            constraint.insert(
                                "expires_at".into(),
                                serde_json::Value::String(ea.to_owned()),
                            );
                        }
                        json!([serde_json::Value::Object(constraint)])
                    }
                } else {
                    serde_json::Value::Null
                };
                if let Some(field_access) = field_access {
                    let mut constraints = constraint_json.as_array().cloned().unwrap_or_default();
                    match serde_json::to_value(field_access) {
                        Ok(constraint) => constraints.push(constraint),
                        Err(error) => {
                            status_msg.revise(|value| {
                                *value = format!("capability field selection failed: {error}");
                            });
                            return;
                        }
                    }
                    constraint_json = serde_json::Value::Array(constraints);
                }
                let envelope = crate::operation::ak_ops::capability_grant_actions(
                    &realm,
                    &actor_id,
                    &subject_account,
                    &[tag_val.as_str()],
                    expires_at_opt.as_deref(),
                    constraint_json,
                    &issuer_authority_basis,
                )
                .and_then(|builder| builder.build_sdk_event("inkson"));
                let envelope = match envelope {
                    Ok(envelope) => envelope,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("capability.grant build failed: {err}");
                        });
                        return;
                    }
                };
                controller.submit_capability_grant(base, api_token, envelope);
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn revoke(&self) {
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
        let cap_grant_id = self.cap_grant_id;
        let cap_subject = self.cap_subject;
        let cap_revoke_reason = self.cap_revoke_reason;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let grant_val = cap_grant_id.get().trim().to_owned();
                let subject_val = cap_subject.get().trim().to_owned();
                let reason_val = cap_revoke_reason.get();
                let reason_opt = if reason_val.trim().is_empty() {
                    None
                } else {
                    Some(reason_val.clone())
                };
                if grant_val.is_empty() || subject_val.is_empty() {
                    status_msg.revise(|value| {
                        *value = "fill grant_id + subject AccountId before reading the current Grant row"
                            .to_owned();
                    });
                    return;
                }
                // Capability events are authored by the account/principal DID,
                // not the device DID, or the server returns
                // `actor_session_mismatch`.
                let actor_id = actor_principal_id.trim().to_owned();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "capability revoke failed: account is not connected".to_owned();
                    });
                    return;
                }
                let subject = match state_store
                    .read(|store| resolve_realm_member_account(store, &realm, &subject_val))
                {
                    Ok(subject) => subject,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("capability revoke blocked: {err}");
                        });
                        return;
                    }
                };
                controller.revoke_capability_from_effective_row(
                    base,
                    api_token,
                    realm,
                    actor_id,
                    arkret_sdk::ActorId::account(subject),
                    grant_val,
                    reason_opt,
                    "capability.revoke",
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn grant_admin(&self) {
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
        let admin_subject_id = self.admin_subject_id;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            let issuer_authority_basis = issuer_authority_basis.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let subject = admin_subject_id.get().trim().to_owned();
                let actor_id = actor_principal_id.trim().to_owned();
                if subject.is_empty() {
                    status_msg.revise(|value| {
                        *value = crate::i18n::tr("realm_admin.admin_subject_required");
                    });
                    return;
                }
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "set admin failed: account is not connected".to_owned();
                    });
                    return;
                }
                let Some(issuer_authority_basis) = issuer_authority_basis.clone() else {
                    status_msg.revise(|value|{*value="set admin blocked: verified Realm delegation-root basis is unavailable"
                                            .to_owned();});
                    return;
                };
                let subject = match state_store
                    .read(|store| resolve_realm_member_account(store, &realm, &subject))
                {
                    Ok(subject) => subject,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("set admin failed: {err}");
                        });
                        return;
                    }
                };
                controller.grant_realm_admin(
                    base,
                    api_token,
                    realm,
                    actor_id,
                    subject,
                    issuer_authority_basis,
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn revoke_admin(&self) {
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
        let admin_subject_id = self.admin_subject_id;
        let admin_grant_id = self.admin_grant_id;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            move |_| {
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let grant_id = admin_grant_id.get().trim().to_owned();
                let subject = admin_subject_id.get().trim().to_owned();
                let actor_id = actor_principal_id.trim().to_owned();
                if grant_id.is_empty() || subject.is_empty() {
                    status_msg.revise(|value|{*value="revoke admin blocked: subject and grant id are required to read the current Grant row"
                                            .to_owned();});
                    return;
                }
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "revoke admin failed: account is not connected".to_owned();
                    });
                    return;
                }
                let subject = match state_store
                    .read(|store| resolve_realm_member_account(store, &realm, &subject))
                {
                    Ok(subject) => subject,
                    Err(err) => {
                        status_msg.revise(|value| {
                            *value = format!("revoke admin blocked: {err}");
                        });
                        return;
                    }
                };
                controller.revoke_capability_from_effective_row(
                    base,
                    api_token,
                    realm,
                    actor_id,
                    arkret_sdk::ActorId::account(subject),
                    grant_id,
                    Some("admin_revoke".to_owned()),
                    "revoked ak.realm.admin",
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    pub(super) fn danger(&self) {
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
        let archive_confirm_open = self.archive_confirm_open;
        let danger_confirm_text = self.danger_confirm_text;
        let action = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor_principal_id = principal_id.clone();
            move |_| {
                if danger_confirm_text.get().trim() != realm.trim() {
                    status_msg.revise(|value| {
                        *value = "confirmation did not match the Realm ID".to_owned();
                    });
                    return;
                }
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let actor_id = actor_principal_id.trim().to_owned();
                if actor_id.is_empty() {
                    status_msg.revise(|value| {
                        *value = "archive failed: account is not connected".to_owned();
                    });
                    return;
                }
                archive_confirm_open.revise(|value| {
                    *value = false;
                });
                danger_confirm_text.revise(|value| {
                    *value = String::new();
                });
                controller.archive_realm(base, api_token, realm, actor_id);
            }
        };
        action(());
    }
}
