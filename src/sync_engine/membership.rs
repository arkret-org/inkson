use super::*;

pub(super) async fn run_realm_membership_removal_pass(
    http: &arkret_sdk::http_client::Client,
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
    realm_ids: &[String],
    schedule: &std::sync::Mutex<RemovalSchedule>,
) {
    if !removal_session_current(start_generation, &generation, ctx) {
        return;
    }
    let api = TransportClient::from_http(
        http.clone(),
        crate::transport::RequestContext::new(ctx.token.get()),
    );
    let authority = &ctx.account.authority;
    let device = &ctx.account.device_id;
    let Some(realm) =
        removal_schedule_lock(schedule).and_then(|mut schedule| schedule.next_realm(realm_ids))
    else {
        return;
    };
    {
        if !removal_session_current(start_generation, &generation, ctx) {
            return;
        }
        let realm_desired_members = ctx
            .state_store
            .read(|store| store.complete_joined_member_hint_for_realm(realm.as_str()));
        if !matches!(realm_desired_members, Ok(Some(_))) {
            tracing::warn!("MLS reconciliation requires a complete verified membership cut");
        }
        let mut scopes = Vec::new();
        if let Ok(Some(desired_members)) = realm_desired_members.as_ref() {
            scopes.push((
                arkret_sdk::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                desired_members.clone(),
            ));
        }
        let mut all_reconciled = matches!(realm_desired_members, Ok(Some(_)));
        let relevant_scopes = scopes
            .into_iter()
            .filter(|(scope, _)| {
                ctx.state_store
                    .read(|store| store.mls_checkpoint_for_scope(scope).is_some())
            })
            .collect::<Vec<_>>();
        let selected_scopes = {
            let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                return;
            };
            let round = scheduling.scopes.entry(realm.clone()).or_default();
            let count = relevant_scopes.len();
            if count == 0 {
                Vec::new()
            } else {
                let start = round.next % count;
                let selected = (0..count.min(REMOVAL_SCOPES_PER_PASS))
                    .map(|offset| relevant_scopes[(start + offset) % count].clone())
                    .collect::<Vec<_>>();
                round.next = (start + selected.len()) % count;
                selected
            }
        };
        for scope in selected_scopes {
            if !removal_session_current(start_generation, &generation, ctx) {
                return;
            }
            let (scope, desired_members) = scope;
            if ctx
                .state_store
                .read(|store| store.mls_checkpoint_for_scope(&scope).is_none())
            {
                continue;
            }
            let secure = crate::secure_key_store::default_secure_key_store("inkson");
            let Some(group_members) = ctx.state_store.read(|store| {
                crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
                    store,
                    secure.as_ref(),
                    realm.as_str(),
                    authority,
                    device,
                )
            }) else {
                all_reconciled = false;
                tracing::debug!(%realm, "verified MLS roster is not ready for removal reconciliation");
                continue;
            };
            let targets = removal_targets(group_members, &desired_members);
            if targets.is_empty() {
                let stamp = ctx
                    .state_store
                    .read(|store| removal_scope_stamp(store, &scope, &desired_members));
                if let Some(stamp) = stamp {
                    let Ok(group) = scope.canonical_mls_group_id() else {
                        all_reconciled = false;
                        continue;
                    };
                    let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                        return;
                    };
                    scheduling
                        .scopes
                        .entry(realm.clone())
                        .or_default()
                        .empty
                        .insert(group.to_string(), stamp);
                } else {
                    all_reconciled = false;
                }
                continue;
            }
            let frozen = match ctx.state_store.read(|store| {
                crate::mls::membership_removal::MembershipRemovalSnapshot::capture(
                    store,
                    scope.clone(),
                    targets,
                )
            }) {
                Ok(value) => value,
                Err(error) => {
                    all_reconciled = false;
                    tracing::debug!(%realm, %error, "MLS removal snapshot is not ready");
                    continue;
                }
            };
            let submitted = async {
                let fence = || -> anyhow::Result<()> {
                    anyhow::ensure!(
                        removal_session_current(start_generation, &generation, ctx),
                        "MLS removal account session changed"
                    );
                    ctx.state_store
                        .read(|store| frozen.ensure_current(store))
                        .map_err(anyhow::Error::msg)
                };
                fence()?;
                let local = ctx.state_store.read(Clone::clone);
                let draft = crate::mls::membership_removal::build_remove_scope_rotate_draft(
                    &local,
                    secure.as_ref(),
                    authority,
                    device,
                    &frozen,
                )
                .map_err(anyhow::Error::msg)?;
                fence()?;
                let submitter = api
                    .event_submitter()?
                    .with_authority(authority.clone())
                    .with_state_store(ctx.state_store.clone());
                let authored = submitter
                    .author_for_direct_submission(&draft.commit_event)
                    .await?;
                fence()?;
                submitter
                    .submit_mls_commit(
                        authored,
                        Vec::new(),
                        device.clone(),
                        Vec::new(),
                        &ctx.state_store,
                        draft.public_material,
                        draft.staged_checkpoint,
                    )
                    .await?;
                Ok::<_, anyhow::Error>(draft.removed_actors.len())
            }
            .await;
            match submitted {
                Ok(removed_count) => {
                    tracing::info!(%realm, ?scope, removed_count, "MLS member-removal commit accepted");
                    // Preserve the existing one-Commit-per-pass write bound.
                    return;
                }
                Err(error) => {
                    all_reconciled = false;
                    if !removal_session_current(start_generation, &generation, ctx) {
                        return;
                    }
                    ctx.state_store.write(|store| {
                        store.record_move_submission(
                            format!("mls-removal:{}:{}", realm, frozen.mls_group_id),
                            realm.to_string(),
                            "mls_member_remove",
                            crate::state::MoveSubmissionState::PendingMlsBinding,
                            Some(
                                "MLS membership reconciliation is unavailable; retry required"
                                    .to_owned(),
                            ),
                            None,
                        );
                    });
                    let error = crate::transport::auth::classify_api_call_error(error).await;
                    tracing::debug!(%realm, error = %error.display_diagnostic(), "MLS removal remains pending");
                }
            }
        }
        if removal_session_current(start_generation, &generation, ctx) {
            let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                return;
            };
            ctx.state_store.write(|store| {
                finish_removal_scope_round(
                    store,
                    &realm,
                    &relevant_scopes,
                    &mut scheduling,
                    all_reconciled,
                );
            });
        }
    }
}

/// Background idle self-preservation commit driver.
///
/// Walks persisted MLS Realm snapshots and submits at most one due
/// self-update commit per pass. The snapshot is persisted only after
/// server acceptance, matching the send path and epoch-rotation button.
pub(super) async fn run_idle_self_update_pass(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
) {
    if generation.get() != start_generation {
        return;
    }
    let base = ctx.account.server_url.as_str().to_owned();
    let token = ctx.token.get();
    let actor_id = ctx.account.principal_id().to_string();
    let authority = ctx.account.authority.clone();
    let device_id = ctx.account.device_id.clone();
    if base.trim().is_empty()
        || token.trim().is_empty()
        || actor_id.is_empty()
        || device_id.as_str().is_empty()
    {
        return;
    }
    let now = crate::clock::now_utc();
    let realm_ids: Vec<String> = ctx
        .state_store
        .read(|store| store.mls_local_checkpoints().into_keys().collect());
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    for realm_id in realm_ids {
        // Re-check cancellation between Realms: a logout / profile rotation
        // mid-pass must not keep minting commits under the dead generation.
        if generation.get() != start_generation {
            return;
        }
        // Build the gated idle commit under a read borrow. `Ok(None)` is the
        // overwhelmingly common case (Realm not yet due / before this member's
        // jitter slot / a pending commit already suppresses it).
        let built = ctx.state_store.read(|store| {
            crate::mls::runtime::build_idle_self_update_commit(
                store,
                secure_store.as_ref(),
                &realm_id,
                &authority,
                &actor_id,
                &device_id,
                now,
            )
            .map_err(|err| err.user_message())
        });
        let built = match built {
            Ok(None) => Ok(None),
            Ok(Some(staged)) => {
                let local_state = ctx.state_store.read(Clone::clone);
                crate::mls::group_events::mls_commit_event_from_store(
                    &local_state,
                    &realm_id,
                    &ctx.account.authority,
                    &staged,
                )
                .map(|event| {
                    Some((
                        event,
                        staged.envelope.epoch,
                        staged.public_material,
                        staged.staged_checkpoint,
                    ))
                })
            }
            Err(error) => Err(error),
        };
        let (commit_event, next_epoch, public_material, snapshot) = match built {
            Ok(Some(parts)) => parts,
            Ok(None) => continue,
            Err(err) => {
                // Soft failure (missing secret, build error): log once and move
                // on. Local state is untouched; the next pass retries.
                tracing::debug!(
                    %realm_id,
                    error = %err,
                    "sync_engine: idle §5.6 self-update build skipped",
                );
                continue;
            }
        };
        // Freeze the exact signed Commit and private candidate atomically,
        // then install only its verified acceptance through the MLS lane.
        let submit_token = token.clone();
        let device = device_id.clone();
        let state = ctx.state_store.clone();
        let result =
            crate::transport::auth::with_authed_api(&base, submit_token, |api| async move {
                let submitter = api.event_submitter()?;
                let authored = submitter
                    .author_for_direct_submission(&commit_event)
                    .await?;
                anyhow::ensure!(
                    generation.get() == start_generation,
                    "idle MLS account session changed"
                );
                submitter
                    .submit_mls_commit(
                        authored,
                        Vec::new(),
                        device,
                        Vec::new(),
                        &state,
                        public_material,
                        snapshot,
                    )
                    .await
            })
            .await;
        match result {
            Ok(_) => {
                tracing::info!(%realm_id, epoch = next_epoch,
                    "sync_engine: idle MLS self-update accepted and installed");
                return;
            }
            Err(err) => {
                tracing::debug!(%realm_id, error = %err.display_diagnostic(),
                    "sync_engine: idle MLS submission remains subject to exact recovery");
                // The lane owns the frozen unit, including transient failures.
                // Never author a replacement while that transition is pending.
                return;
            }
        }
    }
}

/// MID-5: resolve the authoritative device signing key for every
/// `ak.member.identity.update` asserter referenced by this sync response, so the
/// synchronous [`crate::identity::member_identity_store::MemberIdentityStore`] proof
/// verifier (which is cache-only and fail-closed) can validate the proofs. The
/// `(actor, device)` pair is derived from each proof's `verification_method`
/// (`did:method:identifier#device`); the controller MUST be the asserting actor.
/// Only keys missing from the cache are fetched from the authenticated account
/// Station.
pub(super) async fn prefetch_member_identity_proof_keys<
    S: crate::mls::governance_proof::GovernanceProofStateStore,
>(
    api: &TransportClient,
    response: &AccountFrameStep,
    state_store: S,
) {
    let mut pairs = BTreeSet::<(String, String)>::new();
    for body in response.step.realm_projections.values() {
        collect_member_identity_proof_devices_from_value(body, 0, &mut pairs);
    }
    pairs.retain(|(actor, device)| {
        !matches!(
            crate::identity::device_directory::cached_device_signing_key(actor, device),
            crate::identity::device_directory::CacheLookup::Hit(_)
        )
    });
    if pairs.is_empty() {
        return;
    }
    let Some(authority) = state_store.with_read(|store| store.active_authority()) else {
        return;
    };
    for (actor, device) in pairs {
        if state_store
            .with_read(|store| store.active_authority())
            .as_ref()
            != Some(&authority)
        {
            return;
        }
        let _ = crate::identity::device_directory::resolve_device_signing_key(api, &actor, &device)
            .await;
    }
}

pub(super) fn refresh_projection_events_from_sync_response(
    response: &AccountFrameStep,
    ctx: &SyncEngineContext,
) {
    let state_store = ctx.state_store.clone();
    let synced_projection_events = state_store.read(|store| {
        crate::state::projection::projection_events_from_sync_realms(
            &response.step.realm_projections,
            Some(store),
            Some((&ctx.account.authority, &ctx.account.device_id)),
        )
    });
    for event in synced_projection_events {
        ctx.projection_sink
            .projection(ClientProjectionEvent::Account(event));
    }
}

pub(super) fn rotate_live_device_id_after_revocation(
    live_device_id: &crate::runtime::input::ValueCell<String>,
) {
    live_device_id.set(crate::config::new_device_id());
}

/// Freeze the current account state and wait until IndexedDB confirms the
/// corresponding queue sequence before performing a destructive remote ACK.
pub(super) async fn await_account_state_durable(
    ctx: &SyncEngineContext,
    operation: &str,
) -> anyhow::Result<()> {
    let barrier = ctx
        .state_store
        .read(|store| store.begin_durable_flush())
        .map_err(|error| anyhow::anyhow!("begin durable {operation}: {error}"))?;
    barrier
        .wait()
        .await
        .map_err(|error| anyhow::anyhow!("persist {operation}: {error}"))
}
