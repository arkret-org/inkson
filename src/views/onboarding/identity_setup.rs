//! Identity creation, principal setup and the checkpoints between them.
//!
//! These are the durable protocol stages the panel deliberately hides: the
//! handoff lease, DID inception, PCR genesis and the recovery-material gate.
//! Each is a resumable command, none of them touches `rsx!`, and every one was
//! previously only reachable by mounting `PendingAccountIdentityCreation`.
use anyhow::Context as _;

use super::*;
pub(super) async fn activate_pending_registration_signer(
    checkpoint: &crate::state::PendingPrincipalRegistration,
    device: &str,
    pending_store: &crate::secure_key_store::PendingLocalStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<std::sync::Arc<crate::event_signer::InksonEventSigner>> {
    let signing_material =
        if checkpoint.stage == crate::state::PendingPrincipalRegistrationStage::CustodyConfirmed {
            pending_store
                .create_fresh_signing_seed_durable(secure_store)
                .await?
        } else {
            pending_store
                .load_signing_seed(secure_store)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "prepared registration checkpoint has no durable pending device signer"
                    )
                })?
        };
    let signer = crate::event_signer::activate_device_signer_from_seed_for_device(
        signing_material.seed,
        None,
        Some(device),
    )?;
    let principal_did = checkpoint.did.clone();
    Ok(
        crate::event_signer::bind_active_signer_principal_device_id(&principal_did, device)?
            .unwrap_or(signer),
    )
}
#[inline(never)]
pub(super) fn create_and_bind_identity<'a>(
    handoff: &'a crate::state::PendingAccountHandoff,
    recovery_key: &'a str,
    device: &'a str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = anyhow::Result<IdentityCreationCommandOutcome>> + 'a>,
> {
    // Construct recovery state outside the caller's async poll frame.
    // The boxed boundary keeps nested work within the browser WASM stack.
    Box::pin(create_and_bind_identity_impl(
        handoff,
        recovery_key,
        device,
        state_store,
        status,
    ))
}

async fn create_and_bind_identity_impl(
    handoff: &crate::state::PendingAccountHandoff,
    recovery_key: &str,
    device: &str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> anyhow::Result<IdentityCreationCommandOutcome> {
    // Retire registration's poll frame before entering the recovery gate.
    let (registration, completed) =
        match prepare_identity_binding(handoff, recovery_key, device, state_store.clone(), status)
            .await?
        {
            PreparedIdentityBinding::Ready(registration, completed) => (*registration, *completed),
            PreparedIdentityBinding::Finished(outcome) => return Ok(outcome),
        };
    let mut completed = completed;
    completed.initial_mls_backup_id = match finish_principal_setup(
        &registration,
        recovery_key,
        &completed,
        &handoff.holder_jkt,
        state_store.clone(),
        status,
    )
    .await
    {
        Ok(backup_id) => backup_id,
        Err(error) => {
            let inventory = collect_bound_completion_resume_inventory(
                handoff,
                &registration,
                &completed.account,
                state_store.clone(),
            )
            .await;
            let correlation =
                crate::identity::account_auth::transition::LoginCorrelation::for_handoff(handoff);
            crate::identity::account_auth::transition::record_onboarding_completion_transition(
                crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                crate::identity::account_auth::transition::OnboardingCompletionOutcome::Failed,
                "onboarding_continuation_failed",
                &correlation,
                None,
            );
            return Ok(IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                kind: ResumeTerminalKind::RetryableFailure,
                reason: format!("{error:#}"),
                inventory: inventory.checklist(),
            }));
        }
    };
    Ok(IdentityCreationCommandOutcome::Completed(Box::new(
        completed,
    )))
}
enum PreparedIdentityBinding {
    Ready(
        Box<crate::state::PendingPrincipalRegistration>,
        Box<CompletedIdentityCreation>,
    ),
    Finished(IdentityCreationCommandOutcome),
}

#[inline(never)]
fn prepare_identity_binding<'a>(
    handoff: &'a crate::state::PendingAccountHandoff,
    recovery_key: &'a str,
    device: &'a str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = anyhow::Result<PreparedIdentityBinding>> + 'a>,
> {
    Box::pin(prepare_identity_binding_impl(
        handoff,
        recovery_key,
        device,
        state_store,
        status,
    ))
}

async fn prepare_identity_binding_impl(
    handoff: &crate::state::PendingAccountHandoff,
    recovery_key: &str,
    device: &str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> anyhow::Result<PreparedIdentityBinding> {
    status.revise(|value| *value = "Creating identity and authorizing this device…".into());
    let pending_device_id = arkret_sdk::DeviceId::new(device.to_owned())?;
    let pending_store = crate::secure_key_store::PendingLocalStore::new(pending_device_id);
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    // Keep the handoff panel mounted while the durable registration advances.
    // The checkpoint deliberately contains no Recovery Key, but this component
    // still has the user-confirmed key in memory. Switching to the generic
    // resume panel here made a successful, uninterrupted setup appear to ask
    // for the same 24 words twice.
    let stored_checkpoint = state_store.read(|store| store.pending_principal_registration());
    let (checkpoint, checkpoint_changed) = match stored_checkpoint.as_ref() {
        Some(checkpoint)
            if (crate::identity::principal_registration::checkpoint_belongs_to_handoff(
                checkpoint, handoff,
            ) && checkpoint.device_id == device
                && checkpoint.handoff_request_id == handoff.request_id)
                || crate::identity::account_auth::checkpoint_continues_bound_creation(
                    checkpoint, handoff,
                ) =>
        {
            let checkpoint = checkpoint_for_handoff(checkpoint, handoff, recovery_key)?;
            let changed = stored_checkpoint.as_ref() != Some(&checkpoint);
            (checkpoint, changed)
        }
        Some(_) | None => {
            let checkpoint = if handoff.reserved_identity.is_some() {
                crate::identity::principal_registration::recover_registration_checkpoint_from_reservation(
                    handoff,
                    recovery_key,
                ).await?
            } else {
                crate::identity::principal_registration::prepare_registration_checkpoint(
                    handoff,
                    device,
                    recovery_key,
                )
                .await?
            };
            (checkpoint, true)
        }
    };
    if checkpoint_changed {
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            Ok({
                store.set_pending_principal_registration(Some(checkpoint.clone()))?;
                store.begin_durable_flush()?
            })
        })?;
        barrier.wait().await?;
    }
    let checkpoint = if matches!(
        checkpoint.stage,
        crate::state::PendingPrincipalRegistrationStage::CustodyConfirmed
            | crate::state::PendingPrincipalRegistrationStage::GenesisDraftPrepared
            | crate::state::PendingPrincipalRegistrationStage::RegisterRequestPrepared
    ) {
        // Every pre-register re-entry must restore the exact pending signer
        // before validating or submitting the durable draft. A prepared
        // checkpoint can survive a reload or an uncertain register response,
        // while the process-wide signer cannot.
        let signer = activate_pending_registration_signer(
            &checkpoint,
            device,
            &pending_store,
            secure_store.as_ref(),
        )
        .await?;
        let device_public_key_multibase = signer
            .public_key_multibase()
            .ok_or_else(|| anyhow::anyhow!("device signer has no Ed25519 public key"))?;
        let device_public_key = format!("did:key:{device_public_key_multibase}");
        let hpke_key = {
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            let authority = arkret_sdk::AccountId::new(
                arkret_sdk::project_did_to_core_id(&checkpoint.did)?,
                handoff.audience_id.clone(),
            );
            let device_id = arkret_sdk::DeviceId::new(device.to_owned())?;
            let (_, public_key) = crate::mls::runtime::load_or_create_device_hpke_keypair_durable(
                secure_store.as_ref(),
                &authority,
                &device_id,
            )
            .await?;
            crate::identity::did_key::encode_x25519_multibase(&public_key)
        };
        let (dpop, dpop_record) = crate::identity::account_auth::grant_dpop::prepare_pending_device_key_with_secure_store_durable(
            secure_store.as_ref(),
            &pending_store,
        )
        .await?;
        state_store.write(|store| {
            store.set_pending_dpop_device_key_with_secure_store(
                Some(dpop_record),
                secure_store.as_ref(),
                &pending_store,
            )
        })?;
        let prepared = crate::identity::principal_registration::prepare_genesis_draft(
            &checkpoint,
            recovery_key,
            device_public_key,
            hpke_key,
            signer.as_ref(),
            &dpop,
            handoff.audience_id.clone(),
        )?;
        if prepared != checkpoint {
            let barrier = state_store.write(|store| -> anyhow::Result<_> {
                Ok({
                    store.set_pending_principal_registration(Some(prepared.clone()))?;
                    store.begin_durable_flush()?
                })
            })?;
            barrier.wait().await?;
        }
        prepared
    } else {
        checkpoint
    };
    let (registration, completed) = if matches!(
        checkpoint.stage,
        crate::state::PendingPrincipalRegistrationStage::GenesisDraftPrepared
            | crate::state::PendingPrincipalRegistrationStage::RegisterRequestPrepared
    ) {
        let (dpop, dpop_record) = crate::identity::account_auth::grant_dpop::prepare_pending_device_key_with_secure_store_durable(
            secure_store.as_ref(),
            &pending_store,
        )
        .await?;
        state_store.write(|store| {
            store.set_pending_dpop_device_key_with_secure_store(
                Some(dpop_record),
                secure_store.as_ref(),
                &pending_store,
            )
        })?;
        let completion =
            match crate::identity::principal_registration::complete_account_handoff_binding(
                handoff,
                &checkpoint,
                recovery_key,
                &dpop,
                &state_store.handle(),
                |delay| {
                    let seconds = delay.as_millis().div_ceil(1_000).max(1);
                    let unit = if seconds == 1 { "second" } else { "seconds" };
                    status.revise(|value| {
                        *value = format!(
                            "The Account Authority asked this device to wait {seconds} {unit}. Retrying automatically…"
                        );
                    });
                },
            )
            .await
            {
                Ok(completion) => completion,
                Err(error) if crate::api_error::is_pcr_genesis_already_accepted_error(&error) => {
                    // Create-once lost the race. Persist the model switch before
                    // any network continuation, discard the losing genesis draft,
                    // and recover the replacement device against the accepted PCR.
                    let mut recovery_handoff = handoff.clone();
                    recovery_handoff.bound_principal_id =
                        Some(arkret_sdk::project_did_to_core_id(&checkpoint.did)?);
                    recovery_handoff.bound_principal_did = Some(checkpoint.did.clone());
                    let barrier = state_store.write(|store| -> anyhow::Result<_> {
                        store.set_pending_account_handoff(Some(recovery_handoff.clone()))?;
                        store.set_pending_principal_registration(None)?;
                        store.begin_durable_flush()
                    })?;
                    barrier.wait().await?;
                    crate::identity::account_auth::clear_prepared_identity_creation_request_for_checkpoint(
                        &checkpoint,
                    )?;
                    let (_recovery, completed) = recover_bound_principal_device(
                        &recovery_handoff,
                        &checkpoint.did,
                        device,
                        recovery_key,
                        state_store.clone(),
                    )
                    .await?;
                    return Ok(PreparedIdentityBinding::Finished(
                        IdentityCreationCommandOutcome::Completed(Box::new(completed)),
                    ));
                }
                Err(error) => return Err(error),
            };
        let principal_did = checkpoint.did.clone();
        let principal_core_id = arkret_sdk::project_did_to_core_id(&principal_did)?;
        if completion.session_grant.account_id.principal_id != principal_core_id {
            anyhow::bail!("initial session grant principal does not match the registered identity");
        }
        let session_grant = completion.session_grant.session_grant.clone();
        let account = resolve_handoff_active_account(
            handoff,
            &principal_did,
            arkret_sdk::DeviceId::new(device.to_owned())?,
            state_store.clone(),
            Some((
                session_grant.as_str().to_owned(),
                crate::identity::account_auth::grant_dpop::device_handle_from_seed(
                    &completion.dpop_device_key.seed_b64,
                    &completion.dpop_device_key.jkt,
                )?,
            )),
        )
        .await?;
        let persisted_grant = crate::state::PersistedSessionGrant {
            session_grant: session_grant.clone(),
            session_private_key_pem: completion.session_private_key_pem,
            grant_ref: completion.session_grant.grant_ref.clone(),
            audience_id: completion.session_grant.audience_id.clone(),
            granted_scope: completion.session_grant.granted_scope.clone(),
            account_id: completion.session_grant.account_id.clone(),
            device_id: arkret_sdk::DeviceId::new(device.to_owned())?,
            station_url: url::Url::parse(&handoff.station_url)?,
            grant_expires_at: Some(completion.session_grant.expires_at),
            stored_at: arkret_canonical::Timestamp::now(),
            pending_refresh: None,
        };
        let dpop_device_key = completion.dpop_device_key.clone();
        let mut accepted = checkpoint;
        accepted.binding_receipt = Some(completion.binding_receipt.clone());
        accepted.pcr_genesis_commits = Some(completion.pcr_genesis_commits.clone());
        if accepted.stage == crate::state::PendingPrincipalRegistrationStage::GenesisDraftPrepared {
            accepted
                .advance_registration_stage(
                    crate::state::PendingPrincipalRegistrationStage::RegisterRequestPrepared,
                )
                .map_err(anyhow::Error::msg)?;
        }
        accepted
            .advance_registration_stage(crate::state::PendingPrincipalRegistrationStage::Accepted)
            .map_err(anyhow::Error::msg)?;
        let prepared_keys = crate::views::login::prepare_completed_login_dpop_key(
            secure_store.as_ref(),
            &account,
            device,
            &completion.dpop_device_key,
        )
        .await
        .map_err(anyhow::Error::msg)?;
        let account_store = crate::secure_key_store::UserLocalStore::new(
            account.authority.clone(),
            account.device_id.clone(),
        )?;
        crate::state::store_session_grant_in_user_secure_store_durable(
            &account_store,
            secure_store.as_ref(),
            &persisted_grant,
        )
        .await?;
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            crate::views::login::commit_completed_login_dpop_key(
                store,
                secure_store.as_ref(),
                &account,
                &completion.dpop_device_key,
                prepared_keys,
            )
            .map_err(anyhow::Error::msg)?;
            store.set_pending_principal_registration(Some(accepted.clone()))?;
            store.begin_durable_flush()
        })?;
        barrier.wait().await?;
        (
            accepted,
            CompletedIdentityCreation {
                account,
                persisted_grant,
                dpop_device_key,
                origin:
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::FreshBind,
                initial_mls_backup_id: None,
            },
        )
    } else {
        // Registration already returned a verified PCR receipt. Rebuild the
        // continuation from server truth plus a closed durable inventory;
        // exact restoration is only the fast path.
        let account = resolve_handoff_active_account(
            handoff,
            &checkpoint.did,
            arkret_sdk::DeviceId::new(checkpoint.device_id.clone())?,
            state_store.clone(),
            None,
        )
        .await?;
        let inventory = collect_bound_completion_resume_inventory(
            handoff,
            &checkpoint,
            &account,
            state_store.clone(),
        )
        .await;
        let correlation =
            crate::identity::account_auth::transition::LoginCorrelation::for_handoff(handoff)
                .with_principal_id(account.principal_id().clone())
                .with_device_id(account.device_id.as_str());
        let disposition = match garth::classify_bound_completion_resume(inventory.facts) {
            Ok(disposition) => disposition,
            Err(error) => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::RetryableHydration,
                    "resume_material_read_error",
                    &correlation,
                    Some(&inventory.facts),
                );
                let detail = if inventory.read_errors.is_empty() {
                    format!("could not read resume material {:?}", error.material)
                } else {
                    inventory.read_errors.join("; ")
                };
                return Ok(PreparedIdentityBinding::Finished(
                    IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                        kind: ResumeTerminalKind::HydrationFailed,
                        reason: detail,
                        inventory: inventory.checklist(),
                    }),
                ));
            }
        };
        use garth::BoundCompletionResumeDisposition as Disposition;
        match disposition {
            Disposition::RestoreRuntime => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::Classified,
                    "restore_runtime",
                    &correlation,
                    Some(&inventory.facts),
                );
                let restored = restore_accepted_account_runtime(&account, &handoff.holder_jkt)
                    .context("restore the accepted onboarding session")?;
                (
                    checkpoint.clone(),
                    CompletedIdentityCreation {
                        account,
                        persisted_grant: restored.persisted_grant,
                        dpop_device_key: restored.dpop_device_key,
                        origin: crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                        initial_mls_backup_id: None,
                    },
                )
            }
            Disposition::ReissueGrant => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::Classified,
                    "reissue_grant",
                    &correlation,
                    Some(&inventory.facts),
                );
                let completed = match reissue_accepted_onboarding_session(
                    handoff,
                    &account,
                    state_store.clone(),
                )
                .await
                {
                    Ok(completed) => completed,
                    Err(AcceptedSessionReissueError::Retryable(error)) => {
                        crate::identity::account_auth::transition::record_onboarding_completion_transition(
                            crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
                            crate::identity::account_auth::transition::OnboardingCompletionOutcome::RetryableHydration,
                            "session_reissue_retryable",
                            &correlation,
                            Some(&inventory.facts),
                        );
                        return Ok(PreparedIdentityBinding::Finished(
                            IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                                kind: ResumeTerminalKind::RetryableFailure,
                                reason: format!(
                                    "Reissue the accepted onboarding session: {error:#}"
                                ),
                                inventory: inventory.checklist(),
                            }),
                        ));
                    }
                    Err(AcceptedSessionReissueError::ReauthRequired(error)) => {
                        crate::identity::account_auth::transition::record_onboarding_completion_transition(
                            crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
                            crate::identity::account_auth::transition::OnboardingCompletionOutcome::ReauthRequired,
                            "session_reissue_holder_unavailable",
                            &correlation,
                            Some(&inventory.facts),
                        );
                        return Ok(PreparedIdentityBinding::Finished(
                            IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                                kind: ResumeTerminalKind::ReauthRequired,
                                reason: format!(
                                    "A fresh sign-in is required before this accepted setup can continue: {error:#}"
                                ),
                                inventory: inventory.checklist(),
                            }),
                        ));
                    }
                    Err(AcceptedSessionReissueError::Contradiction(error)) => {
                        crate::identity::account_auth::transition::record_onboarding_completion_transition(
                            crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
                            crate::identity::account_auth::transition::OnboardingCompletionOutcome::Contradiction,
                            "session_reissue_contradiction",
                            &correlation,
                            Some(&inventory.facts),
                        );
                        return Ok(PreparedIdentityBinding::Finished(
                            IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                                kind: ResumeTerminalKind::Contradiction,
                                reason: format!(
                                    "The accepted setup cannot issue a session for the retained account and device: {error:#}"
                                ),
                                inventory: inventory.checklist(),
                            }),
                        ));
                    }
                };
                (checkpoint.clone(), completed)
            }
            Disposition::RecoverWithPolicy => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::RecoveryCompletion,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::RecoveryRequired,
                    "recover_with_policy",
                    &correlation,
                    Some(&inventory.facts),
                );
                let (_, completed) = recover_bound_principal_device(
                    handoff,
                    &checkpoint.did,
                    device,
                    recovery_key,
                    state_store.clone(),
                )
                .await
                .context("recover the accepted device with its active policy")?;
                return Ok(PreparedIdentityBinding::Finished(
                    IdentityCreationCommandOutcome::Completed(Box::new(completed)),
                ));
            }
            Disposition::StrandedIdentity => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::Stranded,
                    "accepted_signer_and_recovery_policy_absent",
                    &correlation,
                    Some(&inventory.facts),
                );
                return Ok(PreparedIdentityBinding::Finished(IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                    kind: ResumeTerminalKind::StrandedIdentity,
                    reason: "The founding device key is not present on this device, and the server confirms that no Recovery Key policy was completed for this identity. The client API has no credential that can continue it.".to_owned(),
                    inventory: inventory.checklist(),
                })));
            }
            Disposition::ReauthRequired => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeReissue,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::ReauthRequired,
                    "handoff_missing_or_expired",
                    &correlation,
                    Some(&inventory.facts),
                );
                return Ok(PreparedIdentityBinding::Finished(IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                    kind: ResumeTerminalKind::ReauthRequired,
                    reason: "The accepted setup no longer has a live account handoff. Sign in again to obtain a fresh handoff; the accepted identity and device checkpoint will be retained.".to_owned(),
                    inventory: inventory.checklist(),
                })));
            }
            Disposition::Contradiction { reason } => {
                crate::identity::account_auth::transition::record_onboarding_completion_transition(
                    crate::identity::account_auth::transition::OnboardingCompletionOrigin::ResumeRestore,
                    crate::identity::account_auth::transition::OnboardingCompletionOutcome::Contradiction,
                    "resume_facts_contradict_checkpoint",
                    &correlation,
                    Some(&inventory.facts),
                );
                return Ok(PreparedIdentityBinding::Finished(
                    IdentityCreationCommandOutcome::Terminal(ResumeTerminal {
                        kind: ResumeTerminalKind::Contradiction,
                        reason: format!(
                            "The accepted setup contradicts the retained account state: {reason:?}."
                        ),
                        inventory: inventory.checklist(),
                    }),
                ));
            }
        }
    };
    Ok(PreparedIdentityBinding::Ready(
        Box::new(registration),
        Box::new(completed),
    ))
}

/// Drop the durable identity draft together with the handoff it is fenced to,
/// and the short-lived account handoff credential.
///
/// Shared by completion and by an explicit user discard. Both must clear the
/// handoff too: a draft is bound to one identity-creation lease, so a next
/// attempt has to re-authenticate for a fresh lease rather than reuse the one
/// this draft consumed.
pub(super) async fn clear_pending_principal_setup(
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<()> {
    begin_pending_principal_setup_cleanup(state_store)?.await
}

/// Remove the active checkpoint before the setup view can refresh it again.
/// The returned work finishes the durable flush and clears its retained keys.
pub(super) fn begin_pending_principal_setup_cleanup(
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<impl std::future::Future<Output = anyhow::Result<()>>> {
    let pending_registration = state_store.read(|store| store.pending_principal_registration());
    let pending_handoff = state_store.read(|store| store.pending_account_handoff());
    let barrier = state_store.write(|store| -> anyhow::Result<_> {
        Ok({
            store.set_pending_principal_registration(None)?;
            store.set_pending_account_handoff(None)?;
            store.begin_durable_flush()?
        })
    })?;
    Ok(async move {
        barrier.wait().await?;
        if let Some(handoff) = pending_handoff.as_ref() {
            crate::identity::account_auth::clear_pending_identity_creation_recovery_key(handoff)?;
            crate::identity::account_auth::clear_account_handoff_grant(handoff)?;
        }
        if let Some(checkpoint) = pending_registration.as_ref() {
            crate::identity::account_auth::clear_prepared_identity_creation_request_for_checkpoint(
                checkpoint,
            )?;
        }
        Ok(())
    })
}
pub(super) fn checkpoint_for_handoff(
    checkpoint: &crate::state::PendingPrincipalRegistration,
    handoff: &crate::state::PendingAccountHandoff,
    recovery_key: &str,
) -> anyhow::Result<crate::state::PendingPrincipalRegistration> {
    if checkpoint.handoff_request_id == handoff.request_id {
        // Exact continuity: same handoff request, nothing to prove.
        crate::identity::principal_registration::validate_checkpoint_recovery_key(
            checkpoint,
            recovery_key,
        )?;
        return Ok(checkpoint.clone());
    }
    if crate::identity::account_auth::checkpoint_continues_bound_creation(checkpoint, handoff) {
        crate::identity::principal_registration::validate_checkpoint_recovery_key(
            checkpoint,
            recovery_key,
        )?;
        let mut renewed = checkpoint.clone();
        renewed.handoff_request_id = handoff.request_id.clone();
        return Ok(renewed);
    }
    // Everything below is a *renewal*: a different request id reaching a draft
    // this device already holds. The unsigned account_handle is deliberately
    // absent from these checks; only the typed server reservation can prove
    // continuity across distinct handoff request ids.
    if handoff.reserved_identity.is_none() {
        anyhow::bail!(
            "this account has no identity reserved here, so the setup saved on this device belongs to an earlier registration"
        );
    }
    if !crate::identity::principal_registration::checkpoint_belongs_to_handoff(checkpoint, handoff)
    {
        anyhow::bail!(
            "the server's reserved identity does not match the local checkpoint; the original checkpoint is required"
        );
    }
    if checkpoint.stage != crate::state::PendingPrincipalRegistrationStage::CustodyConfirmed {
        anyhow::bail!("a different identity setup is already pending");
    }
    let (Some(lease_id), Some(lease_fence)) = (&handoff.lease_id, handoff.lease_fence) else {
        anyhow::bail!("the renewed identity-creation lease is unavailable");
    };
    // A renewed lease carries forward any identity operation that the server
    // already reserved. Recovery must replay that exact public operation; a
    // newly-derived draft would correctly be rejected as a duplicate conflict.
    // `account_handle` is not consulted: the spec defines it as an unsigned UX
    // hint, while this typed reservation is the continuity evidence.
    if let Some(reserved_identity) = handoff.reserved_identity.as_ref() {
        let expected_reservation = arkret_sdk::ReservedIdentityCreation::from_anchor(
            checkpoint.principal_registration_anchor.clone(),
        )
        .map_err(|error| anyhow::anyhow!("the saved registration anchor is invalid: {error}"))?;
        if expected_reservation != *reserved_identity {
            anyhow::bail!(
                "the server's reserved identity does not match the local checkpoint; the original checkpoint is required"
            );
        }
    }
    crate::identity::principal_registration::validate_checkpoint_recovery_key(
        checkpoint,
        recovery_key,
    )?;
    let mut checkpoint = checkpoint.clone();
    checkpoint.handoff_request_id = handoff.request_id.clone();
    checkpoint.lease_id = lease_id.clone();
    checkpoint.lease_fence = lease_fence;
    Ok(checkpoint)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecoveryMaterialContinuation {
    SubmitAndPersist,
    FinalizeDurableEvidence,
}
pub(super) fn recovery_material_continuation(
    stage: crate::state::PendingPrincipalRegistrationStage,
) -> anyhow::Result<RecoveryMaterialContinuation> {
    match stage {
        crate::state::PendingPrincipalRegistrationStage::Accepted => {
            Ok(RecoveryMaterialContinuation::SubmitAndPersist)
        }
        crate::state::PendingPrincipalRegistrationStage::RecoveryMaterialComplete => {
            Ok(RecoveryMaterialContinuation::FinalizeDurableEvidence)
        }
        _ => anyhow::bail!(
            "identity registration has not returned verified PCR commits and a Standard grant"
        ),
    }
}
pub(super) fn validate_completed_recovery_material(
    registration: &crate::state::PendingPrincipalRegistration,
    account: &crate::config::ActiveAccountContext,
    evidence: &crate::state::RecoveryMaterialEvidence,
) -> anyhow::Result<()> {
    let unit = registration
        .pcr_genesis_unit
        .as_ref()
        .context("completed recovery checkpoint omits its PCR genesis unit")?;
    let commits = registration
        .pcr_genesis_commits
        .as_ref()
        .context("completed recovery checkpoint omits its PCR genesis commits")?;
    let committed_refs = commits
        .each_ref()
        .map(|commit| arkret_wire::CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        });
    if evidence.account_id != account.authority
        || evidence.principal_did != *account.did()
        || evidence.device_id != account.device_id
        || evidence.pcr_genesis_unit != *unit
        || evidence.pcr_genesis_commits != committed_refs
        || evidence.principal_control_realm_id != unit.create().require_realm_id()?
        || evidence.controller_authority.as_ref() != Some(&account.authority)
    {
        anyhow::bail!("completed recovery-material evidence does not match the onboarding account");
    }
    Ok(())
}
pub(super) fn finish_pre_account_recovery_checkpoint(
    registration: &crate::state::PendingPrincipalRegistration,
) -> anyhow::Result<()> {
    crate::identity::account_auth::clear_prepared_identity_creation_request_for_checkpoint(
        registration,
    )?;
    Ok(())
}
#[inline(never)]
pub(super) fn finish_principal_setup<'a>(
    registration: &'a crate::state::PendingPrincipalRegistration,
    recovery_key: &'a str,
    completed: &'a CompletedIdentityCreation,
    expected_holder_jkt: &'a str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>> {
    // Construct recovery state outside the caller's async poll frame.
    // The boxed boundary keeps nested work within the browser WASM stack.
    Box::pin(finish_principal_setup_impl(
        registration,
        recovery_key,
        completed,
        expected_holder_jkt,
        state_store,
        status,
    ))
}

async fn finish_principal_setup_impl(
    registration: &crate::state::PendingPrincipalRegistration,
    recovery_key: &str,
    completed: &CompletedIdentityCreation,
    expected_holder_jkt: &str,
    state_store: crate::presentation::SharedStateStore,
    status: Cage<String>,
) -> anyhow::Result<Option<String>> {
    status.revise(|value| *value = "Preparing encrypted account recovery…".into());
    crate::identity::principal_registration::validate_checkpoint_recovery_key(
        registration,
        recovery_key,
    )?;
    let mut registration = registration.clone();
    let account = &completed.account;
    let device = account.device_id.as_str();
    let continuation = recovery_material_continuation(registration.stage)?;
    // Registration and current-principal already confirmed this Account. Its
    // storage must own frontier and recovery writes before setup completes;
    // runtime session publication remains in commit_completed_account.
    let barrier = state_store.write(|store| -> anyhow::Result<_> {
        Ok({
            activate_accepted_account_setup_storage(
                store,
                account,
                registration.stage,
                recovery_key,
            )?;
            store.set_session_grant(Some(completed.persisted_grant.clone()));
            store.begin_durable_flush()?
        })
    })?;
    barrier.wait().await?;
    if continuation == RecoveryMaterialContinuation::FinalizeDurableEvidence {
        let evidence = state_store
            .read(|store| store.recovery_material_evidence())
            .context("completed recovery checkpoint has no durable evidence")?;
        validate_completed_recovery_material(&registration, account, &evidence)?;
        finish_pre_account_recovery_checkpoint(&registration)?;
        return Ok(None);
    }
    let recovery_actor = account.did().clone();
    let recovery_device = account.device_id.clone();
    let recovery_key_value = recovery_key.to_owned();
    let principal_control_realm_id = registration
        .pcr_genesis_unit
        .as_ref()
        .context("identity registration checkpoint omits its PCR genesis unit")?
        .create()
        .require_realm_id()?
        .clone();
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let api = accepted_account_session_client_from_secure_store(
        account,
        expected_holder_jkt,
        &completed.persisted_grant,
        secure_store.as_ref(),
    )?;
    if onboarding_may_create_account_mls_root(completed.origin) {
        crate::mls::runtime::ensure_account_mls_secret_durable(
            secure_store.as_ref(),
            &account.authority,
        )
        .await
        .context("durably create the first-enrollment account MLS root")?;
    }
    // The accepted genesis unit and its two exact StreamCommits form the
    // complete holder-side PCR authority evidence.
    // Persist that verified evidence before publishing the recovery policy:
    // a retry must use these exact frozen coordinates instead of reconstructing
    // or trusting a client-authored control frontier.
    let pcr_genesis_unit = registration
        .pcr_genesis_unit
        .clone()
        .context("recovery-material evidence omits PCR genesis unit")?;
    let commits = registration
        .pcr_genesis_commits
        .as_ref()
        .context("recovery-material evidence omits PCR genesis commits")?;
    let pcr_genesis_commits = commits
        .each_ref()
        .map(|commit| arkret_wire::CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        });
    let controller_authority = account.authority.clone();
    let recovery_material_evidence = crate::state::RecoveryMaterialEvidence {
        account_id: completed.persisted_grant.account_id.clone(),
        principal_did: account.did().clone(),
        device_id: arkret_sdk::DeviceId::new(device.to_owned())?,
        principal_control_realm_id: principal_control_realm_id.clone(),
        pcr_genesis_unit,
        pcr_genesis_commits,
        controller_authority: Some(controller_authority),
    };
    {
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            Ok({
                store.set_pending_principal_registration(Some(registration.clone()))?;
                store.set_recovery_material_evidence(Some(recovery_material_evidence))?;
                store.begin_durable_flush()?
            })
        })?;
        barrier.wait().await?;
    }
    // The committed genesis unit makes the exact device projection available
    // through keys/query. Checkpoint its signer evidence before authoring the
    // ordinary recovery policy.
    crate::identity::device_directory::reset_session_cache();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
    state_store.write(|store| store.set_device_authoring_authority(None));
    let device_cache_epoch = crate::identity::device_directory::cache_epoch();
    let http = api.sdk_http_client()?;
    let signer = crate::event_signer::active_signer()
        .context("accepted founding device signer is unavailable")?;
    let Some(persisted) =
        crate::identity::device_directory::authenticated_device_authoring_authority(
            &http,
            &account.authority,
            &account.device_id,
            signer.as_ref(),
        )
        .await?
    else {
        crate::identity::device_directory::reset_session_cache();
        crate::identity::authoring_generation::reset_verified_authoring_generations();
        anyhow::bail!("accepted founding device projection does not contain authoring evidence");
    };
    if !crate::identity::device_directory::restore_persisted_device_authoring_authority(
        device_cache_epoch,
        &account.authority,
        &account.device_id,
        &persisted,
    ) {
        crate::identity::device_directory::reset_session_cache();
        crate::identity::authoring_generation::reset_verified_authoring_generations();
        anyhow::bail!("accepted founding device authoring evidence lost its cache epoch");
    }
    let barrier = state_store.write(|store| -> anyhow::Result<_> {
        Ok({
            store.set_device_authoring_authority(Some(persisted));
            store.begin_durable_flush()?
        })
    })?;
    barrier.wait().await?;
    status.revise(|value| *value = "Confirming the account recovery policy…".into());
    crate::recovery_flow::ensure_recovery_policy(
        &api,
        &recovery_actor,
        &account.authority,
        &recovery_device,
        &principal_control_realm_id,
        registration
            .pcr_genesis_unit
            .as_ref()
            .context("recovery policy publication omits its accepted PCR genesis unit")?,
        &recovery_key_value,
    )
    .await?;
    let initial_mls_backup_id = if onboarding_may_create_account_mls_root(completed.origin) {
        status.revise(|value| *value = "Saving the encrypted account recovery backup…".into());
        let backup_id = crate::runtime_helpers::boxed_future(|| {
            crate::mls::account_recovery::upload_mls_account_secret_backup_with_recovery_key(
                &api,
                secure_store.as_ref(),
                &account.authority,
                &principal_control_realm_id,
                account.did().as_str(),
                account.device_id.as_str(),
                &recovery_key_value,
            )
        })
        .await
        .context("upload the first-enrollment account MLS recovery backup")?;
        Some(backup_id)
    } else {
        None
    };
    registration
        .advance_registration_stage(
            crate::state::PendingPrincipalRegistrationStage::RecoveryMaterialComplete,
        )
        .map_err(anyhow::Error::msg)?;
    let completed_registration = registration.clone();
    {
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            Ok({
                store.set_pending_principal_registration(Some(registration))?;
                store.begin_durable_flush()?
            })
        })?;
        barrier.wait().await?;
    }
    finish_pre_account_recovery_checkpoint(&completed_registration)?;
    Ok(initial_mls_backup_id)
}
pub(super) fn hosting_label(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(ToOwned::to_owned))
        .filter(|host| !host.trim().is_empty())
        .unwrap_or_else(|| "your selected service".to_owned())
}
