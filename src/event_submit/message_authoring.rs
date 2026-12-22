//! The production ordinary-message send path.
//!
//! An ordinary chat message is authored entirely on this device: the body is
//! encrypted (or, where the target still permits it, left plaintext) before
//! anything leaves, the Event is finalized and signed here, and the current
//! governance Station answers with the authority-signed commit that gives the
//! message its place in the scope's stream. There is no preparation round
//! trip: a producer Event has no chain position or basis a Station could have
//! to supply.
//!
//! Everything after authoring is the durable submit queue. Because authoring
//! is one-shot, a retry is always a replay of the exact same frozen bytes —
//! the Station's idempotency record answers instead of a second message
//! appearing.

use garth::message_authoring::{
    MessageAuthoringFailure, MessageAuthoringIntent, MessageAuthoringRecovery,
};

use super::*;

/// One frozen ordinary message, ready to author.
///
/// The content is already final — plaintext the target still permits, or the
/// envelope this device's MLS engine produced — so nothing below this point
/// can change it, and no retry it makes can consume another MLS sender
/// counter.
pub(crate) struct MessageAuthoringPlan {
    scope: arkret_sdk::ScopeRef,
    actor_id: arkret_sdk::ActorId,
    intent: MessageAuthoringIntent,
    sealed_metadata: Option<arkret_sdk::MessageMetadata>,
    created_at: arkret_canonical::Timestamp,
}

/// One attempt at one user-authored message.
///
/// `local_operation_id` is the holder-local identity the optimistic row and
/// the durable queue slot share.
pub(crate) struct MessageSendAttempt {
    pub(crate) session: MessageAuthoringPlan,
    pub(crate) local_operation_id: String,
}

fn failure(detail: impl std::fmt::Display) -> MessageAuthoringFailure {
    MessageAuthoringFailure::Refused {
        code: "failed_precondition".to_owned(),
        detail: detail.to_string(),
    }
}

/// Translate a submit error into a send recovery class.
///
/// An error that never carried a Station answer is reported as an unknown
/// outcome rather than a refusal: the request may have been committed before
/// the response was lost, so the only safe recovery is replaying the stored
/// bytes.
pub(crate) fn classify_submit_failure(error: &anyhow::Error) -> MessageAuthoringFailure {
    if let Some((status, problem)) = crate::api_error::api_error_status_and_envelope(error) {
        return garth::classify_message_authoring_error(&garth::Error::Api {
            status: status.as_u16(),
            error: Box::new(problem.clone()),
            retry_after: None,
        });
    }
    MessageAuthoringFailure::SubmissionOutcomeUnknown {
        detail: format!("{error:#}"),
    }
}

/// A local pre-submit failure has no frozen request whose acceptance is
/// unknown. Preserve typed Station API refusals; fail closed on local errors.
fn classify_presubmit_failure(error: &anyhow::Error) -> MessageAuthoringFailure {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(error = %error, "ordinary message pre-submit gate failed");
    if crate::api_error::api_error_status_and_envelope(error).is_some() {
        classify_submit_failure(error)
    } else {
        failure(format!("{error:#}"))
    }
}

// Retained native evidence permits this holder to freeze a local signed
// intent while offline. It is not a current write grant: the submit path and
// accepting Station still recheck their live gates. The shared directory
// restore preserves known revocation, generation and session watermarks.
fn restore_retained_message_authority(
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    signer: &crate::event_signer::InksonEventSigner,
    epoch: u64,
    native: &crate::state::PersistedDeviceAuthoringAuthority,
) -> bool {
    crate::identity::device_directory::local_signer_matches_device_projection(
        signer,
        account,
        device,
        &native.device_projection,
    ) && crate::identity::device_directory::restore_persisted_device_authoring_authority(
        epoch, account, device, native,
    )
}

/// Slow send stages are visible in the developer console without logging message data.
pub(crate) struct SendTiming(u64);

impl SendTiming {
    pub(crate) fn start() -> Self {
        Self(crate::clock::now_unix_ms())
    }

    pub(crate) fn mark(&mut self, stage: &'static str) {
        let now = crate::clock::now_unix_ms();
        let elapsed_ms = now.saturating_sub(self.0);
        if elapsed_ms >= 100 {
            tracing::warn!(stage, elapsed_ms, "message send timing");
        }
        self.0 = now;
    }
}

impl EventSubmitter {
    pub(crate) async fn prepare_message_encryption_intent(
        &self,
        scope: arkret_sdk::ScopeRef,
        message: &MessageAuthoringIntent,
        created_at: arkret_canonical::Timestamp,
    ) -> anyhow::Result<arkret_sdk::EventIntent> {
        // The local plaintext contains protected descriptors and has no wire
        // representation until MLS sealing. Freeze only the signed outer header.
        let arkret_sdk::MessageAuthoringContent::Plaintext { content, .. } = &message.content
        else {
            anyhow::bail!("message already sealed");
        };
        content.validate_media_carrier(true)?;
        anyhow::ensure!(
            message.blob_refs.as_slice() == content.referenced_blobs()?,
            "attachment refs changed"
        );
        let draft = arkret_sdk::EventContentDraft::<arkret_sdk::event_spec::MessageCreate>::new(
            scope,
            arkret_sdk::ActorId::account(self.authority()?.clone()),
            created_at,
        )?;
        // A provisional founder may already have an accepted stable binding.
        // Select the same verified authority before sealing and before signing.
        self.refresh_direct_message_authority(draft.intent(), None)
            .await?;
        self.prepare_content_intent(draft.intent()).await
    }
    /// Freeze one ordinary message against the target this client verified.
    ///
    /// The Station is not consulted here. A producer Event carries no
    /// authority reference for the sender's membership: the current governance
    /// Station evaluates that against the committed Realm projection when it
    /// decides whether to commit.
    pub(crate) fn message_authoring_session(
        &self,
        realm_id: &str,
        scope: arkret_sdk::ScopeRef,
        intent: MessageAuthoringIntent,
        sealed_metadata: Option<arkret_sdk::MessageMetadata>,
        created_at: arkret_canonical::Timestamp,
    ) -> std::result::Result<MessageAuthoringPlan, MessageAuthoringFailure> {
        let account = self.authority().map_err(failure)?.clone();
        scope.validate_chat().map_err(failure)?;
        if scope.effective_scope_key().map_err(failure)? != realm_id {
            return Err(failure("Message scope changed before authoring"));
        }
        Ok(MessageAuthoringPlan {
            scope,
            actor_id: arkret_sdk::ActorId::account(account),
            intent,
            sealed_metadata,
            created_at,
        })
    }

    /// Author, sign and durably submit one ordinary message.
    async fn freeze_authored_message(
        &self,
        attempt: &MessageSendAttempt,
    ) -> std::result::Result<QueuedSubmission, MessageAuthoringFailure> {
        let mut timing = SendTiming::start();
        let plan = &attempt.session;
        let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::MessageCreate,
        >(
            plan.scope.clone(),
            plan.actor_id.clone(),
            plan.intent.payload_for_scope(&plan.scope),
        )
        .target_ref(plan.intent.strand_id.as_str())
        .build_sdk_event("inkson")
        .map_err(failure)?
        .with_local_operation_id(crate::operation::LocalOperationId::from_holder_key(
            attempt.local_operation_id.clone(),
        ));
        let event_intent = operation.intent().clone().with_created_at(plan.created_at);
        self.ensure_recovery_material_ready(&event_intent)
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        timing.mark("recovery material");
        self.await_application_current(&event_intent)
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        timing.mark("current projection");
        self.ensure_application_send_gate(&event_intent)
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        timing.mark("send gate");
        self.refresh_direct_message_authority(&event_intent, None)
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(stage = "authoring", "ordinary message pre-submit stage");
        timing.mark("direct authority");
        let event = self
            .author_message_intent(&event_intent, &plan.intent, plan.sealed_metadata.as_ref())
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        timing.mark("author and sign");
        event_submission(&event).map_err(|error| failure(format!("{error}")))
    }

    async fn author_message_intent(
        &self,
        intent: &arkret_sdk::EventIntent,
        message: &MessageAuthoringIntent,
        sealed_metadata: Option<&arkret_sdk::MessageMetadata>,
    ) -> anyhow::Result<arkret_sdk::AuthoredEvent> {
        if !matches!(
            message.content,
            arkret_sdk::MessageAuthoringContent::Mls { .. }
        ) {
            return self.author_intent(intent).await;
        }
        let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
        let session_epoch = crate::identity::device_directory::session_cache_epoch();
        let authority = self.authority()?.clone();
        let device = arkret_sdk::DeviceId::new(
            fence
                .signer
                .device_id()
                .ok_or_else(|| anyhow::anyhow!("encrypted message requires an active device"))?
                .to_owned(),
        )?;
        let check = || -> anyhow::Result<()> {
            fence.check()?;
            self.ensure_device_authoring_fence(&authority, &device, &fence.signer, session_epoch)
        };
        check()?;
        let prepared = self.prepare_authoring_intent(intent).await?;
        check()?;
        let suite = self.digest_suite_for_intent(&prepared)?;
        let directory_epoch = crate::identity::device_directory::cache_epoch();
        let retained = self
            .state_store
            .as_ref()
            .and_then(|store| {
                store.read(|state| {
                    (state.active_authority().as_ref() == Some(&authority))
                        .then(|| {
                            state.with_unoverlaid_account_fields(|cached| {
                                cached.device_authoring_authority.clone()
                            })
                        })
                        .flatten()
                })
            })
            .filter(|native| {
                restore_retained_message_authority(
                    &authority,
                    &device,
                    &fence.signer,
                    directory_epoch,
                    native,
                )
            });
        let from_retained = retained.is_some();
        let native = if let Some(retained) = retained {
            retained
        } else {
            crate::identity::device_directory::authenticated_device_authoring_authority(
                &self.http,
                &authority,
                &device,
                &fence.signer,
            )
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "encrypted message producer has no verified native authoring authority"
                )
            })?
        };
        check()?;
        anyhow::ensure!(
            crate::identity::device_directory::cache_epoch() == directory_epoch
                && crate::identity::device_directory::restore_persisted_device_authoring_authority(
                    directory_epoch,
                    &authority,
                    &device,
                    &native,
                ),
            "encrypted message native authoring authority changed during resolution"
        );
        if !from_retained && let Some(store) = self.state_store.as_ref() {
            store.write(|state| state.set_device_authoring_authority(Some(native.clone())));
            check()?;
        }
        let proof_context = self.event_proof_context(suite).await?;
        check()?;
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let store = self
            .state_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("encrypted message has no current local group store"))?;
        let producer = store
            .read(|state| {
                crate::mls::runtime::current_local_content_endpoint(
                    state,
                    secure_store.as_ref(),
                    &authority,
                    &device,
                    prepared.scope_ref(),
                )
            })
            .map_err(|error| anyhow::anyhow!(error.user_message()))?;
        anyhow::ensure!(
            producer.authorization_event_ref == native.device_projection.device_authorize_event_id,
            "encrypted message leaf differs from current native Device authorization"
        );
        prepared.validate_message_with_authenticated_metadata(
            message,
            &producer,
            sealed_metadata,
        )?;
        check()?;
        let mut event = prepared.clone().author_with_digest_suite(suite)?;
        self.sign_authored_event(&prepared, &mut event, proof_context)?;
        check()?;
        Ok(event)
    }

    async fn send_frozen_message(
        &self,
        submission: QueuedSubmission,
        local_operation_id: &str,
    ) -> std::result::Result<EventSubmissionProgress, MessageAuthoringFailure> {
        let write = QueuedWrite {
            lane: OutboundLane::Standard,
            submission,
            local_operation_id: local_operation_id.to_owned(),
            post_accept: PostAccept::None,
            retry_scope: InteractiveRetryScope::Ordinary,
        };
        let outbound = self.outbound(write.lane).map_err(failure)?;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(stage = "persisting", "ordinary message outbound stage");
        let started = crate::clock::now_unix_ms();
        let existing = self
            .persist_queued_write(&write, &outbound)
            .await
            .map_err(|error| classify_presubmit_failure(&error))?;
        let persisted = crate::clock::now_unix_ms();
        let item = if let Some(item) = existing {
            item
        } else {
            let mut writer = OutboundWriter::acquire().await;
            let acquired = crate::clock::now_unix_ms();
            let item = if let Some(item) = self
                .retained_terminal_item(&outbound, &write.submission.event_id)
                .await
                .map_err(failure)?
            {
                self.settle_outbound_item(&outbound, &item);
                item
            } else {
                self.drive_retained_write(&mut writer, write, outbound, || Ok(()))
                    .await
                    .map_err(|error| {
                        if is_durably_queued_error(&error) {
                            MessageAuthoringFailure::SubmissionOutcomeUnknown {
                                detail: format!("{error:#}"),
                            }
                        } else {
                            classify_submit_failure(&error)
                        }
                    })?
            };
            let finished = crate::clock::now_unix_ms();
            if finished.saturating_sub(started) >= 1_000 {
                tracing::warn!(
                    persist_ms = persisted.saturating_sub(started),
                    writer_wait_ms = acquired.saturating_sub(persisted),
                    drive_ms = finished.saturating_sub(acquired),
                    "slow message submission"
                );
            }
            item
        };
        if matches!(
            item.status,
            SendQueueStatus::Failed | SendQueueStatus::Cancelled | SendQueueStatus::Withdrawn
        ) {
            return Err(failure(
                item.last_error
                    .as_deref()
                    .unwrap_or("Message was not delivered"),
            ));
        }
        match item.rejection_reason_code() {
            Some(reason_code) => Err(garth::classify_authority_rejection(reason_code)),
            None => Ok(EventSubmissionProgress::from(&item)),
        }
    }
}

/// Whether this send may try again on its own.
///
/// Only a definite retryable class recovers here, and it recovers by replaying
/// the identical frozen submission — authoring is one-shot, so there is
/// nothing else it could send. A changed encryption binding has to go back to
/// the MLS engine, which lives above this layer.
pub(crate) fn message_attempt_may_retry(failure: &MessageAuthoringFailure) -> bool {
    match failure.recovery() {
        MessageAuthoringRecovery::RetrySameRequest
        | MessageAuthoringRecovery::ReplayExactSubmission => true,
        MessageAuthoringRecovery::PrepareAgain
        | MessageAuthoringRecovery::RefreshGroupAndReEncrypt
        | MessageAuthoringRecovery::WaitForEpochCommit
        | MessageAuthoringRecovery::FailClosed => false,
    }
}

/// Drive one user-authored message to a committed result.
///
/// Every loop turn replays the same frozen submission. Nothing in this loop
/// can reach back into the encryption step, so no retry it makes can consume
/// another MLS sender counter — a body that has to change is reported to the
/// caller, whose MLS engine decides to encrypt again.
pub(crate) async fn drive_message_send(
    submitter: &EventSubmitter,
    attempt: MessageSendAttempt,
) -> std::result::Result<EventSubmissionProgress, MessageAuthoringFailure> {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(stage = "freezing", "ordinary message pre-submit stage");
    let submission = submitter.freeze_authored_message(&attempt).await?;
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(stage = "frozen", "ordinary message pre-submit stage");
    retry_frozen_message(submission, |submission| {
        submitter.send_frozen_message(submission, &attempt.local_operation_id)
    })
    .await
}

pub(crate) async fn retry_frozen_message<F, Fut>(
    submission: QueuedSubmission,
    mut send: F,
) -> std::result::Result<EventSubmissionProgress, MessageAuthoringFailure>
where
    F: FnMut(QueuedSubmission) -> Fut,
    Fut: std::future::Future<
            Output = std::result::Result<EventSubmissionProgress, MessageAuthoringFailure>,
        >,
{
    const MAX_RETRIES: usize = 1;
    let mut last = None;
    for _ in 0..=MAX_RETRIES {
        match send(submission.clone()).await {
            Ok(result) => return Ok(result),
            Err(error) => {
                let retry = message_attempt_may_retry(&error);
                last = Some(error);
                if !retry {
                    break;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| failure("the message send produced no result")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_encrypted_authoring_reuses_retained_native_identity_without_a_new_lookup() {
        let fixture = crate::test_support::committed_event::endpoint_anchor();
        let account = fixture.account.clone();
        let device = fixture.device_id.clone();
        let _scope =
            crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&account, &device)));
        let signer = crate::event_signer::build_ed25519_device_signer(
            fixture.device_signing_key.to_bytes(),
            fixture.anchor.did().as_str(),
            device.as_str(),
        );
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let (_guard, native) =
            crate::test_support::retain_anchor(now - jiff::SignedDuration::from_mins(10)).await;
        let epoch = crate::identity::device_directory::cache_epoch();
        assert!(
            restore_retained_message_authority(&account, &device, &signer, epoch, &native),
            "lookup TTL is not the accepted Device authorization window"
        );
        let wrong_key = crate::event_signer::build_ed25519_device_signer(
            [94; 32],
            fixture.anchor.did().as_str(),
            device.as_str(),
        );
        assert!(!restore_retained_message_authority(
            &account, &device, &wrong_key, epoch, &native
        ));
        let other = arkret_sdk::AccountId::new(
            account.principal_id.clone(),
            "ak:did_core:web:other-station.example".parse().unwrap(),
        );
        assert!(!restore_retained_message_authority(
            &other, &device, &signer, epoch, &native
        ));
        let mut revoked = native.clone();
        revoked.device_projection.device_status = arkret_models_crypto::DeviceStatus::Revoked;
        let mut expired = native.clone();
        expired.device_projection.authorization_window.expires_at =
            Some(now - jiff::SignedDuration::from_secs(1));
        let mut replaced = native.clone();
        replaced.device_projection.authorized_device_generation += 1;
        let mut substituted = native.clone();
        substituted.device_projection.hpke_key = arkret_sdk::NonEmptyString::new(
            crate::identity::did_key::encode_x25519_multibase(&[62; 32]),
        )
        .unwrap();
        let mut rebound = native.clone();
        rebound.device_projection.device_authorize_event_id =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [71; 32]);
        for invalid in [revoked, expired, replaced, substituted, rebound] {
            assert!(!restore_retained_message_authority(
                &account, &device, &signer, epoch, &invalid
            ));
        }
        // The local backup can still look active after a newer durable revocation.
        let store = crate::secure_key_store::default_secure_key_store("inkson");
        garth::endpoint_auth::record_revocation(store.as_ref(), &account, &device, now)
            .await
            .unwrap();
        assert!(!restore_retained_message_authority(
            &account, &device, &signer, epoch, &native
        ));
    }

    fn problem_failure(problem: arkret_sdk::Problem) -> MessageAuthoringFailure {
        classify_submit_failure(&anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status: problem.status,
            error: Box::new(problem),
            retry_after: None,
        }))
    }

    #[test]
    fn failures_before_queueing_never_claim_an_unknown_submit_outcome() {
        let local = classify_presubmit_failure(&anyhow::anyhow!("missing active signer"));
        assert!(matches!(local, MessageAuthoringFailure::Refused { .. }));
        assert_eq!(local.recovery(), MessageAuthoringRecovery::FailClosed);
        let transport = classify_submit_failure(&anyhow::anyhow!("connection reset after submit"));
        assert!(matches!(
            transport,
            MessageAuthoringFailure::SubmissionOutcomeUnknown { .. }
        ));
        assert_eq!(
            transport.recovery(),
            MessageAuthoringRecovery::ReplayExactSubmission
        );
    }

    #[tokio::test]
    async fn unknown_submit_result_replays_the_once_signed_frozen_bytes() {
        let intent: EventIntent = serde_json::from_value(serde_json::json!({
            "kind": "ak.message.create",
            "scope_ref": {"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
            "actor_id": arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
                "ak:did_core:web:alice.example", crate::test_support::SERVER_STATION_ID)),
            "created_at":"2026-05-19T00:00:00.000Z",
            "payload":{"strand_id":"ak:strand:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h",
                "track_name":"discussion","content":{"kind":"ak.content.text","body":"hello"}}
        })).unwrap();
        let mut event = intent
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap();
        let signer = crate::event_signer::build_ed25519_device_signer(
            [73; 32],
            "did:web:alice.example",
            "ak:device:01904100-0000-7000-8000-000000000001",
        );
        let mut signs = 0;
        sign_finalized_event(&mut event, |unsigned| {
            signs += 1;
            signer
                .sign_sdk_event_with_context(
                    unsigned,
                    crate::event_signer::ProducerProofContext::new(),
                )
                .map_err(anyhow::Error::from)
        })
        .unwrap();
        let frozen = event_submission(&event).unwrap();
        let bytes = arkret_sdk::canonical::canonical_json_bytes(&frozen.request).unwrap();
        let mut calls = 0;
        let result = retry_frozen_message(frozen, |submission| {
            calls += 1;
            assert_eq!(
                arkret_sdk::canonical::canonical_json_bytes(&submission.request).unwrap(),
                bytes
            );
            let answer = if calls == 1 {
                Err(MessageAuthoringFailure::SubmissionOutcomeUnknown {
                    detail: "response lost".to_owned(),
                })
            } else {
                Ok(EventSubmissionProgress::queued(
                    submission.event_id.to_string(),
                ))
            };
            std::future::ready(answer)
        })
        .await
        .unwrap();
        assert_eq!(signs, 1);
        assert_eq!(calls, 2);
        assert_eq!(result.status, garth::SendQueueStatus::Queued);
        assert!(result.commit.is_none());
    }

    #[test]
    fn mls_send_gate_refusals_never_replay_the_frozen_submission() {
        use arkret_sdk::error_codes::{ErrorCode, ReasonCode};
        let mismatch = problem_failure(arkret_sdk::Problem::from_code(
            ErrorCode::EPOCH_MISMATCH,
            "stale",
        ));
        assert_eq!(
            mismatch.recovery(),
            MessageAuthoringRecovery::RefreshGroupAndReEncrypt
        );
        assert!(!message_attempt_may_retry(&mismatch));

        let pending = problem_failure(
            arkret_sdk::Problem::from_code(ErrorCode::FAILED_PRECONDITION, "uncovered")
                .with_extension(
                    "reason_code",
                    serde_json::Value::String(ReasonCode::EPOCH_UPDATE_REQUIRED.to_owned()),
                ),
        );
        assert_eq!(
            pending.recovery(),
            MessageAuthoringRecovery::WaitForEpochCommit
        );
        assert!(!message_attempt_may_retry(&pending));

        let rejected = garth::classify_authority_rejection(ReasonCode::EPOCH_UPDATE_REQUIRED);
        assert_eq!(
            rejected.recovery(),
            MessageAuthoringRecovery::WaitForEpochCommit
        );
        assert!(!message_attempt_may_retry(&rejected));
    }

    #[test]
    fn inactive_mls_scope_never_retries_but_current_read_fault_replays_exactly() {
        use arkret_sdk::error_codes::ErrorCode;

        let inactive = problem_failure(arkret_sdk::Problem::from_code(
            ErrorCode::FAILED_PRECONDITION,
            "scope has no accepted MLS group",
        ));
        assert_eq!(inactive.recovery(), MessageAuthoringRecovery::FailClosed);
        assert!(!message_attempt_may_retry(&inactive));

        let unavailable = problem_failure(arkret_sdk::Problem::from_code(
            ErrorCode::TEMPORARILY_UNAVAILABLE,
            "current MLS group is temporarily unavailable",
        ));
        assert_eq!(
            unavailable.recovery(),
            MessageAuthoringRecovery::RetrySameRequest
        );
        assert!(message_attempt_may_retry(&unavailable));
    }
}
