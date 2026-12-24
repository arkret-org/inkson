use super::*;

impl EventSubmitter {
    pub(super) fn ensure_device_authoring_fence(
        &self,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        signer: &std::sync::Arc<crate::event_signer::InksonEventSigner>,
        session_epoch: u64,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            crate::identity::device_directory::session_cache_epoch() == session_epoch
                && crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
                    &scope.authority == authority && &scope.device_id == device
                })
                && crate::event_signer::active_signer()
                    .is_some_and(|active| std::sync::Arc::ptr_eq(&active, signer)),
            "device authoring refresh crossed its session or authority fence"
        );
        if let Some(store) = self.state_store.as_ref() {
            anyhow::ensure!(
                store
                    .read(crate::state::LocalStateStore::active_authority)
                    .as_ref()
                    == Some(authority),
                "device authoring refresh crossed its account fence"
            );
        }
        Ok(())
    }

    pub(super) async fn verify_actor_authority(&self, intent: &EventIntent) -> anyhow::Result<()> {
        // The captured authority is the exact AccountId this submitter was
        // created for. Reject an account actor that substitutes another hosted
        // account while retaining the authenticated principal.
        if let (Some(authority), Some(actor_account)) =
            (self.authority.as_ref(), intent.actor_id().as_account_id())
            && actor_account.principal_id == authority.principal_id
            && actor_account.station_id != authority.station_id
        {
            anyhow::bail!(
                "Event actor names Station {} but the authenticated account is hosted at {}",
                actor_account.station_id,
                authority.station_id
            );
        }
        Ok(())
    }

    /// The single producer-authoring boundary.
    ///
    /// Everything the producer signs is complete on the [`EventIntent`] here;
    /// `event_id` is derived exactly once, at the end, from that finished
    /// content. Nothing before this point holds an Event identity, and nothing
    /// after it changes one: the signer only adds a proof.
    pub(super) async fn author_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<arkret_sdk::AuthoredEvent> {
        let intent = self.prepare_authoring_intent(intent).await?;
        self.author_prepared_intent(&intent).await
    }

    pub(super) async fn author_prepared_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<arkret_sdk::AuthoredEvent> {
        let digest_suite = self.digest_suite_for_intent(intent)?;
        let proof_context = self.event_proof_context(digest_suite).await?;
        let mut event = intent
            .clone()
            .author_with_digest_suite(digest_suite)
            .map_err(|error| anyhow::anyhow!("author Event: {error}"))?;
        self.sign_authored_event(intent, &mut event, proof_context)?;
        Ok(event)
    }

    pub(super) async fn prepare_authoring_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<EventIntent> {
        if let Some(realm_id) = intent.realm_id_opt() {
            self.ensure_realm_detail_current(realm_id.as_str()).await?;
        }
        self.verify_actor_authority(intent).await?;
        validate_capability_grant_payload(intent)?;
        self.direct_participant_authoring_intent(intent).await
    }

    /// Resolve producer-selected authority before content encryption. Final
    /// authoring revalidates the same reference instead of rebinding ciphertext.
    /// The caller separately pins the actual endpoint and session across I/O.
    pub(crate) async fn prepare_content_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<EventIntent> {
        let prepared = self.prepare_authoring_intent(intent).await?;
        prepared.pre_encryption_outer_event()?;
        Ok(prepared)
    }

    pub(super) async fn direct_participant_authoring_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<EventIntent> {
        if !matches!(
            intent.kind(),
            arkret_sdk::EventKind::MlsCommit
                | arkret_sdk::EventKind::MessageCreate
                | arkret_sdk::EventKind::StrandWatchSet
        ) {
            return Ok(intent.clone());
        }
        let Some(realm) = intent.realm_id_opt() else {
            return Ok(intent.clone());
        };
        let Some(store) = self.state_store.as_ref() else {
            return Ok(intent.clone());
        };
        if store.read(|state| state.realm_collaboration_role(realm.as_str()))
            != Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
        {
            return Ok(intent.clone());
        }
        if matches!(
            intent.kind(),
            arkret_sdk::EventKind::MessageCreate | arkret_sdk::EventKind::StrandWatchSet
        ) {
            let context = store
                .read(|state| {
                    if intent.kind() == &arkret_sdk::EventKind::StrandWatchSet {
                        state.direct_structure_context(realm.as_str(), intent.actor_id())
                    } else {
                        state.direct_message_context(realm.as_str(), intent.actor_id())
                    }
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("Direct message current authority is unavailable")
                })?;
            return crate::mls::direct_binding::participant_authoring_intent(
                intent,
                context.authority_source,
                &context.authority_event_ref,
            );
        }
        let peer = store
            .read(|state| state.direct_conversation_peer(realm.as_str()))
            .ok_or_else(|| anyhow::anyhow!("Direct MLS admission requires its exact peer"))?;
        let genesis =
            crate::transport::own_station_results::accepted_genesis(&self.http, realm).await?;
        let outcome = self
            .http
            .direct_conversation_resolve(
                &arkret_sdk::direct_conversation::DirectConversationResolveRequestBody { peer },
            )
            .await?;
        crate::mls::direct_binding::mls_authoring_intent(intent, &genesis.event, &outcome)
    }

    pub(super) fn sign_authored_event(
        &self,
        intent: &EventIntent,
        event: &mut arkret_sdk::AuthoredEvent,
        proof_context: crate::event_signer::ProducerProofContext,
    ) -> anyhow::Result<()> {
        if let Some(realm_id) = intent.realm_id_opt()
            && self.state_store.as_ref().is_some_and(|store| {
                store.read(|state| state.realm_projection_is_invalid(realm_id.as_str()))
            })
        {
            anyhow::bail!(
                "invalid Realm projection requires verified current governance genesis and schema"
            );
        }
        if intent.realm_id_opt().is_some()
            && let Some(store) = &self.state_store
        {
            let stream = event.event().stream_ref()?;
            anyhow::ensure!(
                !store.read(|state| state.stream_frozen(&stream)),
                "verified stream fork, signing frozen"
            );
        }
        sign_finalized_event(event, |unsigned| {
            crate::event_signer::sign_sdk_event_with_active_context(unsigned, proof_context)
                .map_err(|error| anyhow::anyhow!("sign SDK Event: {error}"))
        })
    }

    /// Author and sign one write for a protocol endpoint that carries the
    /// Event in its own request body rather than going through the durable
    /// submit queue (`account.update_profile`,
    /// `recovery-policy.publish`).
    pub(crate) async fn author_for_direct_submission(
        &self,
        operation: &LocalOperation,
    ) -> anyhow::Result<arkret_sdk::AuthoredEvent> {
        self.author_intent(operation.intent()).await
    }

    /// Author an atomic unit of writes in dependency order.
    ///
    /// A unit's later members name earlier members by their FINAL `event_id` —
    /// a Realm genesis follow-up is scoped to the Realm the create Event
    /// derives — so the unit arrives as a chain of steps rather than a
    /// finished list. Step `n` receives everything steps `0..n` authored.
    pub(crate) async fn author_event_unit(
        &self,
        steps: Vec<EventUnitStep>,
    ) -> anyhow::Result<Vec<arkret_sdk::AuthoredEvent>> {
        let mut authored: Vec<arkret_sdk::AuthoredEvent> = Vec::with_capacity(steps.len());
        let mut chain = UnitAuthoringChain::default();
        for step in steps {
            for intent in step(&authored)? {
                chain.observe(&intent, authored.is_empty());
                self.verify_actor_authority(&intent).await?;
                validate_capability_grant_payload(&intent)?;
                // Every member of a genesis unit is authored under the
                // bootstrap identity suite: the Realm id it is scoped to does
                // not exist until the create Event derives it.
                let digest_suite = if chain.is_genesis_unit() {
                    arkret_sdk::DigestSuite::Sha256
                } else {
                    self.digest_suite_for_intent(&intent)?
                };
                let proof_context = self.event_proof_context(digest_suite).await?;
                let mut event = intent
                    .clone()
                    .author_with_digest_suite(digest_suite)
                    .map_err(|error| anyhow::anyhow!("author unit Event: {error}"))?;
                self.sign_authored_event(&intent, &mut event, proof_context)?;
                authored.push(event);
            }
        }
        validate_authored_unit_shape(&authored)?;
        Ok(authored)
    }

    /// Author an independent batch: every member stands alone, so no member
    /// names another.
    pub(crate) async fn author_independent_events(
        &self,
        intents: Vec<EventIntent>,
    ) -> anyhow::Result<Vec<arkret_sdk::AuthoredEvent>> {
        self.author_event_unit(vec![Box::new(move |_| Ok(intents))])
            .await
    }

    /// Wrap authored Events as the submissions an endpoint body carries.
    ///
    /// Several protocol endpoints (`account.device-pair`, `applet.revoke`)
    /// take producer submissions inside their own request body rather than
    /// through the authority submit rail.
    pub(crate) async fn prepare_initial_submissions(
        &self,
        events: &[arkret_sdk::AuthoredEvent],
    ) -> anyhow::Result<Vec<arkret_wire::EventAdmissionSubmission>> {
        let mut submissions = Vec::with_capacity(events.len());
        for event in events {
            validate_signed_sdk_event_for_submit(event.event(), event.digest_suite())?;
            submissions.push(arkret_wire::EventAdmissionSubmission {
                request_attestation: None,
                request_descriptor: None,
                recovery_policy_approval: None,
                device_revoke_approval: None,
                mls_group_state_material: None,
                mls_join_keypackage_grant: None,
                authority_locator_hints: None,
                event: event.event().clone(),
                approval_signatures: None,
                agent_runtime_key_claim: None,
            });
        }
        Ok(submissions)
    }

    /// The single submission used by an authority-authored human self-PCR
    /// aggregate operation (for example Agent provisioning).
    ///
    /// `accepted_create` is the verified durable bootstrap evidence for the
    /// PCR this Event belongs to; a PCR history scan is not an
    /// authority-discovery surface.
    pub(crate) fn prepare_authority_authored_self_principal_submission(
        &self,
        event: &arkret_sdk::AuthoredEvent,
        accepted_create: &arkret_sdk::Event,
    ) -> anyhow::Result<arkret_wire::EventAdmissionSubmission> {
        arkret_event_draft::bootstrap::validate_self_principal_pcr_create(accepted_create, true)
            .map_err(|error| anyhow::anyhow!("accepted self-principal PCR create: {error}"))?;
        anyhow::ensure!(
            event.require_realm_id()? == accepted_create.require_realm_id()?,
            "authority-authored self-principal Event is scoped to another Realm"
        );
        validate_signed_sdk_event_for_submit(event.event(), event.digest_suite())?;
        Ok(arkret_wire::EventAdmissionSubmission {
            request_attestation: None,
            request_descriptor: None,
            recovery_policy_approval: None,
            device_revoke_approval: None,
            mls_group_state_material: None,
            mls_join_keypackage_grant: None,
            authority_locator_hints: None,
            event: event.event().clone(),
            approval_signatures: None,
            agent_runtime_key_claim: None,
        })
    }

    // ------------------------------------------------------------ submitting

    /// The original issuer's withdrawal uses its exact Grant current, not a
    /// member-only Realm projection (owned-agent-authority §4). Construct only
    /// that validated operation here; ordinary writes keep their current gate.
    /// Account/device signing fences, Station CAS and durable retries still apply.
    pub(crate) async fn submit_owned_agent_withdrawal(
        &self,
        realm: &arkret_sdk::RealmId,
        current: &arkret_sdk::exact_current_state::CurrentCapabilityGrant,
        reason: Option<&str>,
    ) -> anyhow::Result<EventSubmissionProgress> {
        let authority = self.authority()?;
        anyhow::ensure!(
            current.value.owned_agent_issuer() == Some(authority),
            "Withdrawal must belong to this complete authenticated AccountId"
        );
        let operation = crate::operation::ak_ops::capability_revoke_from_owned_current(
            realm.as_str(),
            authority.principal_id.as_str(),
            current,
            reason,
        )?
        .build_sdk_event("inkson")?;
        let intent = operation.intent();
        anyhow::ensure!(
            intent.actor_id().as_account_id() == Some(authority),
            "Withdrawal author differs from the authenticated original issuer"
        );
        self.verify_actor_authority(intent).await?;
        let mut writer = OutboundWriter::acquire().await;
        let event = self.author_prepared_intent(intent).await?;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission: event_submission(&event)?,
                    local_operation_id: operation.local_operation_id().to_string(),
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        settled_outbound_result(&item)
    }

    pub(crate) async fn submit_device_revoke(
        &self,
        operation: &LocalOperation,
        gate: &arkret_sdk::http_client::Client,
        authorizing_device_id: arkret_wire::DeviceId,
        device_generation: u64,
    ) -> anyhow::Result<EventSubmissionProgress> {
        let intent = operation.intent();
        self.verify_actor_authority(intent).await?;
        let event = self.author_prepared_intent(intent).await?;
        let mut request = arkret_wire::EventAdmissionSubmission::new(event.event().clone());
        let target = arkret_wire::DeviceRevokeApprovalRequestBody {
            account_id: self.authority()?.clone(),
            authorizing_device_id,
            device_generation,
            revoke_event_id: request.event.event_id.clone(),
        };
        let approval = gate.issue_device_revoke_approval(&target).await?;
        anyhow::ensure!(
            self.authority()? == &target.account_id,
            "account changed during approval"
        );
        request.device_revoke_approval = Some(Box::new(approval));
        let submission =
            QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(request))?;
        let mut writer = OutboundWriter::acquire().await;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id: operation.local_operation_id().to_string(),
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        settled_outbound_result(&item)
    }

    /// Submit one user write.
    pub(crate) async fn submit_sdk_event(
        &self,
        operation: &LocalOperation,
    ) -> anyhow::Result<EventSubmissionProgress> {
        // The UI task and first-use key-backup publication both enter here.
        // Keep the full writer state out of their browser call frames.
        let result = crate::runtime::boxed_future_from(|| {
            self.submit_sdk_event_inner(operation, None, None)
        })
        .await;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        if let Err(error) = &result {
            tracing::warn!(kind = %operation.intent().kind().as_str(), error = %error,
                "ordinary Event submission failed");
        }
        result
    }

    pub(crate) async fn submit_call_founder(
        &self,
        leg: &LocalOperation,
        genesis: &LocalOperation,
        material: arkret_wire::MlsGroupStateMaterial,
    ) -> anyhow::Result<(arkret_wire::StreamCommitId, arkret_wire::EventId)> {
        use arkret_models_kernel::authority_commit::{
            CallFounderSubmission, CallFounderUnitKind, SelfAuthoritySubmitResponseBody,
        };
        let mut writer = OutboundWriter::acquire().await;
        let authored = self
            .author_independent_events(vec![leg.intent().clone(), genesis.intent().clone()])
            .await?;
        let mut events: [arkret_wire::EventAdmissionSubmission; 2] = self
            .prepare_initial_submissions(&authored)
            .await?
            .try_into()
            .map_err(|_| anyhow::anyhow!("Call founder requires two Events"))?;
        events[1].mls_group_state_material = Some(material);
        let submission = QueuedSubmission::call_founder(CallFounderSubmission {
            unit_kind: CallFounderUnitKind::CallFounderJoinAndMlsGenesis,
            events,
        })?;
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id: leg.local_operation_id().to_string(),
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        let garth::SubmissionState::UnitCommitted { outcome } = &item.submission.state else {
            anyhow::bail!("Call founder has no verified acceptance");
        };
        let SelfAuthoritySubmitResponseBody::CallFounder(result) = outcome.as_ref() else {
            anyhow::bail!("Call founder outcome differs from its request");
        };
        Ok((
            result.commits[0].commit_id.clone(),
            result.commits[1].event_ref.clone(),
        ))
    }

    pub(crate) async fn submit_runtime_authorization(
        &self,
        operation: &LocalOperation,
        claim: arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim,
    ) -> anyhow::Result<EventSubmissionProgress> {
        anyhow::ensure!(
            *operation.intent().kind() == arkret_sdk::EventKind::AgentKeyAuthorize
                && self.authority()? == &claim.controller_account_id,
            "Agent runtime claim requires its original controller"
        );
        self.submit_sdk_event_inner(operation, Some(claim), None)
            .await
    }

    pub(super) async fn ensure_encrypted_entry_recovery(&self) -> anyhow::Result<()> {
        let policy = crate::transport::key_backup::fetch_recovery_policy(&self.http).await?;
        anyhow::ensure!(
            crate::recovery_flow::active_recovery_policy(&policy).is_some(),
            "Configure account recovery before creating or joining an encrypted Realm"
        );
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        crate::mls::runtime::ensure_existing_account_mls_secret_durable(
            secure.as_ref(),
            self.authority()?,
        )
        .await
        .context(
            "Restore the account recovery secret before creating or joining an encrypted Realm",
        )?;
        Ok(())
    }

    pub(crate) async fn submit_join_event(
        &self,
        operation: &LocalOperation,
        mls_activated: bool,
        hints: Vec<arkret_wire::RealmJoinCandidate>,
    ) -> anyhow::Result<EventSubmissionProgress> {
        if mls_activated {
            self.ensure_encrypted_entry_recovery().await?;
        }
        self.submit_sdk_event_inner(operation, None, Some((mls_activated, hints)))
            .await
    }

    pub(super) async fn submit_sdk_event_inner(
        &self,
        operation: &LocalOperation,
        runtime_claim: Option<arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim>,
        join: Option<(bool, Vec<arkret_wire::RealmJoinCandidate>)>,
    ) -> anyhow::Result<EventSubmissionProgress> {
        let intent = operation.intent().clone();
        self.await_application_current(&intent).await?;
        let intent = crate::runtime::boxed_future_from(|| self.prepare_metadata(intent)).await?;
        self.ensure_application_send_gate(&intent).await?;
        self.refresh_direct_message_authority(&intent, None).await?;
        let local_operation_id = operation.local_operation_id().to_string();
        let mut writer = OutboundWriter::acquire().await;
        if intent.kind() == &arkret_sdk::EventKind::ConsentReplace {
            let replacement = intent.typed_payload::<arkret_sdk::event_spec::ConsentReplace>()?;
            ensure_consent_replacement_settled(self.authority()?, &replacement.peer).await?;
        }
        if intent.kind() == &arkret_sdk::EventKind::StrandWatchSet {
            let payload = intent.typed_payload::<arkret_sdk::event_spec::StrandWatchSet>()?;
            let request = crate::watch_observation::StrandWatchTarget {
                realm_id: intent
                    .realm_id_opt()
                    .ok_or_else(|| anyhow::anyhow!("watch write omits Realm"))?
                    .clone(),
                strand_id: payload.strand_id,
                watcher_actor_id: intent.actor_id().clone(),
            };
            ensure_strand_watch_settled(self.authority()?, &request).await?;
        }

        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        let trace = OutboundWriterTrace::acquired("submit_event");
        let event = self.author_intent(&intent).await?;
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        trace.stage("authored");
        tracing::debug!(
            local_operation_id = %local_operation_id,
            kind = %event.kind.as_str(),
            event_id = %event.event_id,
            "producer Event authored; enqueueing durable submission"
        );
        let submission = match runtime_claim {
            Some(claim) => QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
                    event.event().clone(),
                    claim,
                ),
            ))?,
            None => {
                if let Some((encrypted, hints)) = join {
                    let mut sub = arkret_wire::EventAdmissionSubmission::new(event.event().clone());
                    if !hints.is_empty() {
                        sub.authority_locator_hints = Some(hints);
                    }
                    if encrypted {
                        let grant = crate::mls::private_admission::membership_grant(
                            &self.http,
                            event.event(),
                        )
                        .await?
                        .context("Only a signed self-join may authorize a KeyPackage")?;
                        sub.mls_join_keypackage_grant = Some(Box::new(grant));
                    }
                    QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(sub))?
                } else {
                    event_submission(&event)?
                }
            }
        };
        let item = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id,
                    post_accept: PostAccept::None,
                    retry_scope: InteractiveRetryScope::Ordinary,
                },
            )
            .await?;
        let result = settled_outbound_result(&item)?;
        Ok(result)
    }
}
