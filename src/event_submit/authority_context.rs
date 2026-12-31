use super::*;

impl EventSubmitter {
    async fn configuration_row(
        &self,
        realm_id: &str,
        selector: arkret_wire::CurrentSelector,
    ) -> anyhow::Result<Option<(arkret_wire::StreamCommitId, serde_json::Value)>> {
        self.ensure_realm_detail_current(realm_id).await?;
        let account = self.authority()?;
        let state = self
            .state_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing verified account state"))?;
        state.read(|store| {
            anyhow::ensure!(
                store.active_authority().as_ref() == Some(account)
                    && !store.current_reset_required()
                    && store.current_product_view_ready(realm_id),
                "Realm configuration cut unavailable"
            );
            let entries = store
                .realm_current_view_entries(realm_id)
                .ok_or_else(|| anyhow::anyhow!("missing Realm current"))?;
            let mut rows = entries.into_iter().filter_map(|entry| match entry {
                arkret_wire::CurrentState::Value {
                    selector: found,
                    revision,
                    value,
                } if found == selector => Some((revision.commit_id, value)),
                _ => None,
            });
            let row = rows.next();
            anyhow::ensure!(rows.next().is_none(), "duplicate Realm configuration");
            Ok(row)
        })
    }

    pub(crate) async fn current_settings(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload>
    {
        let (id, value) = self
            .configuration_row(realm_id, arkret_wire::CurrentSelector::RealmSettings)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing Realm settings"))?;
        Ok(
            arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload {
                expected_commit_id: Some(id),
                settings: serde_json::from_value(value)?,
            },
        )
    }

    pub(crate) async fn current_lifecycle(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<arkret_models_kernel::governance::realm_lifecycle::RealmLifecycleSetPayload>
    {
        let row = self
            .configuration_row(realm_id, arkret_wire::CurrentSelector::RealmLifecycle)
            .await?;
        let (expected_commit_id, archived, frozen) = match row {
            Some((id, value)) => (
                Some(id),
                serde_json::from_value(value["archived"].clone())?,
                serde_json::from_value(value["frozen"].clone())?,
            ),
            None => (None, false, false),
        };
        Ok(
            arkret_models_kernel::governance::realm_lifecycle::RealmLifecycleSetPayload {
                expected_commit_id,
                archived,
                frozen,
                reason: None,
            },
        )
    }

    fn realm_profile_row(
        entries: &[arkret_wire::CurrentState],
    ) -> anyhow::Result<Option<(arkret_wire::CurrentRevision, arkret_sdk::RealmProfile)>> {
        let mut rows = entries.iter().filter_map(|entry| match entry {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmProfile,
                revision,
                value,
            } => Some((revision, value)),
            _ => None,
        });
        let Some((revision, value)) = rows.next() else {
            return Ok(None);
        };
        anyhow::ensure!(rows.next().is_none(), "duplicate Realm profile");
        let profile = serde_json::from_value::<arkret_sdk::RealmProfile>(value.clone())?;
        anyhow::ensure!(profile.to_value()? == *value, "invalid Realm profile");
        Ok(Some((revision.clone(), profile)))
    }

    pub(crate) async fn current_profile_commit_id(
        &self,
        realm_id: &str,
        basis: Option<&(arkret_wire::CurrentRevision, arkret_sdk::RealmProfile)>,
    ) -> anyhow::Result<Option<arkret_wire::StreamCommitId>> {
        self.ensure_realm_detail_current(realm_id).await?;
        let account = self.authority()?;
        let state = self
            .state_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing verified account state"))?;
        let check_index = || {
            state.read(|store| {
                anyhow::ensure!(
                    store.active_authority().as_ref() == Some(account)
                        && !store.current_reset_required()
                        && !store.realm_projection_is_invalid(realm_id)
                        && store.current_product_view_ready(realm_id),
                    "Realm profile cut unavailable"
                );
                let entries = store
                    .realm_current_view_entries(realm_id)
                    .ok_or_else(|| anyhow::anyhow!("missing Realm current"))?;
                let current = Self::realm_profile_row(&entries)?;
                if current.is_some() && current.as_ref() == basis {
                    return Ok(true);
                }
                match (current, basis) {
                    (None, None) => anyhow::ensure!(
                        store.current_product_cut_generation(realm_id).is_some(),
                        "Incomplete Realm profile cut"
                    ),
                    (None, Some(_)) => (),
                    (Some((local, _)), Some((saved, _)))
                        if local.stream_position < saved.stream_position =>
                    {
                        ()
                    }
                    _ => anyhow::bail!("Realm profile changed. Reopen Profile before saving."),
                }
                Ok(false)
            })
        };
        if !check_index()? {
            // A persisted receipt can lead the restored Account index. Confirm
            // the exact profile and revision against a session-bound snapshot.
            // Absence also requires confirmation, never a failed read.
            let stream = arkret_sdk::StreamRef::Realm {
                realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
            };
            let cut = crate::transport::own_station_results::read_verified_snapshot_cut(
                &self.http, &stream,
            )
            .await?;
            anyhow::ensure!(
                Self::realm_profile_row(&cut.snapshot().current_state_entries)?.as_ref() == basis,
                "Realm profile changed. Reopen Profile before saving."
            );
            check_index()?;
        }
        Ok(basis.map(|(revision, _)| revision.commit_id.clone()))
    }

    pub(crate) async fn current_space_commit_id(
        &self,
        realm_id: &str,
        space_id: &str,
    ) -> anyhow::Result<arkret_wire::StreamCommitId> {
        let target_space = arkret_sdk::SpaceId::new(space_id.to_owned())?;
        if let Ok(Some((id, _))) = self
            .configuration_row(
                realm_id,
                arkret_wire::CurrentSelector::Space {
                    space_id: target_space.clone(),
                },
            )
            .await
        {
            return Ok(id);
        }
        let stream_ref = arkret_sdk::StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
        };
        let head = self.http.realm_state_snapshot_head(&stream_ref).await?;
        let snapshot = self
            .http
            .realm_state_snapshot_by_ref(&stream_ref, &head.snapshot_id)
            .await?;
        snapshot
            .current_state_entries
            .iter()
            .find_map(|row| match row {
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Space { space_id },
                    revision,
                    ..
                } if space_id == &target_space => Some(revision.commit_id.clone()),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("Space current revision is unavailable for {space_id}"))
    }

    pub(crate) async fn current_strand_commit_id(
        &self,
        realm_id: &str,
        strand_id: &str,
    ) -> anyhow::Result<arkret_wire::StreamCommitId> {
        let target_strand = arkret_sdk::StrandId::new(strand_id.to_owned())?;
        if let Ok(Some((id, _))) = self
            .configuration_row(
                realm_id,
                arkret_wire::CurrentSelector::Strand {
                    strand_id: target_strand.clone(),
                },
            )
            .await
        {
            return Ok(id);
        }
        let stream_ref = arkret_sdk::StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
        };
        let head = self.http.realm_state_snapshot_head(&stream_ref).await?;
        let snapshot = self
            .http
            .realm_state_snapshot_by_ref(&stream_ref, &head.snapshot_id)
            .await?;
        snapshot
            .current_state_entries
            .iter()
            .find_map(|row| match row {
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Strand { strand_id },
                    revision,
                    ..
                } if strand_id == &target_strand => Some(revision.commit_id.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                anyhow::anyhow!("Strand current revision is unavailable for {strand_id}")
            })
    }

    pub(crate) async fn current_message_revision_commit_id(
        &self,
        realm_id: &str,
        message_id: &arkret_sdk::MessageId,
    ) -> anyhow::Result<arkret_wire::StreamCommitId> {
        if let Ok(Some((id, _))) = self
            .configuration_row(
                realm_id,
                arkret_wire::CurrentSelector::MessageRevision {
                    message_id: message_id.clone(),
                },
            )
            .await
        {
            return Ok(id);
        }
        let stream_ref = arkret_sdk::StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
        };
        if let Ok(head) = self.http.realm_state_snapshot_head(&stream_ref).await
            && let Ok(snapshot) = self
                .http
                .realm_state_snapshot_by_ref(&stream_ref, &head.snapshot_id)
                .await
            && let Some(commit_id) = snapshot
                .current_state_entries
                .iter()
                .find_map(|row| match row {
                    arkret_wire::CurrentState::Value {
                        selector:
                            arkret_wire::CurrentSelector::MessageRevision { message_id: found },
                        revision,
                        ..
                    } if found == message_id => Some(revision.commit_id.clone()),
                    _ => None,
                })
        {
            return Ok(commit_id);
        }
        let scan = self
            .http
            .scan_commit_stream_to_head(stream_ref, None, 100)
            .await?;
        scan.committed_events
            .iter()
            .rev()
            .find_map(|row| {
                let event = row.reducer_input()?;
                let matches_message = match event.kind {
                    arkret_sdk::EventKind::MessageCreate => {
                        arkret_sdk::MessageId::from_event_id(&event.event_id) == *message_id
                    }
                    arkret_sdk::EventKind::MessageRevise => {
                        event
                            .payload
                            .get("message_id")
                            .and_then(serde_json::Value::as_str)
                            == Some(message_id.as_str())
                    }
                    _ => false,
                };
                matches_message.then(|| row.commit().commit_id.clone())
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Message revision current commit is unavailable for {}",
                    message_id.as_str()
                )
            })
    }

    pub fn new(http: arkret_sdk::http_client::Client) -> Self {
        Self {
            http,
            authority: crate::secure_key_store::active_device_seed_scope()
                .map(|scope| scope.authority),
            state_store: None,
            session_ttl: None,
        }
    }

    pub(crate) fn with_state_store(
        mut self,
        state_store: crate::runtime::input::StateStoreHandle,
    ) -> Self {
        self.state_store = Some(state_store);
        self
    }

    pub(crate) fn with_authority(mut self, authority: arkret_sdk::AccountId) -> Self {
        self.authority = Some(authority);
        self
    }

    pub(crate) fn authority(&self) -> anyhow::Result<&arkret_sdk::AccountId> {
        self.authority.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "durable Event submission requires an active AccountId captured when the submitter was created"
            )
        })
    }

    /// The shared SDK http-client backing this submitter.
    pub(crate) fn http(&self) -> &arkret_sdk::http_client::Client {
        &self.http
    }

    pub(super) async fn exact_current_state(
        &self,
        request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
    ) -> anyhow::Result<arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody>
    {
        let authority = self.authority()?.clone();
        let state_store = self.state_store.as_ref().ok_or_else(|| {
            anyhow::anyhow!("exact current read requires the active account state store")
        })?;
        let location = state_store.read(|store| store.current_index_location());
        let index = crate::state::CurrentIndex::open_committed(&authority, location, || {
            state_store.read(|store| {
                anyhow::ensure!(
                    store.active_authority().as_ref() == Some(&authority),
                    "exact current read account changed before authorization"
                );
                anyhow::ensure!(
                    !store.current_reset_required(),
                    "exact current read requires a fresh account current baseline"
                );
                Ok(store.current_generation())
            })
        })
        .await?;
        let progress = index
            .read_progress(request.stream_ref.require_realm_id()?.as_str())
            .await?;
        let governance_generation =
            progress.exact_current_governance_generation(request.stream_ref.require_realm_id()?)?;
        self.http
            .exact_current_state(request, governance_generation)
            .await
            .map_err(anyhow::Error::from)
    }

    pub(crate) async fn read_relation_current(
        &self,
        realm_id: arkret_sdk::RealmId,
        primary_conflict_domain: arkret_sdk::RelationPrimaryConflictDomain,
    ) -> anyhow::Result<VerifiedRelationCurrent> {
        use arkret_models_applet::exact_current_state::{
            ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
            ExactCurrentStateSelector, RelationExactCurrentSelector,
        };

        let selector = RelationExactCurrentSelector::new(primary_conflict_domain.clone())?;
        let request = ExactCurrentStateReadRequestBody {
            stream_ref: arkret_sdk::StreamRef::Realm { realm_id },
            selector: ExactCurrentStateSelector::Relation(selector),
        };
        match self.exact_current_state(&request).await? {
            ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. }
            | ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => {
                anyhow::bail!("unexpected non-Relation exact current outcome")
            }
            ExactCurrentStateReadResponseBody::NeverWritten { .. } => Ok(VerifiedRelationCurrent {
                primary_conflict_domain,
                revision: None,
                value: None,
            }),
            ExactCurrentStateReadResponseBody::Present {
                current_state: ExactCurrentState::Relation(entry),
                ..
            } => Ok(VerifiedRelationCurrent {
                primary_conflict_domain,
                revision: Some(entry.revision.clone()),
                value: Some(entry.relation(request.stream_ref.require_realm_id()?)?),
            }),
            ExactCurrentStateReadResponseBody::Present { .. } => {
                anyhow::bail!("exact Relation current read returned another result family")
            }
        }
    }

    pub(crate) async fn read_moderation_current(
        &self,
        realm_id: arkret_sdk::RealmId,
        target_ref: &str,
    ) -> anyhow::Result<VerifiedModerationCurrent> {
        use arkret_models_applet::exact_current_state::{
            ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
            ExactCurrentStateSelector, ExactModerationTargetRef,
            ModerationStateExactCurrentSelector, ModerationStateExactCurrentSelectorKind,
        };

        let target_ref = ExactModerationTargetRef::new(target_ref.to_owned())?;
        let request = ExactCurrentStateReadRequestBody {
            stream_ref: arkret_sdk::StreamRef::Realm { realm_id },
            selector: ExactCurrentStateSelector::ModerationState(
                ModerationStateExactCurrentSelector {
                    kind: ModerationStateExactCurrentSelectorKind::ModerationState,
                    target_ref: target_ref.clone(),
                },
            ),
        };
        match self.exact_current_state(&request).await? {
            ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. }
            | ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => {
                anyhow::bail!("unexpected non-Moderation exact current outcome")
            }
            ExactCurrentStateReadResponseBody::Present {
                current_state: ExactCurrentState::ModerationState(entry),
                ..
            } => Ok(VerifiedModerationCurrent {
                target_ref,
                revision: entry.revision,
                active_decisions: entry.value.active_decisions,
            }),
            ExactCurrentStateReadResponseBody::Present { .. } => {
                anyhow::bail!("exact moderation current read returned another result family")
            }
            ExactCurrentStateReadResponseBody::NeverWritten { .. } => anyhow::bail!(
                "governing Station returned never_written for moderation current; that branch is Relation-only"
            ),
        }
    }

    pub(super) async fn authority_client(&self) -> anyhow::Result<InksonAuthorityClient> {
        let transport = crate::transport::own_station_results::client_for_http(&self.http).await?;
        #[cfg(all(not(target_arch = "wasm32"), feature = "spec-conformance"))]
        let transport = conformance_transport::ObservedTransport(transport);
        Ok(garth::AuthorityClient::new(transport))
    }

    pub(crate) fn verify_publication<T: arkret_sdk::PublicationRequest>(
        &self,
        request: T,
    ) -> anyhow::Result<arkret_sdk::VerifiedSubmission<T>> {
        let actor = arkret_sdk::ActorId::account(self.authority()?.clone());
        let signer = crate::event_signer::active_signer()
            .context("outbound producer signing context is unavailable")?;
        let context = signer.publication_context(&actor)?;
        Ok(arkret_sdk::VerifiedSubmission::verify(request, |_| {
            Ok(context.clone())
        })?)
    }

    pub(super) async fn verify_queued_publication(
        &self,
        request: arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    ) -> anyhow::Result<
        arkret_sdk::VerifiedSubmission<
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        >,
    > {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        if let SelfAuthoritySubmitRequestBody::Event(submission) = &request
            && submission.event.kind == arkret_sdk::EventKind::RealmGhostCreate
        {
            let account = self.authority()?;
            let approvals = submission
                .approval_signatures
                .as_ref()
                .context("Missing Ghost approvals")?;
            anyhow::ensure!(approvals.iter().any(|signature|
                matches!(signature.input.approval_context,arkret_sdk::ApprovalContext::Management{management_operation:arkret_sdk::ManagementOperation::MapGhost,..})
                && arkret_sdk::project_did_to_core_id(&signature.input.approver_did).ok().as_ref()==Some(&account.principal_id)
                && matches!(&signature.input.approval_target,arkret_sdk::ApprovalTarget::Event{event_id} if *event_id==submission.event.event_id)
            ),"Current Account did not approve this Ghost original");
            let context =
                crate::transport::ghost_producer::ghost_producer(self.http(), &submission.event)
                    .await?;
            return Ok(arkret_sdk::VerifiedSubmission::verify(request, |_| {
                Ok(context.clone())
            })?);
        }
        self.verify_publication(request)
    }

    pub(super) fn outbound(&self, lane: OutboundLane) -> anyhow::Result<InksonOutboundEngine> {
        Ok(OutboundEngine::new(
            InksonOutboundStore::open(self.authority()?, lane)?,
            InksonHostClock,
        ))
    }

    pub(crate) async fn service_did(&self) -> anyhow::Result<String> {
        Ok(
            crate::station_connection::accepted_description(self.http.base_url().as_str())
                .await?
                .service_resolution
                .did
                .to_string(),
        )
    }

    /// Current server metadata.
    pub async fn service_describe(&self) -> anyhow::Result<arkret_sdk::ServiceDescribe> {
        let description = self
            .http
            .describe_for_role(arkret_sdk::ServiceKind::Station)
            .await
            .map_err(|error| anyhow::anyhow!("server describe: {error}"))?;
        if self
            .authority
            .as_ref()
            .is_some_and(|account| account.station_id == description.service_id)
        {
            crate::station_connection::STATION_HISTORY
                .observe(&description.service_id, &description.service_resolution)?;
        }
        Ok(description)
    }

    pub(super) async fn ensure_realm_detail_current(&self, realm_id: &str) -> anyhow::Result<()> {
        // A fresh Realm selection or Account invalidation can temporarily
        // remove the verified current view. Keep the authoring gate closed
        // while the account subscription replaces that bounded baseline, then
        // submit the original intent without asking the user to retry it.
        let mut wait = super::await_application_current::CurrentWait::new();
        loop {
            let invalidated_without_projection = self
                .state_store
                .as_ref()
                .is_some_and(|store| store.read(|store| store.realm_detail_invalidated(realm_id)));
            if !invalidated_without_projection {
                return Ok(());
            }
            if !wait.changed().await {
                break;
            }
        }
        Err(anyhow::Error::new(arkret_sdk::Error::Http(
            "Realm current state is refreshing after an account invalidation".to_owned(),
        )))
    }

    // ---------------------------------------------------------------- reads

    /// Scan one independent commit stream.
    ///
    /// There is deliberately no Realm-wide cursor: the Realm and each personal Sidecar have their
    /// own stream, and the caller drives the tail of each one it is entitled to read.
    pub async fn scan_stream(
        &self,
        stream_ref: &arkret_wire::StreamRef,
        after_position: Option<u64>,
        limit: u16,
    ) -> anyhow::Result<BackfillView> {
        scan_stream_with(&self.http, stream_ref, after_position, limit).await
    }

    /// One page of the Realm's own commit stream, from its start.
    ///
    /// This is the Realm stream, not a Realm-wide ordering: personal Sidecar
    /// streams are scanned separately through [`Self::scan_stream`].
    pub async fn backfill(&self, realm_id: &str) -> anyhow::Result<BackfillView> {
        let stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
        };
        self.scan_stream(&stream_ref, None, STREAM_SCAN_PAGE).await
    }

    /// The `ak.mls.genesis` that activated encryption for the Realm scope.
    pub(crate) async fn find_mls_genesis_event_id(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<Option<arkret_sdk::EventId>> {
        let realm = arkret_sdk::RealmId::new(realm_id)?;
        let request = garth::mls::creator::group_request(realm);
        Ok(
            garth::mls::creator::current_group(self.exact_current_state(&request).await?)?
                .map(|entry| entry.value.genesis_event_ref),
        )
    }

    /// Read the immutable founding Event from position zero of the Realm's own
    /// stream.
    pub(super) async fn realm_create_authority(
        &self,
        realm_id: &str,
    ) -> anyhow::Result<Option<RealmCreateAuthority>> {
        if let Some(cached) = realm_create_authority_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(realm_id)
        {
            return Ok(Some(cached.clone()));
        }
        // Read the disclosed immutable original at its Realm-derived Event
        // identity; limited history is never treated as a founding prefix.
        let realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
        let genesis =
            crate::transport::own_station_results::accepted_genesis(&self.http, &realm).await?;
        let resolved =
            realm_create_authority_from_events(std::slice::from_ref(&genesis.event), realm_id);
        if let Some(authority) = &resolved {
            realm_create_authority_cache()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(realm_id.to_owned(), authority.clone());
        }
        // A temporarily unavailable founding Event is not cached.
        Ok(resolved)
    }

    /// Only an ordinary Realm can activate MLS independently after creation.
    pub(crate) async fn may_activate_realm_mls(
        &self,
        realm_id: &str,
        authority: &arkret_sdk::AccountId,
    ) -> anyhow::Result<bool> {
        let actor = arkret_sdk::ActorId::account(authority.clone());
        let founding = self
            .realm_create_authority(realm_id)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("committed Realm founding authority is not available")
            })?;
        Ok(match founding {
            RealmCreateAuthority::Root { controller } => controller == actor,
            RealmCreateAuthority::DirectConversation { .. } => false,
        })
    }

    // ------------------------------------------------------------ authoring

    /// The digest suite an Event authored into this scope must use.
    ///
    /// A Realm id is derived from its genesis Event id, whose token header
    /// carries the suite, so the value is a local fact about the scope rather
    /// than something negotiated with a Station. A Realm genesis itself is the
    /// SHA-256 bootstrap identity.
    pub(super) fn digest_suite_for_intent(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<arkret_sdk::DigestSuite> {
        if matches!(intent.scope_ref(), arkret_sdk::ScopeRef::RealmGenesis) {
            return Ok(arkret_sdk::DigestSuite::Sha256);
        }
        let realm_id = intent.realm_id_opt().ok_or_else(|| {
            anyhow::anyhow!(
                "{} carries no Realm scope to take its digest suite from",
                intent.kind().as_str()
            )
        })?;
        Ok(realm_id.digest_suite_code().digest_suite())
    }

    pub(crate) async fn event_proof_context(
        &self,
        digest_suite: arkret_sdk::DigestSuite,
    ) -> anyhow::Result<crate::event_signer::ProducerProofContext> {
        self.device_proof_context(digest_suite, false).await
    }

    pub(crate) async fn mls_device_authorization(
        &self,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        pinned: Option<&arkret_sdk::EventId>,
    ) -> anyhow::Result<arkret_sdk::EventId> {
        anyhow::ensure!(self.authority()? == authority, "MLS account changed");
        crate::runtime::boxed_future_from(|| {
            self.device_proof_context(arkret_sdk::DigestSuite::Sha256, true)
        })
        .await?;
        anyhow::ensure!(
            crate::secure_key_store::active_device_seed_scope()
                .is_some_and(|scope| &scope.authority == authority && &scope.device_id == device),
            "MLS device differs from the active authoring scope"
        );
        let authorization = crate::identity::device_directory::cached_device_authorize_event_id(
            &authority.to_string(),
            device.as_str(),
        )
        .ok_or_else(|| anyhow::anyhow!("verified MLS device authorization is unavailable"))?;
        anyhow::ensure!(
            pinned.is_none_or(|expected| expected == &authorization),
            "MLS device authorization differs from the immutable creator pin"
        );
        Ok(authorization)
    }

    async fn device_proof_context(
        &self,
        digest_suite: arkret_sdk::DigestSuite,
        require_mls_authorization: bool,
    ) -> anyhow::Result<crate::event_signer::ProducerProofContext> {
        // Device-list refresh fences the retained cache before its async
        // query completes. Resolve this exact author's current evidence here
        // instead of turning that transient gap into a failed user action.
        let authority = self.authority()?;
        let signer = crate::event_signer::active_signer()
            .ok_or_else(|| anyhow::anyhow!("active device signer is unavailable"))?;
        let device = arkret_sdk::DeviceId::new(
            signer
                .device_id()
                .ok_or_else(|| anyhow::anyhow!("active signer has no device id"))?
                .to_owned(),
        )?;
        let session_epoch = crate::identity::device_directory::session_cache_epoch();
        for _ in 0..3 {
            self.ensure_device_authoring_fence(authority, &device, &signer, session_epoch)?;
            // Offline Event authoring may outlive a directory observation. MLS
            // creation also needs the exact authorization used for the leaf.
            if let Ok(context) =
                crate::event_signer::cached_active_event_proof_context(digest_suite)
                && (!require_mls_authorization
                    || crate::identity::device_directory::cached_device_authorize_event_id(
                        &authority.to_string(),
                        device.as_str(),
                    )
                    .is_some())
            {
                return Ok(context);
            }
            let epoch = crate::identity::device_directory::cache_epoch();
            let persisted =
                crate::identity::device_directory::authenticated_device_authoring_authority(
                    &self.http,
                    authority,
                    &device,
                    signer.as_ref(),
                )
                .await?;
            self.ensure_device_authoring_fence(authority, &device, &signer, session_epoch)?;
            // A notification invalidated this read, even if its reply was a
            // negative projection. Re-query in the same session; never install
            // that reply under the new directory epoch.
            if crate::identity::device_directory::cache_epoch() != epoch {
                continue;
            }
            let persisted = persisted.ok_or_else(|| {
                anyhow::anyhow!("active device has no matching verified authoring authority")
            })?;
            if !crate::identity::device_directory::restore_persisted_device_authoring_authority(
                epoch, authority, &device, &persisted,
            ) {
                self.ensure_device_authoring_fence(authority, &device, &signer, session_epoch)?;
                if crate::identity::device_directory::cache_epoch() != epoch {
                    continue;
                }
                anyhow::bail!("device authoring authority was superseded or revoked");
            }
            if let Some(store) = self.state_store.as_ref() {
                store.write(|state| state.set_device_authoring_authority(Some(persisted)));
            }
            return crate::event_signer::cached_active_event_proof_context(digest_suite)
                .map_err(|error| anyhow::anyhow!("{error}"));
        }
        anyhow::bail!("device authoring refresh did not settle in the current session")
    }
}

#[cfg(test)]
#[test]
fn realm_profile_basis_distinguishes_absence_from_invalid_or_duplicate_rows() {
    let revision = arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([7; 32]),
        stream_position: 7,
    };
    let profile = arkret_sdk::RealmProfile::new("Current").unwrap();
    let row = |value| arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::RealmProfile,
        revision: revision.clone(),
        value,
    };
    let current = row(profile.to_value().unwrap());
    assert_eq!(EventSubmitter::realm_profile_row(&[]).unwrap(), None);
    assert!(EventSubmitter::realm_profile_row(&[row(serde_json::json!({}))]).is_err());
    assert!(EventSubmitter::realm_profile_row(&[current.clone(), current.clone()]).is_err());
    assert_eq!(
        EventSubmitter::realm_profile_row(&[current]).unwrap(),
        Some((revision, profile))
    );
}
