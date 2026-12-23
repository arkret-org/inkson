use super::*;

impl Builder {
    pub(super) fn validate_mls_genesis(&self, payload: &MlsGenesisPayload) -> Result<()> {
        payload.validate()?;
        ensure!(
            payload.creator_leaf_authority.authorization_event_ref
                == self.source_authorization.event.event_id,
            "MLS creator authorization differs from the fixture device source"
        );
        let device: DeviceId = self.source_authorization.event.payload["device_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("fixture source device missing"))?
            .parse()?;
        ensure!(
            payload.creator_leaf_authority.endpoint == EndpointId::Device { device_id: device },
            "MLS creator endpoint differs from the fixture device"
        );
        let bytes = |reference: &BlobRef| -> Result<Vec<u8>> {
            let encoded = self
                .public_blobs
                .get(reference.as_str())
                .ok_or_else(|| anyhow::anyhow!("MLS public material missing"))?;
            let bytes = base64url_decode(encoded.as_str())?;
            ensure!(
                format!("ak:blob:{}", canonical::sha256_digest(&bytes)) == reference.as_str(),
                "MLS public material content address differs"
            );
            Ok(bytes)
        };
        let tracker = MlsPublicGroupTracker::from_external(
            &bytes(&payload.group_info_ref)?,
            &bytes(&payload.ratchet_tree_ref)?,
            payload.mls_group_id()?.as_str(),
            0,
        )?;
        ensure!(
            tracker.governance_binding()? == payload.governance_binding,
            "MLS public group governance binding differs from Genesis"
        );
        ensure!(
            tracker.ciphersuite_canonical_id()? == payload.cipher_suite.as_str(),
            "MLS public group suite differs from Genesis"
        );
        let leaves = tracker.leaves()?;
        ensure!(
            leaves.len() == 1
                && leaves[0].leaf_index == 0
                && leaves[0].actor_id == self.actor
                && leaves[0].signature_key
                    == payload.creator_leaf_authority.leaf_signature_key_base64url
                && leaves[0].signature_key == self.key.public_key_base64url,
            "MLS Genesis creator leaf differs from the authorized fixture actor/key"
        );
        Ok(())
    }

    pub(super) fn append(&mut self, mut authored: AuthoredEvent) -> Result<Event> {
        let accepted_at = authored.created_at;
        arkret_sdk::signatures::sign_event(
            &mut authored,
            &self.signer,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(accepted_at),
        )?;
        self.append_signed(authored.into_event())
    }

    pub(super) fn append_signed(&mut self, event: Event) -> Result<Event> {
        let accepted_at = event.created_at;
        let producer = if event.actor_id == self.actor {
            &*self
        } else {
            let recipient = self
                .invite_recipient
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("fixture Event belongs to another Account actor"))?;
            ensure!(
                matches!(
                    event.kind,
                    EventKind::InviteAccept | EventKind::InviteCancel | EventKind::StrandWatchSet
                ) && event.actor_id == recipient.actor,
                "fixture secondary producer must use its own directed Invite or watch cell"
            );
            recipient
        };
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        arkret_sdk::validate_event_payload(&event.kind, &serde_json::to_value(&event.payload)?)?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("fixture Event omits its producer proof"))?;
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            endpoint_bundle_id: producer
                .identity
                .endpoint_auth_bundle
                .endpoint_bundle_id
                .clone(),
            event_id: event.event_id.clone(),
            actor: event.actor_id.clone(),
            device_id: producer.source_authorization.event.payload["device_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("authorization device missing"))?
                .parse()?,
            verification_method: proof.verification_method.clone(),
            key: producer.key.clone(),
            accepted_at,
        };
        fact.validate_event_binding(&event, DigestSuite::Sha256)?;
        let predecessor = self.events.last().map(|view| view.commit.commit_id.clone());
        let genesis = self
            .events
            .first()
            .map(|view| view.event.event_id.clone())
            .unwrap_or_else(|| event.event_id.clone());
        let accepted = commit(
            &self.authority.verification_method,
            &self.authority.signing_key,
            &event,
            self.events.len() as u64,
            predecessor,
            genesis,
            Some(fact.digest()?),
        )?;
        let full = CommittedEventFullView {
            commit: accepted,
            event: event.clone(),
        };
        fact.validate_commit_binding(&full, DigestSuite::Sha256)?;
        arkret_signatures::verify_event_producer_proof(
            &event,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: producer.signer.verifying_key().to_bytes().to_vec(),
            },
            DigestSuite::Sha256,
        )?;
        self.project(&full)?;
        self.events.push(full);
        self.facts.push(fact);
        Ok(event)
    }

    pub(super) fn row<T: Serialize>(
        &mut self,
        full: &CommittedEventFullView,
        selector: CurrentSelector,
        value: T,
    ) -> Result<()> {
        self.rows.retain(
            |row| !matches!(row, CurrentState::Value { selector: old, .. } if old == &selector),
        );
        self.rows.push(CurrentState::Value {
            selector,
            revision: CurrentRevision {
                commit_id: full.commit.commit_id.clone(),
                stream_position: full.commit.stream_position,
            },
            value: serde_json::to_value(value)?,
        });
        Ok(())
    }

    pub(super) fn project(&mut self, full: &CommittedEventFullView) -> Result<()> {
        match full.event.kind {
            EventKind::RealmCreate => {
                let payload = full.event.typed_payload::<event_spec::RealmCreate>()?;
                self.row(full, CurrentSelector::RealmGenesis, payload.object)?;
                self.row(
                    full,
                    CurrentSelector::RealmAuthorityRoot,
                    arkret_wire::RealmAuthorityRootValue {
                        controller_actor_id: full.event.actor_id.clone(),
                        controller_epoch: 0,
                        authority_generation: 0,
                        authority_event_ref: full.event.event_id.clone(),
                    },
                )?;
            }
            EventKind::RealmProfile => self.row(
                full,
                CurrentSelector::RealmProfile,
                full.event.typed_payload::<event_spec::RealmProfile>()?,
            )?,
            EventKind::RealmPolicyBundle => self.row(
                full,
                CurrentSelector::RealmPolicyBundle,
                full.event
                    .typed_payload::<event_spec::RealmPolicyBundle>()?,
            )?,
            EventKind::RealmPlaintextVisibleServices => self.row(
                full,
                CurrentSelector::RealmPlaintextVisibleServices,
                full.event
                    .typed_payload::<event_spec::RealmPlaintextVisibleServices>()?,
            )?,
            EventKind::RealmJoinRule => {
                let payload = full.event.typed_payload::<event_spec::RealmJoinRule>()?;
                self.row(full, CurrentSelector::RealmJoinRule, payload.value)?;
            }
            EventKind::RealmHistoryAccess => {
                let payload = full
                    .event
                    .typed_payload::<event_spec::RealmHistoryAccess>()?;
                self.row(full, CurrentSelector::RealmHistoryAccess, payload.to)?;
            }
            EventKind::RealmDiscovery => {
                let payload = full.event.typed_payload::<event_spec::RealmDiscovery>()?;
                self.row(full, CurrentSelector::RealmDiscovery, payload.value)?;
            }
            EventKind::MemberState => {
                let payload = full.event.typed_payload::<event_spec::MemberState>()?;
                if let Some(binding) = &payload.agent_controller_binding {
                    let agent = self
                        .managed_agent
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("Agent membership source missing"))?;
                    ensure!(
                        payload.member_id == ActorId::account(agent.account_id.clone())
                            && binding.controller_account_id == self.identity.account_id
                            && binding.controller_terminal_event_ref.is_none()
                            && full.event.created_at
                                >= agent.runtime_authorization.commit.committed_at
                            && self.events.iter().any(|row| row.event.kind
                                == EventKind::MemberState
                                && row.event.event_id
                                    == binding.controller_membership_generation_ref
                                && row
                                    .event
                                    .as_member_state()
                                    .is_ok_and(|controller| controller.member_id == self.actor
                                        && controller.membership == MembershipPayloadState::Join)),
                        "Agent membership lacks its exact current controller and accepted managed source"
                    );
                }
                self.row(
                    full,
                    CurrentSelector::MemberState {
                        actor_id: payload.member_id,
                    },
                    arkret_wire::MemberStateValue {
                        membership: match payload.membership {
                            MembershipPayloadState::Join => arkret_wire::MembershipState::Join,
                            MembershipPayloadState::Knock => arkret_wire::MembershipState::Knock,
                            MembershipPayloadState::Leave => arkret_wire::MembershipState::Leave,
                            MembershipPayloadState::Ban => arkret_wire::MembershipState::Ban,
                        },
                    },
                )?;
            }
            EventKind::MlsGenesis => {
                let payload = full.event.typed_payload::<event_spec::MlsGenesis>()?;
                self.validate_mls_genesis(&payload)?;
                ensure!(
                    !self
                        .events
                        .iter()
                        .any(|row| row.event.kind == EventKind::MlsGenesis),
                    "fixture scope already has MLS Genesis"
                );
                self.row(
                    full,
                    CurrentSelector::MlsGroup {
                        scope_ref: payload.effective_scope().clone(),
                    },
                    arkret_wire::MlsGroupValue {
                        effective_scope: payload.effective_scope().clone(),
                        genesis_event_ref: full.event.event_id.clone(),
                        cipher_suite: payload.cipher_suite,
                        current_mls_commit_event_ref: full.event.event_id.clone(),
                        epoch: 0,
                        current_key_access_revision: 0,
                        covered_key_access_revision: 0,
                        public_tree_ref: payload.ratchet_tree_ref,
                    },
                )?;
            }
            EventKind::SpaceCreate => {
                let payload = full.event.typed_payload::<event_spec::SpaceCreate>()?;
                let mut space = payload.object;
                let id = SpaceId::from_event_id(&full.event.event_id);
                let parent = space.parent_space_id.take();
                space.id = Some(id.clone());
                self.row(
                    full,
                    CurrentSelector::Space {
                        space_id: id.clone(),
                    },
                    space,
                )?;
                self.row(
                    full,
                    CurrentSelector::SpaceParent {
                        space_id: id.clone(),
                    },
                    json!({"parent_space_id": parent}),
                )?;
            }
            EventKind::SpaceUpdate => {
                let update = full.event.typed_payload::<event_spec::SpaceUpdate>()?;
                let patch = &update.patch;
                let selector = CurrentSelector::Space {
                    space_id: update.space_id.clone(),
                };
                let prior = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: key,
                            value,
                            ..
                        } if key == &selector => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("fixture Space update requires its current value")
                    })?;
                let mut post = patch.apply_for_typed_target(prior, update.space_id.as_str())?;
                post["updated_by"] = serde_json::to_value(&full.event.actor_id)?;
                post["updated_at"] = json!(arkret_sdk::canonical::format_timestamp_canonical(
                    full.event.created_at.max(full.commit.committed_at),
                ));
                self.row(full, selector, serde_json::from_value::<Space>(post)?)?;
            }
            EventKind::StrandCreate => {
                let payload = full.event.typed_payload::<event_spec::StrandCreate>()?;
                let mut strand = payload.object;
                let id = StrandId::from_event_id(&full.event.event_id);
                strand.id = Some(id.clone());
                // Lifecycle is reducer-derived. Real create drafts omit it;
                // only the accepted fixture projector stamps the initial state.
                strand.state = Some(ObjectState::Active);
                if let Some(p) = payload.initial_placement {
                    self.row(
                        full,
                        CurrentSelector::StrandPosition {
                            board_space_id: p.board_space_id,
                            strand_id: id.clone(),
                        },
                        arkret_models_collaboration::objects::strand::StrandPositionCurrent {
                            list_space_id: p.target_space_id,
                            rank: p.rank,
                        },
                    )?;
                }
                self.row(full, CurrentSelector::Strand { strand_id: id }, strand)?;
            }
            EventKind::StrandUpdate => {
                let update = full.event.typed_payload::<event_spec::StrandUpdate>()?;
                let patch = &update.patch;
                let selector = CurrentSelector::Strand {
                    strand_id: update.strand_id.clone(),
                };
                let prior = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: key,
                            value,
                            ..
                        } if key == &selector => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("fixture Strand update requires its current value")
                    })?;
                update.validate_chat_rank_update(prior)?;
                let mut post = patch.apply_for_typed_target(prior, update.strand_id.as_str())?;
                post["updated_by"] = serde_json::to_value(&full.event.actor_id)?;
                post["updated_at"] = json!(arkret_sdk::canonical::format_timestamp_canonical(
                    full.event.created_at.max(full.commit.committed_at),
                ));
                self.row(full, selector, serde_json::from_value::<Strand>(post)?)?;
            }
            EventKind::StrandWatchSet => {
                let watch = full.event.typed_payload::<event_spec::StrandWatchSet>()?;
                ensure!(
                    full.event.actor_id.as_account_id().is_some()
                        && full.event.executed_by.is_none(),
                    "fixture watch must belong to its complete authenticated Actor"
                );
                let strand = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: CurrentSelector::Strand { strand_id },
                            value,
                            ..
                        } if strand_id == &watch.strand_id => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| anyhow::anyhow!("fixture watch requires its original Strand"))?;
                let strand: Strand = serde_json::from_value(strand.clone())?;
                ensure!(
                    strand.state == Some(ObjectState::Active)
                        && full.event.scope_ref
                            == (ScopeRef::Realm {
                                realm_id: full.event.require_realm_id().unwrap().clone()
                            }),
                    "fixture watch requires the active Realm-default Strand namespace"
                );
                let selector = CurrentSelector::StrandWatch {
                    strand_id: watch.strand_id,
                    watcher_actor_id: full.event.actor_id.clone(),
                };
                let current = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: existing,
                            value,
                            ..
                        } if existing == &selector => Some(value.clone()),
                        _ => None,
                    })
                    .map(serde_json::from_value::<StrandWatchValue>)
                    .transpose()?;
                if current != watch.expected_value {
                    return Err(FixtureWatchConflict.into());
                }
                let value = match watch.level {
                    Some(level) => StrandWatchValue::Set(StrandWatchExpectedValue {
                        level,
                        level_public: watch.level_public,
                    }),
                    None => StrandWatchValue::Cleared(()),
                };
                self.row(full, selector, value)?;
            }
            EventKind::MessageCreate => {
                let message = full.event.typed_payload::<event_spec::MessageCreate>()?;
                ensure!(
                    self.rows.iter().any(|row| matches!(row,
                                            CurrentState::Value {
                                                selector: CurrentSelector::Strand { strand_id }, ..
                    } if strand_id==&message.strand_id
                                        )),
                    "fixture Message requires its exact existing Strand"
                );
                self.row(
                    full,
                    CurrentSelector::MessageRevision {
                        message_id: MessageId::from_event_id(&full.event.event_id),
                    },
                    message,
                )?;
            }
            EventKind::MessageRevise => {
                let revision = full.event.typed_payload::<event_spec::MessageRevise>()?;
                ensure!(
                    self.events.iter().any(|original| original.event.kind
                        == EventKind::MessageCreate
                        && MessageId::from_event_id(&original.event.event_id)
                            == revision.message_id
                        && original.event.require_realm_id().unwrap()
                            == full.event.require_realm_id().unwrap()
                        && original.event.scope_ref == full.event.scope_ref
                        && original.event.actor_id == full.event.actor_id
                        && revision.creation_context.created_by == original.event.actor_id
                        && revision.creation_context.created_at == original.event.created_at
                        && original.event.payload.get("strand_id")
                            == Some(&json!(revision.creation_context.strand_id))),
                    "fixture edit requires the author's original Message in the same scope"
                );
                self.row(
                    full,
                    CurrentSelector::MessageRevision {
                        message_id: revision.message_id.clone(),
                    },
                    revision,
                )?;
            }
            EventKind::PolicySet => {
                let policy = full.event.typed_payload::<event_spec::PolicySet>()?;
                policy.validate()?;
                let arkret_sdk::PolicySetValue::Governance(value) = policy.value else {
                    anyhow::bail!("fixture Policy must be a governance document");
                };
                ensure!(
                    value.realm_id.as_ref() == Some(&full.event.require_realm_id().unwrap()),
                    "fixture Policy Realm differs"
                );
                self.row(
                    full,
                    CurrentSelector::Policy {
                        policy_id: policy.policy_id,
                    },
                    value,
                )?;
            }
            EventKind::Redaction => {
                let redaction = full.event.typed_payload::<event_spec::Redaction>()?;
                ensure!(
                    redaction.target_ref.as_str().starts_with("ak:event:"),
                    "fixture supports exact Event cropping only"
                );
                let mut value: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(json!({"assertions":[{
                    "tag_id":format!("{}:0",full.event.event_id),"value":redaction
                }]}))?;
                let selector = CurrentSelector::ObjectRedaction {
                    target_ref: redaction.target_ref.to_string(),
                };
                if let Some(CurrentState::Value {
                    value: previous, ..
                }) = self.rows.iter().find(|row| {
                    matches!(row,
                        CurrentState::Value { selector: held, .. } if held == &selector
                    )
                }) {
                    let previous: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(previous.clone())?;
                    value.assertions.extend(previous.assertions);
                    value.assertions.sort_by(|a, b| a.tag_id.cmp(&b.tag_id));
                }
                value.validate_for_subject(redaction.target_ref.as_str())?;
                self.row(full, selector, value)?;
            }
            EventKind::StrandMove | EventKind::StrandReorder => {
                let (board_space_id, strand_id, list_space_id, rank) =
                    if full.event.kind == EventKind::StrandMove {
                        let p = full.event.typed_payload::<event_spec::StrandMove>()?;
                        (p.board_space_id, p.strand_id, p.target_space_id, p.rank)
                    } else {
                        let p = full.event.typed_payload::<event_spec::StrandReorder>()?;
                        (
                            p.board_space_id,
                            p.strand_id,
                            Some(p.space_id),
                            Some(p.rank),
                        )
                    };
                self.row(
                    full,
                    CurrentSelector::StrandPosition {
                        board_space_id,
                        strand_id,
                    },
                    match (list_space_id, rank) {
                        (Some(list_space_id), Some(rank)) => Some(
                            arkret_models_collaboration::objects::strand::StrandPositionCurrent {
                                list_space_id,
                                rank,
                            },
                        ),
                        (None, None) => None,
                        _ => anyhow::bail!("invalid Strand move destination"),
                    },
                )?;
            }
            EventKind::RealmDefaultStrandSet => {
                let payload = full
                    .event
                    .typed_payload::<event_spec::RealmDefaultStrandSet>()?;
                self.row(
                    full,
                    CurrentSelector::RealmSetDefaultStrand,
                    json!({"default_strand_id": payload.strand_id}),
                )?;
            }
            EventKind::InviteCreate => {
                use arkret_models_kernel::governance::membership_invite::{
                    InviteDirectedInviteeValue, InviteLiveTargetOccupant,
                };
                let payload = full.event.typed_payload::<event_spec::InviteCreate>()?;
                let invite_id = InviteId::from_event_id(&full.event.event_id);
                self.row(
                    full,
                    CurrentSelector::InviteLifecycle {
                        invite_id: invite_id.clone(),
                    },
                    InviteState::Pending,
                )?;
                self.row(
                    full,
                    CurrentSelector::InviteDirectedInvitee { invite_id },
                    InviteDirectedInviteeValue {
                        invitee_account_id: payload.invitee_account_id.clone(),
                    },
                )?;
                self.row(
                    full,
                    CurrentSelector::InviteLiveTarget {
                        invitee_account_id: payload.invitee_account_id,
                    },
                    Some(InviteLiveTargetOccupant {
                        create_event_id: full.event.event_id.clone(),
                        expires_at: payload.expires_at,
                    }),
                )?;
            }
            EventKind::InviteAccept | EventKind::InviteCancel => {
                use arkret_models_kernel::governance::membership_invite::{
                    InviteCancelTargetState, InviteCreatePayload, InviteDirectedInviteeValue,
                    InviteExpectedState, InviteLiveTargetOccupant,
                };
                let (invite_id, invitee, expected_state, next_state) =
                    if full.event.kind == EventKind::InviteAccept {
                        let accept = full.event.typed_payload::<event_spec::InviteAccept>()?;
                        accept.validate_actor(&full.event.actor_id)?;
                        (
                            accept.invite_id,
                            full.event
                                .actor_id
                                .as_account_id()
                                .cloned()
                                .ok_or_else(|| {
                                    anyhow::anyhow!("Invite accept requires a complete Account")
                                })?,
                            accept.expected_state,
                            InviteState::Accepted,
                        )
                    } else {
                        let decline = full.event.typed_payload::<event_spec::InviteCancel>()?;
                        ensure!(
                            decline.target_state == InviteCancelTargetState::Rejected,
                            "only the invitee's decline is supported by this fixture"
                        );
                        (
                            decline.invite_id,
                            decline.invitee_account_id,
                            decline.expected_state,
                            InviteState::Rejected,
                        )
                    };
                let recipient = self.invite_recipient.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("fixture has no registered directed Invite recipient")
                })?;
                ensure!(
                    full.event.actor_id == recipient.actor
                        && full.event.scope_ref
                            == (ScopeRef::Realm {
                                realm_id: full.event.require_realm_id().unwrap().clone()
                            })
                        && invitee == recipient.identity.account_id
                        && expected_state == InviteExpectedState::Pending,
                    "directed Invite response differs from its registered recipient/prestate"
                );
                let source = self
                    .events
                    .iter()
                    .find(|source| {
                        source.event.kind == EventKind::InviteCreate
                            && InviteId::from_event_id(&source.event.event_id) == invite_id
                            && source.event.require_realm_id().unwrap()
                                == full.event.require_realm_id().unwrap()
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("directed Invite response has no accepted Create")
                    })?;
                let create: InviteCreatePayload =
                    source.event.typed_payload::<event_spec::InviteCreate>()?;
                ensure!(
                    create.invitee_account_id == recipient.identity.account_id
                        && full.event.created_at < create.expires_at,
                    "directed Invite create recipient or expiry differs"
                );
                let expected = [
                    (
                        CurrentSelector::InviteLifecycle {
                            invite_id: invite_id.clone(),
                        },
                        serde_json::to_value(InviteState::Pending)?,
                    ),
                    (
                        CurrentSelector::InviteDirectedInvitee {
                            invite_id: invite_id.clone(),
                        },
                        serde_json::to_value(InviteDirectedInviteeValue {
                            invitee_account_id: create.invitee_account_id.clone(),
                        })?,
                    ),
                    (
                        CurrentSelector::InviteLiveTarget {
                            invitee_account_id: create.invitee_account_id.clone(),
                        },
                        serde_json::to_value(Some(InviteLiveTargetOccupant {
                            create_event_id: source.event.event_id.clone(),
                            expires_at: create.expires_at,
                        }))?,
                    ),
                ];
                for (selector, expected_value) in expected {
                    ensure!(
                        self.rows.iter().any(|row| matches!(row,
                        CurrentState::Value { selector: actual, value, .. }
                            if actual == &selector && value == &expected_value)),
                        "directed Invite response does not match its locked current prestate"
                    );
                }
                let member = CurrentSelector::MemberState {
                    actor_id: full.event.actor_id.clone(),
                };
                let joined = next_state == InviteState::Accepted;
                if joined {
                    ensure!(self.rows.iter().any(|row| matches!(row,
                        CurrentState::Value { selector, value, .. }
                            if selector == &member && value.get("membership").and_then(Value::as_str) == Some("leave"))),
                        "directed Invite acceptance requires an accepted leave prestate");
                }
                self.row(
                    full,
                    CurrentSelector::InviteLifecycle { invite_id },
                    next_state,
                )?;
                if joined {
                    self.row(
                        full,
                        member,
                        arkret_wire::MemberStateValue {
                            membership: arkret_wire::MembershipState::Join,
                        },
                    )?;
                }
                self.row(
                    full,
                    CurrentSelector::InviteLiveTarget {
                        invitee_account_id: create.invitee_account_id,
                    },
                    Option::<InviteLiveTargetOccupant>::None,
                )?;
            }
            EventKind::RealmArchive | EventKind::RealmRestore => {
                let archived = if full.event.kind == EventKind::RealmArchive {
                    full.event.as_realm_archive()?;
                    true
                } else {
                    full.event.as_realm_restore()?;
                    false
                };
                // The registered lifecycle current value is the closed archived
                // boolean object; this bounded projection has no raw-row input.
                self.row(
                    full,
                    CurrentSelector::RealmArchive,
                    json!({ "archived": archived }),
                )?;
            }
            _ => bail!(
                "fixture cannot project unregistered fixture kind {}",
                full.event.kind
            ),
        }
        Ok(())
    }
}
