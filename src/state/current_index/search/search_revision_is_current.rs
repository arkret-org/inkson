use arkret_sdk::EventPayloadExt as _;

use super::*;

impl CurrentIndex {
    pub(super) async fn search_revision_is_current(
        &self,
        message: &MessageId,
        carrier: &CommittedEventFullView,
        generation: u64,
        record: &SearchRecord,
    ) -> anyhow::Result<bool> {
        let Some(CurrentState::Value {
            revision, value, ..
        }) = self
            .ready_selector(
                carrier.event.scope_ref.effective_scope_key()?,
                &CurrentSelector::MessageRevision {
                    message_id: message.clone(),
                },
                generation,
            )
            .await?
        else {
            let Some((source, head)) = record.recovered.as_ref() else {
                return Ok(false);
            };
            if *source != carrier.commit.commit_id {
                return Ok(false);
            }
            let realm = carrier.event.require_realm_id()?;
            let progress = self.progress_at(realm.as_str(), generation).await?;
            if !progress_is_complete_cut(&progress, &realm) {
                return Ok(false);
            }
            let Some(signed) = progress.signed_snapshot.as_ref().and_then(|cut| {
                cut.stream_heads
                    .iter()
                    .find(|h| h.stream_ref == carrier.commit.stream_ref)
            }) else {
                return Ok(false);
            };
            if signed.commit_id == *head {
                return Ok(true);
            }
            let Some(start) = record.suffix_start.as_ref() else {
                return Ok(false);
            };
            let prefix = format!(
                "{}search-suffix/{}/",
                self.prefix,
                hash(&signed.stream_ref)?
            );
            let proof: Option<SearchSuffix> = self.latest(&prefix, generation).await?;
            return Ok(proof.is_some_and(|proof| proof.start == *start && proof.head == *signed));
        };
        Ok(revision.commit_id == carrier.commit.commit_id
            && revision.stream_position == carrier.commit.stream_position
            && value == serde_json::to_value(&carrier.event.payload)?)
    }

    pub(super) async fn search_visible(
        &self,
        full: &CommittedEventFullView,
        actor: &arkret_sdk::ActorId,
        generation: u64,
        now: arkret_canonical::Timestamp,
        recheck_at: &mut Option<arkret_canonical::Timestamp>,
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        rejected: &mut [u32; 25],
    ) -> anyhow::Result<bool> {
        macro_rules! reject_search_candidate {
            ($gate:literal) => {{
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                {
                    rejected[$gate] += 1;
                }
                return Ok(false);
            }};
        }
        let realm = &full.event.require_realm_id()?;
        if full
            .event
            .verify_producer_proof_self_consistency(realm.digest_suite_code().digest_suite())
            .is_err()
        {
            reject_search_candidate!(0);
        }
        if self
            .latest::<SearchDisclosure>(
                &format!("{}search-withheld/{}/", self.prefix, full.event.event_id),
                generation,
            )
            .await?
            .is_some_and(|disclosure| {
                !matches!(
                    disclosure,
                    SearchDisclosure::Withheld(false) | SearchDisclosure::Disclosed { .. }
                )
            })
        {
            reject_search_candidate!(1);
        }
        let progress = self.progress_at(realm.as_str(), generation).await?;
        if !progress_is_complete_cut(&progress, realm) {
            reject_search_candidate!(2);
        }
        let Some(cut) = &progress.signed_snapshot else {
            reject_search_candidate!(3);
        };
        // Recheck the installed current as well as the materialized terminal
        // bit, including candidates cached before current-redaction folding.
        let message = match full.event.kind {
            EventKind::MessageCreate => MessageId::from_event_id(&full.event.event_id),
            _ => target(full)?
                .ok_or_else(|| anyhow::anyhow!("search Message operation has no target"))?,
        };
        // The Event spelling is an independent field-cropping assertion, not
        // the terminal Message state. An intact cached signed Event cannot be
        // presented as a cropped Full original. Omit that candidate just like
        // the Station's canonical-byte disclosure gate, without manufacturing
        // a Message tombstone or rewriting the producer's signed payload.
        for subject in [message.to_string(), full.event.event_id.to_string()] {
            if let Some(CurrentState::Value {
                value, revision, ..
            }) = self
                .ready_selector(
                    realm.as_str(),
                    &CurrentSelector::ObjectRedaction {
                        target_ref: subject.clone(),
                    },
                    generation,
                )
                .await?
            {
                let redaction: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(value)?;
                redaction.validate_at_revision(&subject, &revision)?;
                redaction.validate_realm(&realm)?;
                reject_search_candidate!(4);
            }
        }
        // Older installed snapshots do not prove which grants were visible.
        // The next verified snapshot restores search for this Realm.
        let (Some(floors), Some(policies), Some(_)) =
            (&cut.search_floor, &cut.search_policies, &cut.search_grants)
        else {
            reject_search_candidate!(5);
        };
        let Some(head) = cut
            .stream_heads
            .iter()
            .find(|head| head.stream_ref == full.commit.stream_ref)
        else {
            reject_search_candidate!(6);
        };
        if head.stream_position < full.commit.stream_position
            || (head.stream_position == full.commit.stream_position
                && head.commit_id != full.commit.commit_id)
            || progress.observed_heads.iter().any(|known| {
                known.stream_ref == head.stream_ref
                    && (known.stream_position > head.stream_position
                        || (known.stream_position == head.stream_position
                            && known.commit_id != head.commit_id))
            })
            || !floors.stream_floors.iter().any(|floor| {
                floor.stream_ref == full.commit.stream_ref
                    && floor.oldest_position <= full.commit.stream_position
            })
        {
            reject_search_candidate!(7);
        }
        let Some(parent) = self
            .ready_selector(
                realm.as_str(),
                &CurrentSelector::MemberState {
                    actor_id: actor.clone(),
                },
                generation,
            )
            .await?
        else {
            reject_search_candidate!(8);
        };
        if parent.active_realm_member_revision(realm, actor).is_none() {
            reject_search_candidate!(9);
        };

        let strand_id = &match full.event.kind {
            EventKind::MessageCreate => {
                let payload = full
                    .event
                    .typed_payload::<arkret_sdk::event_spec::MessageCreate>()?;
                if payload.track_name != "discussion" {
                    reject_search_candidate!(15);
                }
                payload.strand_id
            }
            EventKind::MessageRevise => {
                full.event
                    .typed_payload::<arkret_sdk::event_spec::MessageRevise>()?
                    .creation_context
                    .strand_id
            }
            _ => reject_search_candidate!(14),
        };
        let Some(strand) = self
            .read_strand_at_generation(realm, strand_id, generation)
            .await?
        else {
            reject_search_candidate!(16);
        };
        let strand_scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        if strand_scope != full.event.scope_ref
            || strand.state != Some(arkret_wire::ObjectState::Active)
            || !strand
                .tracks
                .get("discussion")
                .is_some_and(|track| track.enabled != Some(false))
        {
            reject_search_candidate!(17);
        }
        let mut active = Vec::new();
        for policy_id in policies {
            let Some(CurrentState::Value { value, .. }) = self
                .ready_selector(
                    realm.as_str(),
                    &CurrentSelector::Policy {
                        policy_id: policy_id.clone(),
                    },
                    generation,
                )
                .await?
            else {
                reject_search_candidate!(18);
            };
            let policy: arkret_models_kernel::governance::operation_wire::Policy =
                serde_json::from_value(value)?;
            if matches!(
                policy.policy_kind,
                arkret_wire::PolicyKind::Access
                    | arkret_wire::PolicyKind::Moderation
                    | arkret_wire::PolicyKind::Retention
            ) {
                // These are Policy validity boundaries, never message TTLs.
                // Include inactive deny policies so a displayed body is
                // rechecked when they become effective without a new cut.
                for boundary in [
                    Some(policy.created_at),
                    policy.not_before,
                    policy.expires_at,
                ]
                .into_iter()
                .flatten()
                .filter(|boundary| *boundary > now)
                {
                    *recheck_at = Some(recheck_at.map_or(boundary, |held| held.min(boundary)));
                }
                active.push(policy)
            }
        }
        let resource = arkret_sdk::WireResourceSelector::strand(realm.clone(), strand_id.clone());
        let facts = arkret_policy::grant_evaluation::OperationFacts {
            strand_id: Some(strand_id.to_string()),
            track: Some("discussion".into()),
            object_kind: Some("strand".into()),
            ..Default::default()
        };
        let operation = arkret_policy::grant_evaluation::AuthorizationOperation {
            actor,
            actions: &[arkret_sdk::CapabilityActionId::STRAND_READ],
            target: &resource,
            at: now,
            facts: &facts,
        };
        let allowed =
            arkret_policy::signal_authorization::product_policies_allow(&active, &operation);
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        if !allowed {
            rejected[19] += 1;
        }
        Ok(allowed)
    }

    #[cfg(target_arch = "wasm32")]
    pub(in super::super) async fn search_originals_present(
        &self,
        message: &MessageId,
    ) -> anyhow::Result<bool> {
        let _lease = self.acquire_lease().await?;
        let record: Option<SearchRecord> = self
            .latest(
                &format!("{}search/{message}/", self.prefix),
                self.generation.load(Ordering::Acquire),
            )
            .await?;
        Ok(record.is_some_and(|record| record.create.is_some() || record.revision.is_some()))
    }
}
