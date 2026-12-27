use super::*;

impl Builder {
    pub(super) fn author<K: EventSpec>(
        &mut self,
        realm: &RealmId,
        payload: K::Payload,
    ) -> Result<Event> {
        let authored = TypedEventDraft::<K>::new(
            ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            self.actor.clone(),
            payload,
        )?
        .author_with_digest_suite(at(self.events.len() + 10), DigestSuite::Sha256)?;
        self.append(authored)
    }

    pub(super) fn finish(self) -> Result<Fixture> {
        let notification_deltas = notification_deltas(&self.events, &self.identity.account_id)?;
        let last = self
            .events
            .last()
            .ok_or_else(|| anyhow::anyhow!("fixture cannot be empty"))?;
        let mut snapshot = RealmStateSnapshot {
            snapshot_id: RealmSnapshotId::from_digest([0; 32]),
            realm_id: last.event.require_realm_id().unwrap().clone(),
            governance_generation: 0,
            visible_stream_heads: vec![CommitStreamHead {
                stream_ref: last.commit.stream_ref.clone(),
                stream_position: last.commit.stream_position,
                commit_id: last.commit.commit_id.clone(),
            }],
            current_state_entries: self
                .rows
                .into_iter()
                .filter(|row| {
                    !matches!(
                        row,
                        CurrentState::Value {
                            selector: CurrentSelector::MessageRevision { .. },
                            ..
                        }
                    )
                })
                .collect(),
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: self
                    .events
                    .iter()
                    .rev()
                    .find(|full| full.event.kind == EventKind::RealmSettingsUpdate)
                    .map(|full| {
                        serde_json::from_value(
                            full.event.payload["settings"]["history_access"].clone(),
                        )
                    })
                    .transpose()?
                    .unwrap_or(HistoryAccess::SinceJoin),
                stream_floors: vec![arkret_wire::StreamHistoryFloor {
                    stream_ref: last.commit.stream_ref.clone(),
                    oldest_position: 0,
                }],
            },
            created_at: last.event.created_at,
            // Replaced below after computing the snapshot ID over the unsigned fields.
            signature: last.commit.signature.clone(),
        };
        // The fixture has one visible Realm stream. Within that stream the
        // manifest commits to selector kind and canonical selector ordering.
        let mut ordered = BTreeMap::new();
        for row in snapshot.current_state_entries {
            let CurrentState::Value { selector, .. } = &row;
            let value = serde_json::to_value(selector)?;
            let kind = value["kind"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing selector kind"))?;
            let key = (
                kind.to_owned(),
                arkret_sdk::canonical::canonical_json_bytes(&value)?,
            );
            ensure!(
                ordered.insert(key, row).is_none(),
                "duplicate fixture selector"
            );
        }
        snapshot.current_state_entries = ordered.into_values().collect();
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
            &arkret_sdk::canonical::canonical_json_bytes(&unsigned(
                &snapshot,
                &["snapshot_id", "signature"],
            )?)?,
        ));
        snapshot.signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned(&snapshot, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            self.authority.verification_method.clone(),
            snapshot.created_at,
            &self.authority.signing_key,
        )?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &unsigned(&snapshot, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: self
                    .authority
                    .signing_key
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
        )?;
        use arkret_test_kit::commit_log::AuthorityCommitStore as _;
        let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
        for full in &self.events {
            store.append(&full.event, full.commit.clone())?;
        }
        use arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry;
        use arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow;
        let current = AccountStateView {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            stream_heads: snapshot.visible_stream_heads.clone(),
            entries: snapshot.current_state_entries.clone(),
        };
        current.validate()?;
        // Garth stages shape/cut validation only here. Content IDs and real
        // signatures above are independent checks; live authentication occurs
        // when the browser consumes these through its bound own-Station client.
        garth::replica::RealmReplica::new(snapshot.realm_id.clone())
            .install_snapshot(snapshot.clone())?;
        ensure!(
            snapshot.snapshot_id
                == RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
                    &arkret_sdk::canonical::canonical_json_bytes(&unsigned(
                        &snapshot,
                        &["snapshot_id", "signature"]
                    )?)?
                )),
            "snapshot content ID mismatch"
        );
        let account_entry = RealmSyncEntry {
            baseline: Some(
                arkret_models_collaboration::sync_frames::account_subscribe::RealmDetailBaseline {
                    snapshot_cursor: format!(
                        "ak:cursor:{}",
                        base64url_encode(arkret_sdk::canonical::sha256_bytes(
                            &arkret_sdk::canonical::canonical_json_bytes(&snapshot)?
                        ))
                    ),
                    cut_revision: snapshot
                        .visible_stream_heads
                        .iter()
                        .map(|head| head.stream_position)
                        .max()
                        .unwrap_or(0),
                    coverage: AccountCurrentCoverage {
                        realm_id: snapshot.realm_id.clone(),
                        stream_heads: snapshot.visible_stream_heads.clone(),
                        complete_for_authorized_streams: true,
                    },
                    complete: true,
                },
            ),
            streams: Some(
                snapshot
                    .visible_stream_heads
                    .iter()
                    .map(|head| RealmStreamWindow {
                        stream_ref: head.stream_ref.clone(),
                        head_commit_ref: head.commit_id.clone(),
                        next_position: head.stream_position + 1,
                        limited: false,
                        max_window_event_count: 100,
                        complete: true,
                        e2ee_epoch: None,
                    })
                    .collect(),
            ),
            current: Some(current),
            committed_events: Some(
                self.events
                    .iter()
                    .cloned()
                    .map(CommittedEventView::Full)
                    .collect(),
            ),
            ..Default::default()
        };
        Ok(Fixture {
            snapshot,
            committed_events: self.events,
            signer_facts: self.facts,
            source_create: self.source_create,
            source_authorization: self.source_authorization,
            identity: self.identity,
            invite_recipient: self
                .invite_recipient
                .map(|recipient| FixturePrincipalSource {
                    identity: recipient.identity,
                    source_create: recipient.source_create,
                    source_authorization: recipient.source_authorization,
                }),
            account_entry,
            ids: self.ids,
            public_blobs: self.public_blobs,
            managed_agent: self
                .managed_agent
                .ok_or_else(|| anyhow::anyhow!("managed Agent source missing"))?,
            notification_deltas,
        })
    }
}
