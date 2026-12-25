use arkret_models_collaboration::contact_trust::{
    ContactComparison, ContactIntroduction, ContactVerificationBlock, ContactVerificationDevice,
    ContactVerificationRequest,
};

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DirectMessageContext {
    pub account: arkret_sdk::AccountId,
    pub session_epoch: u64,
    pub query_sequence: u64,
    pub authority_source: arkret_wire::AuthoritySourceId,
    pub authority_event_ref: arkret_sdk::EventId,
    pub main_strand_id: arkret_sdk::StrandId,
    pub group_state_ref: arkret_sdk::EventId,
    pub structure_only: bool,
}

/// A device-local comparison, never a grant or a Realm-wide trust flag.
/// Missing start means that no revision is eligible for a positive marker.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum DirectStart {
    Pending,
    Confirmed(DirectBranch),
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DirectBranch {
    start: arkret_sdk::CommitStreamHead,
    through: arkret_sdk::CommitStreamHead,
    revisions: imbl::OrdMap<String, arkret_sdk::CommittedEventRef>,
    needs_review: imbl::OrdSet<String>,
    #[serde(default)]
    encrypted_originals: imbl::OrdMap<String, String>,
}

impl DirectStart {
    fn confirmed(head: arkret_sdk::CommitStreamHead) -> Self {
        Self::Confirmed(DirectBranch {
            start: head.clone(),
            through: head,
            revisions: Default::default(),
            needs_review: Default::default(),
            encrypted_originals: Default::default(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DirectDeviceComparison {
    pub(crate) local_device: arkret_sdk::DeviceId,
    pub(crate) signed: arkret_models_collaboration::contact_trust::ContactComparison,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) introduction: Option<ContactIntroduction>,
    pub(crate) start: DirectStart,
}

impl LocalStateStore {
    /// The challenge and the authenticated frontier are captured by the same
    /// single-writer transaction as incoming Direct commits.
    pub(crate) fn record_direct_comparison(
        &mut self,
        local: &arkret_models_collaboration::contact_trust::ContactVerificationDevice,
        signed: arkret_models_collaboration::contact_trust::ContactComparison,
    ) -> anyhow::Result<LocalStatePersistBarrier> {
        self.record_comparison_at(local, signed, crate::clock::now_utc())
    }

    fn record_comparison_at(
        &mut self,
        local: &arkret_models_collaboration::contact_trust::ContactVerificationDevice,
        signed: arkret_models_collaboration::contact_trust::ContactComparison,
        now: arkret_canonical::Timestamp,
    ) -> anyhow::Result<LocalStatePersistBarrier> {
        self.record_contact_evidence(local, signed, None, now)
    }

    pub(crate) fn independent_contact_pair(
        &self,
        q: &ContactVerificationRequest,
        local: &ContactVerificationDevice,
    ) -> Option<ContactComparison> {
        self.cached
            .direct_device_comparisons
            .values()
            .filter_map(|row| {
                let r = &row.signed.core.request;
                (row.introduction.is_none()
                    && row.local_device == local.device_id
                    && matches!(row.start, DirectStart::Confirmed(_))
                    && r.realm_id == q.realm_id
                    && r.contact_round_digest == q.contact_round_digest
                    && ((r.reader == q.reader && r.peer == q.peer)
                        || (r.reader == q.peer && r.peer == q.reader))
                    && arkret_signatures::contact_trust::verify_contact_comparison(&row.signed)
                        .is_ok())
                .then(|| row.signed.clone())
            })
            .max_by_key(|signed| signed.core.request.expires_at)
    }

    // Read only authenticated, encrypted MessageCreate originals following a
    // confirmed comparison. A directly confirmed device cannot introduce peers.
    pub(crate) fn direct_controls(
        &self,
        realm: &arkret_sdk::RealmId,
        device: &arkret_sdk::DeviceId,
    ) -> Vec<(
        arkret_sdk::EventId,
        ContactVerificationBlock,
        ContactComparison,
    )> {
        let mut controls = Vec::new();
        for row in self.cached.direct_device_comparisons.values() {
            if row.introduction.is_some()
                || &row.local_device != device
                || &row.signed.core.request.realm_id != realm
            {
                continue;
            }
            let DirectStart::Confirmed(branch) = &row.start else {
                continue;
            };
            for (id, digest) in &branch.encrypted_originals {
                let Some(reference) = branch.revisions.get(id) else {
                    continue;
                };
                if self.comparison_for_revision(realm, &reference.event_id, device)
                    != Some((row.signed.clone(), None))
                {
                    continue;
                }
                let Some(bytes) = self.mls_decrypted_plaintext_for(realm.as_str(), digest) else {
                    continue;
                };
                if let Ok(block) = ContactVerificationBlock::from_canonical_bytes(&bytes) {
                    controls.push((
                        reference.stream_position,
                        reference.event_id.clone(),
                        block,
                        row.signed.clone(),
                    ));
                }
            }
        }
        controls.sort_by_key(|row| std::cmp::Reverse(row.0));
        controls
            .into_iter()
            .map(|(_, id, block, signed)| (id, block, signed))
            .collect()
    }

    pub(crate) fn accept_introduction(
        &mut self,
        local: &ContactVerificationDevice,
        expected: &ContactVerificationRequest,
        source: &arkret_sdk::EventId,
        intro: ContactIntroduction,
    ) -> anyhow::Result<LocalStatePersistBarrier> {
        self.ensure_cached_loaded();
        anyhow::ensure!(
            &intro.core.request == expected && &expected.reader == local,
            "unexpected introduction"
        );
        arkret_signatures::contact_trust::verify_contact_introduction(&intro)?;
        let signed = self
            .independent_contact_pair(expected, local)
            .ok_or_else(|| anyhow::anyhow!("independent comparison missing"))?;
        anyhow::ensure!(self.direct_controls(&expected.realm_id,&local.device_id).iter().any(|(id,block,proof)|id==source && proof==&signed && matches!(&block.verification,arkret_models_collaboration::contact_trust::ContactVerification::Introduction(value) if value==&intro)), "missing authenticated response");
        self.record_contact_evidence(local, signed, Some(intro), crate::clock::now_utc())
    }

    fn record_contact_evidence(
        &mut self,
        local: &ContactVerificationDevice,
        signed: ContactComparison,
        introduction: Option<ContactIntroduction>,
        now: arkret_canonical::Timestamp,
    ) -> anyhow::Result<LocalStatePersistBarrier> {
        self.ensure_cached_loaded();
        arkret_signatures::contact_trust::verify_contact_comparison(&signed)?;
        if let Some(intro) = introduction.as_ref() {
            let q = &intro.core.request;
            anyhow::ensure!(
                &q.reader == local
                    && self.independent_contact_pair(q, local).as_ref() == Some(&signed),
                "only a directly compared device can approve a replacement"
            );
            arkret_signatures::contact_trust::verify_contact_introduction(intro)?;
        }
        let request = introduction
            .as_ref()
            .map_or(&signed.core.request, |i| &i.core.request);
        let (other, nonce) = if &request.reader == local {
            (&request.peer, &request.challenge)
        } else {
            anyhow::ensure!(
                &request.peer == local,
                "comparison belongs to another endpoint"
            );
            (&request.reader, &signed.core.peer_challenge)
        };
        let realm = request.realm_id.as_str();
        anyhow::ensure!(
            self.active_authority().as_ref() == Some(&local.account_id)
                && self.direct_conversation_peer(realm)
                    == Some(arkret_sdk::contact_operations::ContactPeer::Human {
                        account_id: other.account_id.clone()
                    })
                && self.is_accepted_human_contact(other.account_id.principal_id.as_str())
                && now < request.expires_at,
            "Direct comparison is no longer current"
        );
        let key = nonce.as_str().to_owned();
        anyhow::ensure!(
            !self.cached.direct_device_comparisons.contains_key(&key),
            "comparison challenge already consumed"
        );
        let stream = arkret_sdk::StreamRef::Realm {
            realm_id: request.realm_id.clone(),
        };
        let encoded = serde_json::to_string(&stream)?;
        let start = self
            .cached
            .verified_commit_stream_cursors
            .get(&encoded)
            .filter(|head| {
                head.stream_ref == stream
                    && !self.realm_detail_invalidated(realm)
                    && self.stream_head(&stream).is_none_or(|seen| {
                        seen.stream_position < head.stream_position || seen == **head
                    })
                    && self
                        .cached
                        .verified_commit_stream_anchors
                        .get(&encoded)
                        .is_some_and(|anchor| {
                            anchor.stream_ref == stream
                                && anchor.stream_position == head.stream_position
                                && anchor.commit_id == head.commit_id
                        })
            })
            .cloned();
        self.cached.direct_device_comparisons.insert(
            key.clone(),
            DirectDeviceComparison {
                local_device: local.device_id.clone(),
                signed,
                introduction,
                start: start.map_or(DirectStart::Pending, DirectStart::confirmed),
            },
        );
        self.begin_durable_flush().inspect_err(|_| {
            self.cached.direct_device_comparisons.remove(&key);
        })
    }

    // A gap at comparison time defers activation. Pin the first subsequently
    // confirmed cut, never infer a lost or unknown start from genesis.
    pub(super) fn pin_pending_direct_starts(&mut self, head: &arkret_sdk::CommitStreamHead) {
        let arkret_sdk::StreamRef::Realm { realm_id } = &head.stream_ref else {
            return;
        };
        if self.cached.direct_device_comparisons.is_empty()
            || self.realm_detail_invalidated(realm_id.as_str())
            || self.stream_head(&head.stream_ref).is_some_and(|seen| {
                seen.stream_position > head.stream_position
                    || (seen.stream_position == head.stream_position && &seen != head)
            })
        {
            return;
        }
        let Some(signer) = crate::event_signer::active_signer() else {
            return;
        };
        let keys: Vec<_> = self
            .cached
            .direct_device_comparisons
            .iter()
            .filter_map(|(key, row)| {
                (matches!(row.start, DirectStart::Pending)
                    && signer.device_id() == Some(row.local_device.as_str())
                    && &row.signed.core.request.realm_id == realm_id)
                    .then_some(key.clone())
            })
            .collect();
        for key in keys {
            if let Some(row) = self.cached.direct_device_comparisons.get_mut(&key) {
                row.start = DirectStart::confirmed(head.clone());
            }
        }
    }
    /// Called after the checkpoint gate has walked every predecessor from
    /// previous to head. No snapshot or independent window advances a branch.
    pub(super) fn advance_direct_branches(
        &mut self,
        previous: &arkret_sdk::CommitStreamHead,
        head: &arkret_sdk::CommitStreamHead,
        pages: &[garth::own_station_results::OwnStationScanPage],
    ) -> Result<(), String> {
        let arkret_sdk::StreamRef::Realm { realm_id } = &head.stream_ref else {
            return Ok(());
        };
        if self.cached.direct_device_comparisons.is_empty() || previous == head {
            return Ok(());
        }
        let authority = self.active_authority();
        let active = crate::event_signer::active_signer();
        let keys: Vec<_> = self
            .cached
            .direct_device_comparisons
            .iter()
            .filter_map(|(key, row)| {
                (row.signed.core.request.realm_id==*realm_id &&
            matches!(&row.start, DirectStart::Confirmed(branch) if &branch.through == previous))
             .then_some(key.clone())
            })
            .collect();
        for key in keys {
            let Some(row) = self.cached.direct_device_comparisons.get_mut(&key) else {
                continue;
            };
            let DirectStart::Confirmed(branch) = &mut row.start else {
                continue;
            };
            let request = &row.signed.core.request;
            let (local, peer) = if authority.as_ref() == Some(&request.reader.account_id) {
                (&request.reader, &request.peer)
            } else {
                (&request.peer, &request.reader)
            };
            let peer = row
                .introduction
                .as_ref()
                .map_or(peer, |intro| &intro.core.candidate);
            if authority.as_ref() != Some(&local.account_id)
                || active.as_ref().and_then(|s| s.device_id()) != Some(local.device_id.as_str())
                || local.device_id != row.local_device
            {
                continue;
            }
            for page in pages {
                for view in page.rows().map_err(|e| e.to_string())? {
                    let arkret_sdk::CommittedEventView::Full(full) = view else {
                        continue;
                    };
                    let commit = &full.commit;
                    if commit.stream_ref != head.stream_ref
                        || commit.stream_position <= previous.stream_position
                        || commit.stream_position > head.stream_position
                        || full.event.actor_id != *full.event.actual_signer()
                    {
                        continue;
                    }
                    if !matches!(
                        full.event.kind,
                        arkret_sdk::EventKind::MessageCreate | arkret_sdk::EventKind::MessageRevise
                    ) || full.event.actor_id.as_account_id() != Some(&peer.account_id)
                    {
                        continue;
                    }
                    let Some(fact) = page
                        .message_signer(commit.stream_position)
                        .map_err(|e| e.to_string())?
                    else {
                        branch.needs_review.insert(full.event.event_id.to_string());
                        continue;
                    };
                    if fact.event_id == full.event.event_id
                        && fact.actor == full.event.actor_id
                        && fact.actor.as_account_id() == Some(&peer.account_id)
                        && fact.device_id == peer.device_id
                        && fact.verification_method == peer.verification_method
                        && fact.key.public_key_base64url == peer.public_key_base64url
                        && fact.key.authorization_ref.event_id == peer.device_authorize_event_id
                    {
                        if row.introduction.is_none() && full.event.kind==arkret_sdk::EventKind::MessageCreate &&
                            full.event.executed_by.is_none() && full.event.applet_id.is_none() &&
                            full.event.scope_ref.as_realm_scope()==Some(realm_id)
                            && let Ok(payload)=serde_json::from_value::<arkret_models_collaboration::events_payloads::message::MessageCreatePayload>(serde_json::to_value(&full.event.payload).map_err(|e|e.to_string())?)
                            && payload.content.is_none()
                            && let Some(envelope)=payload.encrypted_content
                            && let Ok(digest)=envelope.payload_digest() {
                            branch.encrypted_originals.insert(fact.event_id.to_string(),digest.to_string());
                        }
                        branch.revisions.insert(
                            fact.event_id.to_string(),
                            arkret_sdk::CommittedEventRef {
                                stream_ref: commit.stream_ref.clone(),
                                stream_position: commit.stream_position,
                                commit_id: commit.commit_id.clone(),
                                event_id: fact.event_id.clone(),
                            },
                        );
                    } else {
                        branch.needs_review.insert(full.event.event_id.to_string());
                    }
                }
            }
            branch.through = head.clone();
        }
        Ok(())
    }

    pub(crate) fn direct_revision_needs_review(
        &self,
        realm: &arkret_sdk::RealmId,
        source: &arkret_sdk::EventId,
        device: &arkret_sdk::DeviceId,
    ) -> bool {
        self.cached.direct_device_comparisons.values().any(|row| {
            let DirectStart::Confirmed(branch) = &row.start else {
                return false;
            };
            &row.local_device == device
                && row.signed.core.request.realm_id == *realm
                && (branch.needs_review.contains(source.as_str())
                    || branch.revisions.contains_key(source.as_str()))
        })
    }

    pub(crate) fn comparison_for_revision(
        &self,
        realm: &arkret_sdk::RealmId,
        source: &arkret_sdk::EventId,
        device: &arkret_sdk::DeviceId,
    ) -> Option<(ContactComparison, Option<ContactIntroduction>)> {
        let stream = arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        if self.realm_detail_invalidated(realm.as_str()) {
            return None;
        }
        let key = serde_json::to_string(&stream).ok()?;
        let live = self.cached.verified_commit_stream_cursors.get(&key)?;
        let anchor = self.cached.verified_commit_stream_anchors.get(&key)?;
        if anchor.stream_ref != stream
            || anchor.commit_id != live.commit_id
            || anchor.stream_position != live.stream_position
            || self.stream_head(&stream).is_some_and(|seen| {
                seen.stream_position > live.stream_position
                    || (seen.stream_position == live.stream_position && &seen != live)
            })
        {
            return None;
        }
        self.cached
            .direct_device_comparisons
            .values()
            .filter_map(|row| {
                let DirectStart::Confirmed(branch) = &row.start else {
                    return None;
                };
                let reference = branch.revisions.get(source.as_str())?;
                (&row.local_device == device
                    && row.signed.core.request.realm_id == *realm
                    && branch.start.stream_ref == stream
                    && &branch.through == live
                    && reference.stream_ref == stream
                    && &reference.event_id == source
                    && reference.stream_position > branch.start.stream_position
                    && reference.stream_position <= live.stream_position)
                    .then_some(row)
            })
            .max_by_key(|row| {
                (
                    row.introduction.is_none(),
                    row.signed.core.request.expires_at,
                )
            })
            .map(|row| (row.signed.clone(), row.introduction.clone()))
    }

    pub(crate) fn direct_conversation_peer(
        &self,
        realm: &str,
    ) -> Option<arkret_sdk::contact_operations::ContactPeer> {
        self.cached.direct_conversation_peers.get(realm).cloned()
    }
    pub(crate) fn save_direct_conversation_peer(
        &mut self,
        realm: String,
        peer: arkret_sdk::contact_operations::ContactPeer,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        if self.cached.direct_conversation_peers.get(&realm) != Some(&peer) {
            if let Some(account) = self.active_authority()
                && let Some(previous) = self.cached.direct_conversation_peers.get(&realm)
            {
                crate::mls::direct_binding::invalidate_query(&account, previous);
            }
            self.cached.direct_message_contexts.remove(&realm);
            self.cached.direct_conversation_peers.insert(realm, peer);
            self.flush()?;
        }
        Ok(())
    }
    pub(crate) fn set_direct_message_context(
        &mut self,
        realm: String,
        context: Option<DirectMessageContext>,
    ) {
        match context {
            Some(context) => {
                self.cached.direct_message_contexts.insert(realm, context);
            }
            None => {
                self.cached.direct_message_contexts.remove(&realm);
            }
        }
        while self.cached.direct_message_contexts.len() > 64 {
            let Some(key) = self
                .cached
                .direct_message_contexts
                .iter()
                .min_by_key(|(_, value)| value.query_sequence)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.cached.direct_message_contexts.remove(&key);
        }
    }
    pub(crate) fn invalidate_direct_message_peer(
        &mut self,
        account: &arkret_sdk::AccountId,
        peer: &arkret_sdk::contact_operations::ContactPeer,
    ) {
        let peers = &self.cached.direct_conversation_peers;
        self.cached
            .direct_message_contexts
            .retain(|realm, context| &context.account != account || peers.get(realm) != Some(peer));
    }
    pub(crate) fn direct_message_context(
        &self,
        realm: &str,
        actor: &arkret_sdk::ActorId,
    ) -> Option<DirectMessageContext> {
        self.direct_authoring_context(realm, actor)
            .filter(|context| !context.structure_only)
    }

    pub(crate) fn direct_structure_context(
        &self,
        realm: &str,
        actor: &arkret_sdk::ActorId,
    ) -> Option<DirectMessageContext> {
        let context = self.direct_authoring_context(realm, actor)?;
        let view = self.current_product_view()?;
        view.entries_for(realm)?;
        if context.authority_source
            != arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
            || !self.current_product_view_ready(realm)
            || !view.complete_joined_members().ok()??.contains(actor)
        {
            return None;
        }
        Some(context)
    }

    fn direct_authoring_context(
        &self,
        realm: &str,
        actor: &arkret_sdk::ActorId,
    ) -> Option<DirectMessageContext> {
        let context = self.cached.direct_message_contexts.get(realm)?;
        if actor.as_account_id() != Some(&context.account)
            || self.active_authority().as_ref() != Some(&context.account)
            || context.session_epoch != crate::identity::device_directory::session_cache_epoch()
            || !self.cached.direct_conversation_peers.contains_key(realm)
        {
            return None;
        }
        Some(context.clone())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    fn account(station: &str) -> arkret_sdk::AccountId {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:direct-test.example").unwrap(),
            arkret_sdk::DidCoreId::new(format!("ak:did_core:web:{station}.example")).unwrap(),
        )
    }
    #[test]
    fn signed_direct_exchange_retains_both_local_challenges_and_defers_an_unavailable_cut() {
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/final-conformance-closure-fixture.json",
        )
        .unwrap();
        let sample = &fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["vector"] == "ak.vector.contact.device_verification.v1")
            .unwrap()["samples"][0]["comparison"];
        let signed =
            arkret_models_collaboration::contact_trust::ContactComparison::from_canonical_bytes(
                &crate::canonical::canonical_json_bytes(sample).unwrap(),
            )
            .unwrap();
        let request = &signed.core.request;
        for (local, peer, nonce) in [
            (&request.reader, &request.peer, &request.challenge),
            (&request.peer, &request.reader, &signed.core.peer_challenge),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("direct.json");
            let mut store = LocalStateStore::with_path(path.clone());
            store
                .write_root(&RootIndex {
                    active_profile_id: Some("direct".into()),
                    known_profiles: vec![AccountIndexEntry {
                        profile_id: "direct".into(),
                        authority: local.account_id.clone(),
                    }],
                    ..Default::default()
                })
                .unwrap();
            store.ensure_cached_loaded();
            store
                .save_direct_conversation_peer(
                    request.realm_id.to_string(),
                    arkret_sdk::contact_operations::ContactPeer::Human {
                        account_id: peer.account_id.clone(),
                    },
                )
                .unwrap();
            store
                .cached
                .accepted_human_contact_principals
                .insert(peer.account_id.principal_id.to_string());
            let _barrier = store
                .record_comparison_at(
                    local,
                    signed.clone(),
                    request.expires_at - jiff::SignedDuration::from_secs(1),
                )
                .unwrap();
            drop(store);
            let mut reopened = LocalStateStore::with_path(path);
            reopened.ensure_cached_loaded();
            let saved = reopened
                .cached
                .direct_device_comparisons
                .get(nonce.as_str())
                .unwrap();
            assert_eq!(saved.local_device, local.device_id);
            assert_eq!(saved.signed, signed);
            assert_eq!(saved.start, DirectStart::Pending);
            if local == &request.reader {
                let response = &fixture["cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["vector"] == "ak.vector.contact.device_verification.v1")
                    .unwrap()["samples"][0]["response"]["verification"];
                let intro: ContactIntroduction = serde_json::from_value(response.clone()).unwrap();
                let q = &intro.core.request;
                let at = q.expires_at - jiff::SignedDuration::from_secs(5);
                assert!(reopened.independent_contact_pair(q, local).is_none());
                let cut = arkret_sdk::CommitStreamHead {
                    stream_ref: arkret_sdk::StreamRef::Realm {
                        realm_id: request.realm_id.clone(),
                    },
                    stream_position: 50,
                    commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
                };
                reopened
                    .cached
                    .direct_device_comparisons
                    .get_mut(nonce.as_str())
                    .unwrap()
                    .start = DirectStart::confirmed(cut.clone());
                assert_eq!(
                    reopened.independent_contact_pair(q, local),
                    Some(signed.clone())
                );
                // Accepted contacts are deliberately absent after restart.
                // Keep the gate closed until the contact projection refreshes.
                assert!(
                    reopened
                        .record_contact_evidence(local, signed.clone(), Some(intro.clone()), at)
                        .is_err()
                );
                reopened
                    .cached
                    .accepted_human_contact_principals
                    .insert(peer.account_id.principal_id.to_string());
                let mut forged = intro.clone();
                forged.candidate_signature = forged.approver_signature.clone();
                assert!(
                    reopened
                        .record_contact_evidence(local, signed.clone(), Some(forged), at)
                        .is_err()
                );
                assert!(
                    reopened
                        .accept_introduction(
                            local,
                            q,
                            &q.reader.device_authorize_event_id,
                            intro.clone()
                        )
                        .is_err()
                );
                let _write = reopened
                    .record_contact_evidence(local, signed.clone(), Some(intro.clone()), at)
                    .unwrap();
                assert!(
                    reopened
                        .record_contact_evidence(local, signed.clone(), Some(intro.clone()), at)
                        .is_err()
                );
                let replacement = reopened
                    .cached
                    .direct_device_comparisons
                    .get_mut(q.challenge.as_str())
                    .unwrap();
                assert_eq!(replacement.introduction.as_ref(), Some(&intro));
                assert_eq!(replacement.start, DirectStart::Pending);
                replacement.start = DirectStart::confirmed(cut);
                let mut transitive = q.clone();
                transitive.peer = intro.core.candidate.clone();
                assert!(
                    reopened
                        .independent_contact_pair(&transitive, local)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn direct_result_survives_pending_refresh_but_not_account_or_peer_changes() {
        // Session cache mutations share the signer/scope tests' process-wide fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let path = std::env::temp_dir().join(format!(
            "inkson-dc-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = LocalStateStore::with_path(path);
        let authority = account("station");
        store
            .write_root(&RootIndex {
                active_profile_id: Some("direct".into()),
                known_profiles: vec![AccountIndexEntry {
                    profile_id: "direct".into(),
                    authority: authority.clone(),
                }],
                ..Default::default()
            })
            .unwrap();
        store.ensure_cached_loaded();
        let peer = arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: account("peer-station"),
        };
        let realm = "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI";
        store
            .save_direct_conversation_peer(realm.into(), peer.clone())
            .unwrap();
        use arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose;
        assert_eq!(
            store.realm_collaboration_role(realm),
            Some(WindowStartRealmPurpose::DirectConversation)
        );
        store.save_realm_collaboration_role(realm, Some(WindowStartRealmPurpose::Collaboration));
        assert_eq!(
            store.realm_collaboration_role(realm),
            Some(WindowStartRealmPurpose::Collaboration)
        );
        store.save_realm_collaboration_role(realm, None);
        let sequence = crate::mls::direct_binding::begin_query(&authority, &peer).unwrap();
        let reference = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [7; 32]);
        store.set_direct_message_context(
            realm.into(),
            Some(DirectMessageContext {
                account: authority.clone(),
                session_epoch: crate::identity::device_directory::session_cache_epoch(),
                query_sequence: sequence,
                authority_source: arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                authority_event_ref: reference.clone(),
                main_strand_id: arkret_sdk::StrandId::from_event_id(&reference),
                group_state_ref: reference,
                structure_only: false,
            }),
        );
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
                .is_some()
        );
        let actor = arkret_sdk::ActorId::account(authority.clone());
        let mut normal = store.direct_message_context(realm, &actor).unwrap();
        let mut suspended = normal.clone();
        suspended.structure_only = true;
        store.set_direct_message_context(realm.into(), Some(suspended.clone()));
        assert!(store.direct_message_context(realm, &actor).is_none());
        assert!(store.direct_structure_context(realm, &actor).is_none());
        let row = |selector: serde_json::Value, value: serde_json::Value| {
            serde_json::from_value::<arkret_wire::CurrentState>(serde_json::json!({
                "selector": selector,
                "revision": {"commit_id": "ak:stream_commit:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq", "stream_position": 1},
                "value": value
            })).unwrap()
        };
        let rows = vec![
            row(
                serde_json::json!({"kind": "realm_profile"}),
                serde_json::json!({"title": "Direct"}),
            ),
            row(
                serde_json::json!({"kind": "realm_settings"}),
                serde_json::json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}),
            ),
            row(
                serde_json::json!({"kind": "member_state", "actor_id": actor}),
                serde_json::json!({"membership": "join"}),
            ),
            row(
                serde_json::json!({"kind": "member_state", "actor_id": arkret_sdk::ActorId::account(account("peer-station"))}),
                serde_json::json!({"membership": "leave"}),
            ),
        ];
        store
            .install_current_product_view(
                crate::current_projection::RealmCurrentView::new(realm, rows.clone(), false)
                    .unwrap(),
            )
            .unwrap();
        assert!(
            store.direct_structure_context(realm, &actor).is_none(),
            "a partial roster never grants structural authority"
        );
        store
            .install_current_product_view(
                crate::current_projection::RealmCurrentView::new(realm, rows.clone(), true)
                    .unwrap(),
            )
            .unwrap();
        assert!(
            store.direct_structure_context(realm, &actor).is_some(),
            "the joined actor retains structure when its peer leaves"
        );
        assert!(
            store.direct_message_context(realm, &actor).is_none(),
            "structural authority does not reopen Messages"
        );
        let mut left = rows.clone();
        let arkret_wire::CurrentState::Value { value, .. } = &mut left[2];
        *value = serde_json::json!({"membership": "leave"});
        store
            .install_current_product_view(
                crate::current_projection::RealmCurrentView::new(realm, left, true).unwrap(),
            )
            .unwrap();
        assert!(
            store.direct_structure_context(realm, &actor).is_none(),
            "the author that left cannot use the stable pair binding"
        );
        store
            .install_current_product_view(
                crate::current_projection::RealmCurrentView::new(realm, rows, true).unwrap(),
            )
            .unwrap();
        suspended.authority_source =
            arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1;
        store.set_direct_message_context(realm.into(), Some(suspended));
        assert!(
            store.direct_structure_context(realm, &actor).is_none(),
            "bootstrap does not grant structure"
        );
        normal.structure_only = false;
        store.set_direct_message_context(realm.into(), Some(normal));
        crate::identity::device_directory::fence_device_refresh();
        let mut retained = store
            .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
            .expect("device directory refresh does not replace the Direct session");
        crate::identity::device_directory::reset_session_cache();
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
                .is_none(),
            "the same account cannot reuse a Direct context after session replacement"
        );
        retained.session_epoch = crate::identity::device_directory::session_cache_epoch();
        store.set_direct_message_context(realm.into(), Some(retained));
        assert!(
            store
                .direct_message_context(
                    realm,
                    &arkret_sdk::ActorId::account(account("another-station"))
                )
                .is_none()
        );
        let json = serde_json::to_value(&store.cached).unwrap();
        assert!(json.get("direct_message_contexts").is_none());
        assert!(json["direct_conversation_peers"].get(realm).is_some());
        let refresh_sequence = crate::mls::direct_binding::begin_query(&authority, &peer).unwrap();
        assert!(!crate::mls::direct_binding::query_is_current(
            &authority, &peer, sequence
        ));
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
                .is_some()
        );
        store.invalidate_direct_message_peer(&account("another-station"), &peer);
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
                .is_some()
        );
        store.invalidate_direct_message_peer(&authority, &peer);
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority.clone()))
                .is_none()
        );
        store.set_direct_message_context(
            realm.into(),
            Some(DirectMessageContext {
                account: authority.clone(),
                session_epoch: crate::identity::device_directory::session_cache_epoch(),
                query_sequence: sequence,
                authority_source: arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                authority_event_ref: arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [7; 32],
                ),
                main_strand_id: arkret_sdk::StrandId::from_event_id(
                    &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9; 32]),
                ),
                group_state_ref: arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [8; 32],
                ),
                structure_only: false,
            }),
        );
        store
            .save_direct_conversation_peer(
                realm.into(),
                arkret_sdk::contact_operations::ContactPeer::Human {
                    account_id: account("replacement-peer"),
                },
            )
            .unwrap();
        assert!(!crate::mls::direct_binding::query_is_current(
            &authority,
            &peer,
            refresh_sequence
        ));
        assert!(
            store
                .direct_message_context(realm, &arkret_sdk::ActorId::account(authority))
                .is_none()
        );
    }
}
