use super::*;

impl LocalStateStore {
    // ── Move submission tracking ─────────────────────────────────────────

    /// Record a freshly-submitted Move and its initial state. The
    /// caller records local progress separately from verified effectiveness.
    /// `kind` is a free-form classifier (e.g. `ak.consent.replace`,
    /// `ak.message.create`, `mls_commit`) the UI uses to decorate
    /// pills + icons.
    pub fn record_move_submission(
        &mut self,
        move_id: impl Into<String>,
        realm_id: impl Into<String>,
        kind: impl Into<String>,
        state: MoveSubmissionState,
        reason: Option<String>,
        observed_stream_head: Option<String>,
    ) -> MoveSubmissionRecord {
        self.record_move_submission_with_event_id(
            move_id,
            None,
            realm_id,
            kind,
            state,
            reason,
            observed_stream_head,
        )
    }

    /// Record a submission and its signed Event id when available.
    /// Sync diagnostics are keyed only by that exact Event id.
    pub fn record_move_submission_with_event_id(
        &mut self,
        move_id: impl Into<String>,
        event_id: Option<String>,
        realm_id: impl Into<String>,
        kind: impl Into<String>,
        state: MoveSubmissionState,
        reason: Option<String>,
        observed_stream_head: Option<String>,
    ) -> MoveSubmissionRecord {
        self.save_move_submission(MoveSubmissionRecord {
            move_id: move_id.into(),
            event_id,
            realm_id: realm_id.into(),
            kind: kind.into(),
            state,
            submitted_at: arkret_canonical::Timestamp::now(),
            reason,
            observed_stream_head,
            removal_receipt: None,
        })
    }

    fn save_move_submission(&mut self, record: MoveSubmissionRecord) -> MoveSubmissionRecord {
        self.ensure_cached_loaded();
        self.cached
            .move_submissions
            .insert(record.move_id.clone(), Box::new(record.clone()));
        let _ = self.flush();
        record
    }

    /// Retain the original target and accepted Commit in the same write as
    /// the marker. A missing or mismatched receipt cannot authorize clearing it.
    pub(crate) fn record_pending_member_removal(
        &mut self,
        realm: &str,
        target: &str,
        membership: arkret_wire::MembershipState,
        outcome: &crate::models::EventSubmissionProgress,
        watch: Option<Arc<RemovalObservation>>,
    ) {
        let receipt = outcome.commit.as_ref().and_then(|commit| {
            if outcome.status != garth::SendQueueStatus::Committed
                || commit.event_ref.as_str() != outcome.event_id
                || commit.stream_position == 0
                || !matches!(&commit.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id.as_str() == realm)
                || !matches!(membership, arkret_wire::MembershipState::Leave | arkret_wire::MembershipState::Ban)
            {
                return None;
            }
            let target = serde_json::from_str(target).ok()?;
            let history = watch.as_ref().and_then(|watch| self.observed_removal_history(watch, realm, &target, commit.stream_position));
            Some(RemovalReceipt {
                history, target,
                membership,
                revision: arkret_wire::CurrentRevision {
                    commit_id: commit.commit_id.clone(),
                    stream_position: commit.stream_position,
                },
            })
        });
        self.save_move_submission(MoveSubmissionRecord {
            move_id: format!("mls-binding:{}", outcome.event_id),
            event_id: Some(outcome.event_id.clone()),
            realm_id: realm.to_owned(),
            kind: "mls_member_remove".into(),
            state: MoveSubmissionState::PendingMlsBinding,
            submitted_at: arkret_canonical::Timestamp::now(),
            reason: Some(
                "epoch_update_required: membership frontier changed; MLS Remove commit required"
                    .into(),
            ),
            observed_stream_head: receipt
                .as_ref()
                .map(|proof| format!("realm/{realm}@{}", proof.revision.stream_position)),
            removal_receipt: receipt,
        });
    }

    fn move_submission_lookup_key(&self, event_id: &str) -> Option<String> {
        if self.cached.move_submissions.contains_key(event_id) {
            return Some(event_id.to_owned());
        }
        self.cached
            .move_submissions
            .iter()
            .find(|(_, record)| record.event_id.as_deref() == Some(event_id))
            .map(|(key, _)| key.clone())
    }

    /// Fold one authority submission outcome into the tracked Move.
    ///
    /// The governance Station's `StreamCommit` (or its typed rejection) is the
    /// only state source: there is no per-Event "state" field on a sync
    /// projection to read, and a Move that has not been committed stays
    /// pending. `PendingMlsBinding` is preserved because it is a local
    /// send-gate, not a submission verdict.
    pub fn apply_move_submission_result(
        &mut self,
        result: &crate::models::EventSubmissionProgress,
    ) -> bool {
        self.ensure_cached_loaded();
        let Some(record_key) = self.move_submission_lookup_key(&result.event_id) else {
            return false;
        };
        let Some(record) = self.cached.move_submissions.get_mut(&record_key) else {
            return false;
        };
        // A later submission diagnostic cannot replace an accepted membership
        // receipt or release its independent cryptographic send gate.
        if record.kind == "mls_member_remove"
            && record.state == MoveSubmissionState::PendingMlsBinding
        {
            return false;
        }
        record
            .event_id
            .get_or_insert_with(|| result.event_id.clone());
        if let Some(commit) = &result.commit {
            record.observed_stream_head = crate::state::commit_stream_key(&commit.stream_ref)
                .map(|key| format!("{key}@{}", commit.stream_position));
        }
        let state = MoveSubmissionState::from_send_queue_status(result.status);
        if record.state == MoveSubmissionState::PendingMlsBinding
            && state == MoveSubmissionState::Effective
        {
            // The Event committed, but the local MLS gate is still open. Event
            // lifecycle and MLS epoch lifecycle are distinct.
            return false;
        }
        record.state = state;
        record.reason = result.rejection_reason_code.clone();
        let _ = self.flush();
        true
    }

    /// Read all tracked Moves for a specific Realm, sorted by submit
    /// time (newest first). Used by Board / realm_admin pills.
    pub fn move_submissions_for_realm(&self, realm_id: &str) -> Vec<MoveSubmissionRecord> {
        let mut out: Vec<MoveSubmissionRecord> = self
            .load()
            .move_submissions
            .into_values()
            .filter(|record| record.realm_id == realm_id)
            .map(|record| *record)
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.submitted_at));
        out
    }

    /// Read all tracked Moves regardless of Space — used by the
    /// dashboard "everything failing" banner and the recovery flow.
    pub fn all_move_submissions(&self) -> Vec<MoveSubmissionRecord> {
        let mut out: Vec<MoveSubmissionRecord> = self
            .load()
            .move_submissions
            .into_values()
            .map(|record| *record)
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.submitted_at));
        out
    }

    /// True when at least one tracked Move targeting `realm_id` is
    /// stuck on `PendingMlsBinding`. Drives the M7 toast.
    pub fn realm_has_pending_mls_binding(&self, realm_id: &str) -> bool {
        self.move_submissions_for_realm(realm_id)
            .iter()
            .any(|record| record.state == MoveSubmissionState::PendingMlsBinding)
    }

    /// User-facing reason for the newest pending MLS binding in a Realm.
    ///
    /// The binding kind matters: an accepted membership Join requires an MLS
    /// Add, while a Leave/Ban requires an MLS Remove. Callers must not label
    /// the generic state as one proposal type without consulting the tracked
    /// canonical transition.
    pub fn realm_pending_mls_binding_reason(&self, realm_id: &str) -> Option<String> {
        self.move_submissions_for_realm(realm_id)
            .into_iter()
            .find(|record| record.state == MoveSubmissionState::PendingMlsBinding)
            .map(|record| {
                record.reason.unwrap_or_else(|| {
                    "epoch_update_required: membership frontier changed; MLS commit required"
                        .to_owned()
                })
            })
    }

    pub(crate) fn pending_removal_receipts<'a>(
        &'a self,
        realm: &'a str,
    ) -> impl Iterator<Item = &'a RemovalReceipt> {
        self.cached
            .move_submissions
            .values()
            .filter(move |row| row.pending_removal_in(realm))
            .filter_map(|row| row.removal_receipt.as_ref())
    }

    pub(crate) fn update_pending_removal_receipts(
        &mut self,
        realm: &str,
        update: impl Fn(&mut RemovalReceipt),
    ) {
        self.cached.move_submissions.for_each_mut(|_, row| {
            if row.pending_removal_in(realm)
                && let Some(receipt) = row.removal_receipt.as_mut()
            {
                update(receipt);
            }
        });
    }

    pub(crate) fn has_pending_member_removal(&self, realm: &str) -> bool {
        self.cached
            .move_submissions
            .values()
            .any(|record| record.pending_removal_in(realm))
    }

    pub(crate) fn pending_removal_reconciliation(&self, realm: &str, group: &str) -> bool {
        let marker = format!("mls-removal:{realm}:{group}");
        self.cached.move_submissions.values().any(|record| {
            record.pending_removal_in(realm)
                && (record.move_id == marker || record.removal_receipt.is_some())
        })
    }

    /// Called only after the durable gate and the installed private roster
    /// agree. Different membership changes may be at different positions.
    pub(crate) fn resolve_removal_reconciliation(&mut self, realm: &str, group: &str) -> bool {
        self.ensure_cached_loaded();
        let Some(view) = self.current_product_view().filter(|view| {
            view.realm_id == realm && view.complete_cut && self.current_product_view_ready(realm)
        }) else {
            return false;
        };
        let marker = format!("mls-removal:{realm}:{group}");
        let resolved: Vec<_> = self
            .cached
            .move_submissions
            .iter()
            .filter(|&(key, record)| {
                key == &record.move_id
                    && record.pending_removal_in(realm)
                    && (key == &marker || record.removal_covered_by(&view, self))
            })
            .map(|(key, _)| key.clone())
            .collect();
        if resolved.is_empty() {
            return false;
        }
        let before = self.cached.move_submissions.clone();
        for key in resolved {
            if let Some(record) = self.cached.move_submissions.get_mut(&key) {
                record.state = MoveSubmissionState::Effective;
                record.reason = None;
            }
        }
        if self.flush().is_err() {
            self.cached.move_submissions = before;
            return false;
        }
        true
    }

    /// Resolve tracked Join transitions after an accepted MLS Add commit has
    /// brought the local group roster into exact agreement with canonical
    /// Realm membership. The reconciliation caller is responsible for that
    /// cryptographic roster check; Event effectiveness alone is insufficient.
    pub fn resolve_member_add_mls_bindings(&mut self, realm_id: &str) -> usize {
        self.ensure_cached_loaded();
        let mut updated = 0;
        self.cached.move_submissions.for_each_mut(|_, record| {
            if record.realm_id == realm_id
                && record.kind == "mls_member_add"
                && record.state == MoveSubmissionState::PendingMlsBinding
            {
                record.state = MoveSubmissionState::Effective;
                record.reason = None;
                updated += 1;
            }
        });
        if updated > 0 {
            let _ = self.flush();
        }
        updated
    }
}

impl MoveSubmissionRecord {
    fn pending_removal_in(&self, realm: &str) -> bool {
        self.realm_id == realm
            && self.kind == "mls_member_remove"
            && self.state == MoveSubmissionState::PendingMlsBinding
    }

    fn removal_covered_by(
        &self,
        view: &crate::current_projection::RealmCurrentView,
        store: &LocalStateStore,
    ) -> bool {
        let (Some(receipt), Some(event), Some(head)) = (
            &self.removal_receipt,
            &self.event_id,
            view.realm_stream_position,
        ) else {
            return false;
        };
        if self.move_id != format!("mls-binding:{event}")
            || receipt.revision.stream_position == 0
            || head < receipt.revision.stream_position
            || self.observed_stream_head.as_ref()
                != Some(&format!(
                    "realm/{}@{}",
                    view.realm_id, receipt.revision.stream_position
                ))
        {
            return false;
        }
        // Matching rosters can both be stale. A later Join requires the
        // verified exclusion and Add lineage through this exact current.
        view.entries.iter().any(|entry| {
            let arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MemberState { actor_id },
                revision,
                value,
            } = entry
            else {
                return false;
            };
            if actor_id != &receipt.target || revision.stream_position > head {
                return false;
            }
            let Ok(row) = serde_json::from_value::<arkret_wire::MemberStateValue>(value.clone())
            else {
                return false;
            };
            if row.membership == arkret_wire::MembershipState::Join {
                let Some(history) = &receipt.history else {
                    return false;
                };
                let Some((join, added_at)) = &history.admission else {
                    return false;
                };
                let Ok(realm_id) = arkret_sdk::RealmId::new(&view.realm_id) else {
                    return false;
                };
                let scope = arkret_sdk::ScopeRef::Realm { realm_id };
                return revision.commit_id == *join
                    && receipt.revision.stream_position < revision.stream_position
                    && revision.stream_position < *added_at
                    && receipt.revision.stream_position < history.excluded_at
                    && history.excluded_at < *added_at
                    && *added_at <= history.position
                    && history.position <= head
                    && store
                        .current_mls_group_for_scope(&scope)
                        .is_some_and(|current| {
                            current.epoch == history.epoch
                                && current.current_mls_commit_event_ref == history.event
                        });
            }
            matches!(
                row.membership,
                arkret_wire::MembershipState::Leave | arkret_wire::MembershipState::Ban
            ) && ((revision == &receipt.revision && row.membership == receipt.membership)
                || revision.stream_position > receipt.revision.stream_position)
        })
    }
}
