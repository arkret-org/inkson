use super::*;

const MAX_HISTORICAL_MLS_AUTHOR_STATES: usize = 32;

fn historical_mls_state_key(effective_scope_key: &str, group_id: &str, epoch: u64) -> String {
    format!("{epoch:020}\u{1f}{effective_scope_key}\u{1f}{group_id}")
}

fn prune_historical_mls_author_states(state: &mut ClientLocalState) {
    while state.mls_historical_group_state_refs.len() > MAX_HISTORICAL_MLS_AUTHOR_STATES
        || state.mls_historical_checkpoints.len() > MAX_HISTORICAL_MLS_AUTHOR_STATES
    {
        let oldest = state
            .mls_historical_group_state_refs
            .keys()
            .chain(state.mls_historical_checkpoints.keys())
            .min()
            .cloned();
        let Some(oldest) = oldest else {
            break;
        };
        state.mls_historical_group_state_refs.remove(&oldest);
        state.mls_historical_checkpoints.remove(&oldest);
    }
}

fn attach_group_state_ref_to_snapshot(
    state: &mut ClientLocalState,
    effective_scope_key: &str,
    record: &MlsGroupStateRefRecord,
) -> bool {
    let Some(snapshot) = state.mls_local_checkpoints.get_mut(effective_scope_key) else {
        return false;
    };
    if snapshot.group_id != record.group_id
        || snapshot.epoch != record.epoch
        || snapshot.group_state_event_id.as_ref() == Some(&record.event_id)
    {
        return false;
    }
    snapshot.group_state_event_id = Some(record.event_id.clone());
    true
}

impl LocalStateStore {
    /// Reserve the original intent before its first network request. A second
    /// caller or a resumed operation must use the same canonical request.
    pub(crate) fn reserve_recovery_scope_intent(
        &mut self,
        account: &arkret_sdk::AccountId,
        inventory: &arkret_models_crypto::ContentRecoveryInventory,
        entry: &arkret_models_crypto::ContentRecoveryInventoryEntry,
        digest: &arkret_sdk::Hash,
    ) -> anyhow::Result<(
        arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
        LocalStatePersistBarrier,
    )> {
        use arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody;
        self.ensure_cached_loaded();
        anyhow::ensure!(
            self.active_authority().as_ref() == Some(account)
                && inventory.replacement.actor_id.as_account_id() == Some(account)
                && inventory.entries.contains(entry)
                && arkret_crypto::content_history::recovery_inventory_digest(inventory)? == *digest,
            "recovery scope intent is outside the active account's prepared inventory"
        );
        let key = arkret_sdk::canonical::canonical_sha256(&(
            &inventory.authorization_event_ref,
            &entry.effective_scope,
            &entry.genesis_event_ref,
        ))?;
        if let Some(held) = self.cached.recovery_scope_intents.get(&key) {
            held.validate()?;
            anyhow::ensure!(
                held.inventory_digest == *digest
                    && held.authorization_event_ref == inventory.authorization_event_ref
                    && held.effective_scope == entry.effective_scope
                    && held.genesis_event_ref == entry.genesis_event_ref,
                "recovery scope intent conflicts with its durable original"
            );
            return Ok((held.clone(), self.begin_durable_flush()?));
        }
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|err| anyhow::anyhow!("getrandom nonce: {err}"))?;
        let request = ContentRecoveryScopeCleanupRequestBody {
            authorization_event_ref: inventory.authorization_event_ref.clone(),
            inventory_digest: digest.clone(),
            effective_scope: entry.effective_scope.clone(),
            genesis_event_ref: entry.genesis_event_ref.clone(),
            nonce_base64url: arkret_sdk::canonical::base64url_encode(nonce),
        };
        request.validate()?;
        self.cached
            .recovery_scope_intents
            .insert(key, request.clone());
        Ok((request, self.begin_durable_flush()?))
    }

    pub(crate) fn roster_history_tasks(
        &self,
    ) -> Vec<crate::mls::roster_history::RosterHistoryTask> {
        self.load().mls_roster_histories.values().cloned().collect()
    }

    pub(crate) fn roster_history_frozen(
        &self,
        scope: &arkret_sdk::ScopeRef,
        epoch: Option<u64>,
    ) -> bool {
        use crate::mls::roster_history::RosterHistoryPhase;
        self.load().mls_roster_histories.values().any(|task| {
            task.scope() == scope
                && (matches!(
                    task.phase,
                    RosterHistoryPhase::Frozen(_) | RosterHistoryPhase::Suspended(_)
                ) || task.verify_installation().is_err())
                && epoch.is_none_or(|value| value >= task.installation.target_epoch)
        })
    }

    pub(crate) fn persist_roster_history_progress(
        &mut self,
        mut task: crate::mls::roster_history::RosterHistoryTask,
    ) -> Result<Option<LocalStatePersistBarrier>, String> {
        self.ensure_cached_loaded();
        if self.active_authority().as_ref() != Some(&task.account) || self.current_reset_required()
        {
            return Err("roster history account changed before persistence".into());
        }
        let key = task.key()?;
        let Some(current) = self.cached.mls_roster_histories.get(&key) else {
            return Ok(None);
        };
        use crate::mls::roster_history::RosterHistoryPhase;
        if !matches!(current.phase, RosterHistoryPhase::Pending) {
            return Ok(None);
        }
        if current.revision != task.revision {
            if !matches!(
                task.phase,
                RosterHistoryPhase::Frozen(_) | RosterHistoryPhase::Suspended(_)
            ) {
                return Ok(None);
            }
            let phase = task.phase;
            let conflict = task.conflicting_claim;
            task = current.clone();
            task.phase = phase;
            task.conflicting_claim = conflict;
        }
        task.revision = task
            .revision
            .checked_add(1)
            .ok_or("roster history revision exhausted")?;
        if matches!(
            task.phase,
            RosterHistoryPhase::Frozen(_) | RosterHistoryPhase::Suspended(_)
        ) {
            self.historical_content_rosters
                .freeze_roster_scope(task.scope(), task.installation.target_epoch);
        }
        self.cached.mls_roster_histories.insert(key, task);
        self.begin_durable_flush()
            .map(Some)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn observe_roster_claims(
        &mut self,
        scope: &arkret_sdk::ScopeRef,
        claims: &std::collections::BTreeMap<String, crate::mls::roster_history::ClaimEvidence>,
    ) -> Result<Option<(LocalStatePersistBarrier, bool)>, String> {
        use crate::mls::roster_history::RosterHistoryPhase;
        self.ensure_cached_loaded();
        let mut updated = false;
        let mut frozen = false;
        let selected = self
            .cached
            .mls_roster_histories
            .iter()
            .filter(|(_, task)| task.scope() == scope)
            .map(|(key, task)| (key.clone(), task.clone()))
            .collect::<Vec<_>>();
        for (key, mut task) in selected {
            if matches!(
                task.phase,
                RosterHistoryPhase::Frozen(_) | RosterHistoryPhase::Suspended(_)
            ) {
                frozen = true;
                continue;
            }
            if claims
                .iter()
                .all(|(claim, digest)| task.claims.get(claim) == Some(digest))
            {
                continue;
            }
            if task.observe_claims(claims.clone()).is_err() {
                self.historical_content_rosters
                    .freeze_roster_scope(task.scope(), task.installation.target_epoch);
                frozen = true;
            }
            task.revision = task
                .revision
                .checked_add(1)
                .ok_or("roster history revision exhausted")?;
            self.cached.mls_roster_histories.insert(key, task);
            updated = true;
        }
        if updated || frozen {
            return self
                .begin_durable_flush()
                .map(|barrier| Some((barrier, frozen)))
                .map_err(|e| e.to_string());
        }
        Ok(None)
    }

    // ── MLS group state persistence ─────────────────────────────────

    /// Install the group a Welcome joined together with the signed
    /// `keypackages/consume` command its endpoint owes for it, in one durable
    /// flush (device-lifecycle.md §9, decision 0121). The command is sent
    /// only after a durable read confirms the tuple. An interrupted or failed
    /// write retains its exact staged intent for retry, never an owed command.
    pub(crate) fn install_accepted_mls_welcome(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        accepted_event_id: &arkret_sdk::EventId,
        consume: &arkret_sdk::RecipientMlsDurableReceipt,
        single_use: bool,
        roster_history: Option<crate::mls::roster_history::RosterHistoryTask>,
    ) -> Result<LocalStatePersistBarrier, String> {
        self.ensure_cached_loaded();
        let history_key = roster_history
            .as_ref()
            .map(|task| {
                if task.scope() != effective_scope
                    || task.installation.target_commit_event_ref != *accepted_event_id
                    || task.installation.target_epoch != envelope.epoch
                    || self.active_authority().as_ref() != Some(&task.account)
                {
                    return Err(
                        "roster verification task differs from the accepted checkpoint".to_owned(),
                    );
                }
                let key = task.key()?;
                if self.cached.mls_roster_histories.contains_key(&key) {
                    return Err(
                        "roster installation already has a durable verification task".to_owned(),
                    );
                }
                Ok(key)
            })
            .transpose()?;
        let claim_id = consume.claim_id.as_str().to_owned();
        let signed = arkret_sdk::canonical::canonical_json_string(consume)
            .map_err(|error| format!("KeyPackage consume command encoding: {error}"))?;
        let digest = consume.welcome_digest.to_string();
        if let Some(installed) = self.cached.mls_installed_welcomes.get(&claim_id) {
            if installed.digest != digest {
                return Err("claim already installed a different Welcome".into());
            }
            return self
                .begin_durable_flush()
                .map_err(|error| error.to_string());
        }
        if self
            .cached
            .mls_pending_keypackage_consumes
            .get(&claim_id)
            .is_some_and(|pending| pending != &signed)
        {
            return Err("claim already has a different signed consume intent".into());
        }
        self.absorb_mls_receive_overlay();
        validate_checkpoint_group(&envelope.group_id)?;
        let scope_key = mls_scope_checkpoint_key(effective_scope)?;
        if self
            .cached
            .mls_local_checkpoints
            .get(&scope_key)
            .is_some_and(|current| current.epoch > envelope.epoch)
        {
            let key = historical_mls_state_key(&scope_key, &envelope.group_id, envelope.epoch);
            if self
                .cached
                .mls_historical_group_state_refs
                .get(&key)
                .is_some_and(|record| record.event_id != *accepted_event_id)
            {
                return Err("late Welcome conflicts with the accepted historical epoch".into());
            }
            let mut historical = envelope;
            historical.group_state_event_id = Some(accepted_event_id.clone());
            let record = MlsGroupStateRefRecord {
                group_id: historical.group_id.clone(),
                epoch: historical.epoch,
                event_id: accepted_event_id.clone(),
            };
            self.cached
                .mls_historical_group_state_refs
                .insert(key.clone(), record);
            // Preserve any existing receive ratchet at this accepted epoch.
            if !matches!(effective_scope, arkret_sdk::ScopeRef::Call { .. })
                && !self.cached.mls_historical_checkpoints.contains_key(&key)
            {
                self.cached
                    .mls_historical_checkpoints
                    .insert(key, historical);
            }
        } else {
            self.stage_accepted_mls_transition(effective_scope, envelope, accepted_event_id)?;
        }
        self.cached
            .mls_installed_welcomes
            .insert(claim_id.clone(), MlsInstalledWelcome { digest, single_use });
        self.cached
            .mls_pending_keypackage_consumes
            .insert(claim_id, signed);
        if let Some((key, task)) = history_key.zip(roster_history) {
            self.cached.mls_roster_histories.insert(key, task);
        }
        self.begin_durable_flush()
            .map_err(|error| error.to_string())
    }

    pub(crate) fn installed_welcome_matches(
        &self,
        delivery: &arkret_wire::MlsWelcomeDelivery,
    ) -> Result<bool, String> {
        let state = self.load();
        let claim = delivery.keypackage_claim_ref.as_str();
        let digest = delivery
            .durable_receipt_digest()
            .map_err(|error| error.to_string())?;
        let observed = if let Some(value) = state.mls_installed_welcomes.get(claim) {
            value.digest.clone()
        } else if let Some(value) = state.mls_pending_keypackage_consumes.get(claim) {
            let original: arkret_sdk::RecipientMlsDurableReceipt =
                serde_json::from_str(value).map_err(|error| error.to_string())?;
            original.welcome_digest.to_string()
        } else {
            return Ok(false);
        };
        if observed != digest.as_str() {
            return Err("claim replay differs from the installed Welcome".into());
        }
        Ok(true)
    }

    pub(crate) fn installed_single_use_claim(&self, claim_id: &str) -> bool {
        self.load()
            .mls_installed_welcomes
            .get(claim_id)
            .is_some_and(|proof| proof.single_use)
    }

    pub(crate) fn has_staged_keypackage_consumes(&self) -> bool {
        !self.load().mls_pending_keypackage_consumes.is_empty()
    }

    /// Every durably owed `keypackages/consume` command, exactly as signed.
    #[cfg(test)]
    pub(crate) fn pending_keypackage_consumes(
        &self,
    ) -> anyhow::Result<Vec<(String, arkret_sdk::RecipientMlsDurableReceipt)>> {
        let Some(state) = self.durable_mls_account_state(None)? else {
            return Ok(Vec::new());
        };
        state
            .mls_pending_keypackage_consumes
            .iter()
            .map(|(claim_id, signed)| {
                let request = serde_json::from_str(signed)?;
                Ok((claim_id.clone(), request))
            })
            .collect()
    }

    /// Drop one owed consume command, settled by its Station or never made
    /// durable, and flush.
    pub(crate) fn forget_pending_keypackage_consume(
        &mut self,
        claim_id: &str,
    ) -> Result<LocalStatePersistBarrier, String> {
        self.ensure_cached_loaded();
        self.cached.mls_pending_keypackage_consumes.remove(claim_id);
        self.begin_durable_flush()
            .map_err(|error| error.to_string())
    }

    /// Install one Station-accepted MLS transition: the provider state the
    /// installer produced for it, and the accepted Event that materialized the
    /// exact `(group, epoch)` pair.
    ///
    /// The two writes belong together. A checkpoint without its accepted Event
    /// reference cannot be used as the base of the next transition, and an
    /// Event reference without the checkpoint names state this device cannot
    /// execute. Callers must await the returned barrier before treating the
    /// group as ready, so a crash never exposes a half-installed epoch.
    pub(crate) fn install_accepted_mls_transition(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        accepted_event_id: &arkret_sdk::EventId,
    ) -> Result<LocalStatePersistBarrier, String> {
        self.stage_accepted_mls_transition(effective_scope, envelope, accepted_event_id)?;
        self.begin_durable_flush()
            .map_err(|error| error.to_string())
    }

    fn stage_accepted_mls_transition(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        mut envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        accepted_event_id: &arkret_sdk::EventId,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        envelope.group_state_event_id = Some(accepted_event_id.clone());
        validate_checkpoint_group(&envelope.group_id)?;
        let scope_key = mls_scope_checkpoint_key(effective_scope)?;
        if let Some(current) = self.cached.mls_local_checkpoints.get(&scope_key) {
            if current.group_id == envelope.group_id && current.epoch > envelope.epoch {
                return Err(format!(
                    "refusing to install MLS epoch {} over durable epoch {}",
                    envelope.epoch, current.epoch
                ));
            }
            envelope.admission_epoch = current.admission_epoch;
            if !matches!(effective_scope, arkret_sdk::ScopeRef::Call { .. })
                && current.group_id == envelope.group_id
                && current.epoch != envelope.epoch
            {
                self.cached.mls_historical_checkpoints.insert(
                    historical_mls_state_key(&scope_key, &current.group_id, current.epoch),
                    current.clone(),
                );
            }
        }
        let record = MlsGroupStateRefRecord {
            group_id: envelope.group_id.clone(),
            epoch: envelope.epoch,
            event_id: accepted_event_id.clone(),
        };
        if let Some(current) = self.cached.mls_group_state_refs.get(&scope_key) {
            if current.group_id != record.group_id {
                return Err(format!(
                    "MLS group-state group conflict for scope {scope_key}: {} != {}",
                    current.group_id, record.group_id
                ));
            }
            if current.epoch > record.epoch {
                return Err(format!(
                    "MLS group-state rollback for scope {scope_key}: {} < {}",
                    record.epoch, current.epoch
                ));
            }
            if current.epoch == record.epoch && current.event_id != record.event_id {
                return Err(format!(
                    "MLS group-state fork for scope {scope_key} epoch {}",
                    record.epoch
                ));
            }
            if current.epoch < record.epoch {
                let history_key =
                    historical_mls_state_key(&scope_key, &current.group_id, current.epoch);
                self.cached
                    .mls_historical_group_state_refs
                    .insert(history_key, current.clone());
            }
        }
        self.cached
            .mls_local_checkpoints
            .insert(scope_key.clone(), envelope);
        self.cached.mls_group_state_refs.insert(scope_key, record);
        prune_historical_mls_author_states(&mut self.cached);
        Ok(())
    }

    /// The authority-signed typed current results of `realm_id` in the
    /// installed product view; empty while no view of that Realm is installed.
    pub(crate) fn realm_current_state_entries(
        &self,
        realm_id: &str,
    ) -> Vec<arkret_wire::CurrentState> {
        self.realm_current_view_entries(realm_id)
            .unwrap_or_default()
    }

    /// The scope's current MLS group state, i.e. the authority-signed evidence
    /// that this scope has an accepted `ak.mls.genesis` and is therefore
    /// irreversibly encrypted. `None` means "not delivered yet", never
    /// "definitely plaintext".
    pub fn current_mls_group_for_scope(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
    ) -> Option<arkret_wire::MlsGroupValue> {
        let realm_id = mls_scope_checkpoint_key(effective_scope.authority_scope()).ok()?;
        let entries = if self.verified_sidecar_inputs(realm_id.as_str()).is_ok() {
            // Private current must reach its own signed stream head. The
            // ordinary product view is not a Sidecar authority source.
            self.verified_sidecar_inputs(realm_id.as_str())
                .ok()?
                .0
                .current_state_entries
        } else {
            self.realm_current_view_entries(realm_id.as_str())?
        };
        crate::current_projection::current_mls_group(&entries, effective_scope)
    }

    /// Persist (or replace) the MLS snapshot envelope for a Realm.
    /// Idempotent: a re-snapshot at the same epoch overwrites the
    /// previous record. The on-disk envelope is opaque to coland —
    /// device-secret-derived encryption keeps the server zero-knowledge
    /// of the underlying group keys.
    pub fn save_mls_checkpoint(
        &mut self,
        realm_id: impl Into<String>,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<(), String> {
        self.save_mls_checkpoint_for_effective_scope(realm_id, envelope)
    }

    pub fn save_mls_checkpoint_for_effective_scope(
        &mut self,
        realm_id: impl Into<String>,

        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<(), String> {
        let realm_id = realm_id.into();
        let scope = mls_realm_scope(&realm_id)?;
        self.save_mls_checkpoint_for_scope(&scope, envelope)
    }

    pub(crate) fn mark_mls_rejection_cleared(
        &mut self,
        event_id: &arkret_sdk::EventId,
        scope: &arkret_sdk::ScopeRef,
        group: &str,
    ) -> Result<(), String> {
        let checkpoint = self
            .mls_checkpoint_for_scope_and_group(scope, group)
            .ok_or_else(|| "cleared MLS checkpoint is missing".to_owned())?;
        self.cached
            .mls_rejection_cleared_checkpoints
            .insert(event_id.to_string(), checkpoint);
        Ok(())
    }

    pub(crate) fn remove_mls_rejection_cleared(&mut self, event_id: &arkret_sdk::EventId) {
        self.cached
            .mls_rejection_cleared_checkpoints
            .remove(event_id.as_str());
    }

    pub(crate) fn mls_rejection_cleared_checkpoint(
        &self,
        event_id: &arkret_sdk::EventId,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        self.load()
            .mls_rejection_cleared_checkpoints
            .get(event_id.as_str())
            .cloned()
    }

    pub fn save_mls_checkpoint_for_scope(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<(), String> {
        self.install_mls_checkpoint_for_scope(effective_scope, envelope)?;
        let _ = self.flush();
        self.persist_e2ee_plaintext_cache_if_ready();
        Ok(())
    }

    /// Signal ciphertext may leave the process only after its post-reservation
    /// checkpoint has crossed the account store's actual commit barrier.
    pub(crate) fn save_signal_mls_checkpoint(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<LocalStatePersistBarrier, String> {
        self.install_mls_checkpoint_for_scope(effective_scope, envelope)?;
        self.begin_durable_flush()
            .map_err(|error| error.to_string())
    }

    pub(crate) fn save_rejected_mls_checkpoint(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        event_id: &arkret_sdk::EventId,
    ) -> Result<(), String> {
        let group = envelope.group_id.clone();
        self.install_mls_checkpoint_for_scope(effective_scope, envelope)?;
        self.mark_mls_rejection_cleared(event_id, effective_scope, &group)
    }

    pub(crate) fn mirror_durable_mls_checkpoint(&self) {
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    fn install_mls_checkpoint_for_scope(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        mut envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<(), String> {
        // Order this write after any decrypt write-backs so the
        // overlay can never shadow it (overlay snapshots always derive from
        // the state this caller just read via `mls_checkpoint_for`).
        self.absorb_mls_receive_overlay();
        validate_checkpoint_group(&envelope.group_id)?;
        let key = mls_scope_checkpoint_key(effective_scope)?;
        if let Some(current) = self.cached.mls_local_checkpoints.get(&key)
            && current.group_id == envelope.group_id
        {
            envelope.admission_epoch = current.admission_epoch;
            // Ratchet/history write-backs do not change the accepted epoch.
            // Re-encrypting the local state must retain its accepted-event
            // anchor even when the auxiliary group-state index is absent.
            if current.epoch == envelope.epoch && envelope.group_state_event_id.is_none() {
                envelope.group_state_event_id = current.group_state_event_id.clone();
            }
        }
        if let Some(record) = self.cached.mls_group_state_refs.get(&key)
            && record.group_id == envelope.group_id
            && record.epoch == envelope.epoch
        {
            envelope.group_state_event_id = Some(record.event_id.clone());
        }
        if let Some(current) = self.cached.mls_local_checkpoints.get(&key)
            && current.group_id == envelope.group_id
            && current.epoch < envelope.epoch
            && !matches!(effective_scope, arkret_sdk::ScopeRef::Call { .. })
        {
            let history_key = historical_mls_state_key(&key, &current.group_id, current.epoch);
            self.cached
                .mls_historical_checkpoints
                .insert(history_key, current.clone());
        }
        self.cached.mls_local_checkpoints.insert(key, envelope);
        prune_historical_mls_author_states(&mut self.cached);
        Ok(())
    }

    /// Look up the latest MLS snapshot envelope for a Realm, if any.
    /// Returns `None` when the Realm has not yet been snapshotted (a
    /// fresh group on this device, or a group that has not committed
    /// yet so there is no state to persist).
    pub fn mls_checkpoint_for(
        &self,
        realm_id: &str,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        self.mls_checkpoint_for_effective_scope(realm_id)
    }

    /// Public receipt coordinates for scheduling ordinary Realm admission.
    pub(crate) fn realm_mls_checkpoint_coordinates(
        &self,
    ) -> BTreeMap<String, (String, u64, Option<arkret_sdk::EventId>)> {
        self.with_mls_receive_fields(|state, overlay| {
            state
                .mls_local_checkpoints
                .iter()
                .chain(overlay.snapshots.iter())
                .filter_map(|(key, checkpoint)| {
                    let scope = mls_realm_scope(&checkpoint.scope_key).ok()?;
                    (mls_scope_checkpoint_key(&scope).ok().as_ref() == Some(key)).then(|| {
                        (
                            checkpoint.scope_key.clone(),
                            (
                                checkpoint.group_id.clone(),
                                checkpoint.epoch,
                                checkpoint.group_state_event_id.clone(),
                            ),
                        )
                    })
                })
                .collect()
        })
    }

    pub fn mls_checkpoint_for_effective_scope(
        &self,
        realm_id: &str,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        let scope = mls_realm_scope(realm_id).ok()?;
        self.mls_checkpoint_for_scope(&scope)
    }

    pub fn mls_checkpoint_for_scope(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        if self.roster_history_frozen(effective_scope, None) {
            return None;
        }
        let key = mls_scope_checkpoint_key(effective_scope).ok()?;
        let prefix = format!("{key}\u{1f}");
        self.with_mls_receive_fields(|state, overlay| {
            overlay
                .snapshots
                .get(&key)
                .or_else(|| state.mls_local_checkpoints.get(&key))
                .cloned()
                .or_else(|| {
                    if matches!(effective_scope, arkret_sdk::ScopeRef::Realm { .. }) {
                        state
                            .mls_local_checkpoints
                            .iter()
                            .filter(|(candidate, _)| !overlay.snapshots.contains_key(*candidate))
                            .chain(overlay.snapshots.iter())
                            .filter(|(candidate, _)| candidate.starts_with(&prefix))
                            .max_by(|(left_key, left), (right_key, right)| {
                                left.epoch
                                    .cmp(&right.epoch)
                                    .then_with(|| left_key.cmp(right_key))
                            })
                            .map(|(_, snapshot)| snapshot.clone())
                    } else {
                        None
                    }
                })
        })
    }

    fn durable_mls_account_state(
        &self,
        scope_key: Option<&str>,
    ) -> anyhow::Result<Option<ClientLocalState>> {
        let namespace = self.effective_account_key();
        anyhow::ensure!(
            self.cached_account_key
                .as_deref()
                .is_none_or(|cached| cached == namespace),
            "active account changed before the durable MLS checkpoint read"
        );
        let mut state = ClientLocalState::default();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let backend = self.account_record_backend()?;
            let expected = self.committed_account_checkpoint(&namespace)?;
            if let Some(key) = scope_key {
                state.mls_local_checkpoints = account_store::committed_map(
                    &backend,
                    &namespace,
                    "mls_snapshots",
                    Some(key),
                    &expected,
                )?;
            } else {
                state.mls_pending_keypackage_consumes = account_store::committed_map(
                    &backend,
                    &namespace,
                    "mls_pending_keypackage_consumes",
                    None,
                    &expected,
                )?;
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            anyhow::ensure!(
                crate::secure_key_store::wasm_secure_store_ready(),
                "secure account store is not ready"
            );
            let Some(cached) = account_store::browser::cached(&namespace) else {
                return Ok(None);
            };
            let committed = cached
                .last_committed
                .lock()
                .map_err(|_| anyhow::anyhow!("committed MLS checkpoint lock poisoned"))?;
            if let Some(key) = scope_key {
                if let Some(checkpoint) = committed.state.mls_local_checkpoints.get(key) {
                    state
                        .mls_local_checkpoints
                        .insert(key.to_owned(), checkpoint.clone());
                }
                let prefix = format!("{key}\u{1f}");
                for (key, checkpoint) in committed
                    .state
                    .mls_local_checkpoints
                    .range(prefix.clone()..format!("{prefix}~"))
                {
                    state
                        .mls_local_checkpoints
                        .insert(key.clone(), checkpoint.clone());
                }
            } else {
                state.mls_pending_keypackage_consumes =
                    committed.state.mls_pending_keypackage_consumes.clone();
            }
        }

        Ok(Some(state))
    }

    /// Read committed provider state, excluding the live cache and queued writes.
    pub(crate) fn durable_mls_checkpoint_for_scope(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope>> {
        let key = mls_scope_checkpoint_key(scope).map_err(anyhow::Error::msg)?;
        let Some(state) = self.durable_mls_account_state(Some(&key))? else {
            return Ok(None);
        };

        let prefix = format!("{key}\u{1f}");
        Ok(state.mls_local_checkpoints.get(&key).cloned().or_else(|| {
            matches!(scope, arkret_sdk::ScopeRef::Realm { .. })
                .then(|| {
                    state
                        .mls_local_checkpoints
                        .iter()
                        .filter(|(candidate, _)| candidate.starts_with(&prefix))
                        .max_by_key(|(_, snapshot)| snapshot.epoch)
                        .map(|(_, snapshot)| snapshot.clone())
                })
                .flatten()
        }))
    }

    pub fn mls_checkpoint_for_scope_and_group(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
        group_id: &str,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        if self.roster_history_frozen(effective_scope, None) {
            return None;
        }
        validate_checkpoint_group(group_id).ok()?;
        let key = mls_scope_checkpoint_key(effective_scope).ok()?;
        self.with_mls_receive_fields(|state, overlay| {
            overlay
                .snapshots
                .get(&key)
                .or_else(|| state.mls_local_checkpoints.get(&key))
                .filter(|snapshot| snapshot.group_id == group_id)
                .cloned()
        })
    }

    #[cfg(test)]
    pub(crate) fn staged_mls_checkpoint_for_scope_and_group(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
        group_id: &str,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        self.mls_checkpoint_for_scope_and_group(effective_scope, group_id)
    }

    pub fn historical_mls_checkpoint_for_scope(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
        group_id: &str,
        epoch: u64,
    ) -> Option<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        if self.roster_history_frozen(effective_scope, Some(epoch)) {
            return None;
        }
        validate_checkpoint_group(group_id).ok()?;
        let scope_key = mls_scope_checkpoint_key(effective_scope).ok()?;
        let history_key = historical_mls_state_key(&scope_key, group_id, epoch);
        self.with_unoverlaid_account_fields(|state| {
            state
                .mls_historical_checkpoints
                .get(&history_key)
                .filter(|snapshot| snapshot.group_id == group_id && snapshot.epoch == epoch)
                .cloned()
        })
    }

    /// Snapshot of every persisted MLS envelope. Used by the boot
    /// path to rehydrate every known Realm's group in one pass and by
    /// device-recovery flows to enumerate the encrypted snapshots that
    /// can be restored for this device.
    pub fn mls_local_checkpoints(
        &self,
    ) -> BTreeMap<String, garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
        self.load()
            .mls_local_checkpoints
            .into_iter()
            .filter(|(_, checkpoint)| {
                arkret_sdk::CallId::new(checkpoint.scope_key.as_str()).is_err()
            })
            .collect()
    }

    /// Retain public transition references for capture provenance. Private
    /// Call epochs are neither recoverable chat keys nor historical ratchets.
    pub(super) fn retire_terminal_call_epoch(
        &mut self,
        event: &arkret_sdk::Event,
    ) -> Result<bool, String> {
        if event.kind != arkret_sdk::EventKind::CallState {
            return Ok(false);
        }
        let payload: arkret_sdk::CallStatePayload = serde_json::from_value(
            serde_json::Value::Object(event.payload.clone().into_iter().collect()),
        )
        .map_err(|e| e.to_string())?;
        let Some(transition) = payload.state_transition else {
            return Ok(false);
        };
        use arkret_sdk::CallLifecycleState::*;
        if !matches!(transition.to, Ended | Missed | Cancelled | Failed) {
            return Ok(false);
        }
        let scope = arkret_sdk::ScopeRef::call(event.scope_ref.clone(), payload.call_id)
            .map_err(|e| e.to_string())?;
        let key = mls_scope_checkpoint_key(&scope)?;
        let group = scope.canonical_mls_group_id().map_err(|e| e.to_string())?;
        self.absorb_mls_receive_overlay();
        if self
            .cached
            .mls_local_checkpoints
            .get(&key)
            .is_some_and(|c| c.group_id != group.as_str())
        {
            return Err("Call retirement differs from installed private scope".into());
        }
        let mut changed = self.cached.mls_local_checkpoints.remove(&key).is_some();
        changed |= self.cached.mls_genesis_emitted.remove(&key).is_some();
        changed |= self
            .cached
            .mls_rejection_cleared_checkpoints
            .remove(&key)
            .is_some();
        changed |= self
            .cached
            .mls_receive_recovery_checkpoints
            .remove(&key)
            .is_some();
        for (history_key, snapshot) in self.cached.mls_historical_checkpoints.clone() {
            if snapshot.group_id == group.as_str() {
                self.cached.mls_historical_checkpoints.remove(&history_key);
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Test-only scenario helper: drop the persisted MLS snapshot for a
    /// Realm scope (rotate/leave simulation) so receive-chain tests can
    /// verify behaviour without group state.
    #[cfg(test)]
    pub(crate) fn drop_mls_checkpoint_for_test(&mut self, realm_id: &str) {
        self.absorb_mls_receive_overlay();
        let Ok(scope) = mls_realm_scope(realm_id) else {
            return;
        };
        let Ok(key) = mls_scope_checkpoint_key(&scope) else {
            return;
        };
        let dropped = self.cached.mls_local_checkpoints.remove(&key).is_some()
            | self
                .cached
                .mls_receive_recovery_checkpoints
                .remove(&key)
                .is_some();
        if dropped {
            let _ = self.flush();
        }
    }

    // Retained content decryption never mutates a private MLS checkpoint.
    // The overlay also carries checkpoint state for independent MLS transitions.

    /// Serialize local presentation-cache installation for concurrent views.
    pub fn mls_decrypt_serial_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock_mls_decrypt_serial()
    }

    /// Read an optional local presentation cache by the exact envelope digest.
    /// Retained roots allow the original to be opened again without this cache.
    pub fn mls_decrypted_plaintext_for(
        &self,
        realm_id: &str,
        payload_digest: &str,
    ) -> Option<Vec<u8>> {
        use base64::Engine as _;
        let encoded = self.with_mls_receive_fields(|state, overlay| {
            overlay
                .plaintexts
                .get(realm_id)
                .and_then(|entries| entries.get(payload_digest))
                .or_else(|| {
                    state
                        .mls_decrypted_plaintext
                        .get(realm_id)?
                        .get(payload_digest)
                })
                .cloned()
        })?;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .ok()
    }

    /// Cache locally authored bytes for rendering; retained roots remain the
    /// independent cryptographic history path, including own-author originals.
    pub(crate) fn retain_authored_mls_plaintext(
        &mut self,
        realm_id: &str,
        payload_digest: &arkret_sdk::Hash,
        plaintext: &[u8],
    ) -> anyhow::Result<()> {
        use base64::Engine as _;
        self.absorb_mls_receive_overlay();
        self.cached
            .mls_decrypted_plaintext
            .entry(realm_id.to_owned())
            .or_default()
            .insert(
                payload_digest.to_string(),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(plaintext),
            );
        self.flush()?;
        self.persist_e2ee_plaintext_cache_if_ready();
        Ok(())
    }

    /// The caller has consumed this exact original through a sealed accepted
    /// page. Persist only the bytes locally; they mint no portable authority.
    pub(crate) fn retain_encrypted_original(&self, original: &arkret_sdk::Event) {
        let Ok(bytes) = arkret_sdk::canonical::canonical_json_bytes(original) else {
            return;
        };
        let Ok(serialized) = String::from_utf8(bytes) else {
            return;
        };
        let Ok(key) = original.scope_ref.effective_scope_key() else {
            return;
        };
        self.lock_mls_receive_overlay()
            .encrypted_originals
            .entry(key.to_owned())
            .or_default()
            .insert(original.event_id.clone(), serialized);
        // These fields are excluded from account records. Their durable
        // writer is the protected cache, independently of account deltas.
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    pub(crate) fn encrypted_original(
        &self,
        realm: &str,
        id: &arkret_sdk::EventId,
    ) -> Option<arkret_sdk::Event> {
        self.with_mls_receive_fields(|state, overlay| {
            if let Some(full) = state.history_exchange_originals.get(id)
                && full.event.scope_ref.effective_scope_key().ok() == Some(realm)
            {
                return Some(full.event.clone());
            }
            let serialized = overlay
                .encrypted_originals
                .get(realm)
                .and_then(|entries| entries.get(id))
                .or_else(|| {
                    state
                        .encrypted_originals
                        .get(realm)
                        .and_then(|entries| entries.get(id))
                })?;
            serde_json::from_str::<arkret_sdk::Event>(serialized)
                .ok()
                .filter(|original| {
                    original.event_id == *id
                        && original.scope_ref.effective_scope_key().ok() == Some(realm)
                })
        })
    }

    pub(crate) fn encrypted_originals_for(&self, realm: &str) -> Vec<arkret_sdk::Event> {
        self.with_mls_receive_fields(|state, overlay| {
            let mut originals = state
                .encrypted_originals
                .get(realm)
                .cloned()
                .unwrap_or_default();
            if let Some(entries) = overlay.encrypted_originals.get(realm) {
                originals.extend(entries.clone());
            }
            // The accepted-page transaction retains source ciphertext before
            // its shared cursor advances. Async post-commit presentation work
            // may be cancelled without making a source disappear on restart.
            for full in state.history_exchange_originals.values().filter(|full| {
                full.event.scope_ref.effective_scope_key().ok() == Some(realm)
                    && !matches!(
                        full.event.kind,
                        arkret_sdk::EventKind::MlsHistoryRequest
                            | arkret_sdk::EventKind::MlsHistoryGrant
                    )
            }) {
                if let Ok(serialized) = serde_json::to_string(&full.event) {
                    originals.insert(full.event.event_id.clone(), serialized);
                }
            }
            originals
                .into_iter()
                .filter_map(|(id, serialized)| {
                    serde_json::from_str::<arkret_sdk::Event>(&serialized)
                        .ok()
                        .filter(|original| {
                            original.event_id == id
                                && original.scope_ref.effective_scope_key().ok() == Some(realm)
                        })
                })
                .collect()
        })
    }

    /// Retain decrypted presentation bytes without rewriting group state.
    pub(crate) fn retain_decrypted_content(
        &self,
        realm_id: &str,
        payload_digest: &str,
        plaintext: &[u8],
    ) {
        use base64::Engine as _;
        self.lock_mls_receive_overlay()
            .plaintexts
            .entry(realm_id.to_owned())
            .or_default()
            .insert(
                payload_digest.to_owned(),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(plaintext),
            );
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    // Local checkpoint-overlay fixtures exercise atomic persistence separately
    // from application content. Production content cannot call this old path.
    #[cfg(test)]
    pub fn advance_mls_receive_chain(
        &self,
        realm_id: &str,
        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        payload_digest: &str,
        plaintext: &[u8],
    ) {
        self.advance_mls_receive_chain_for_effective_scope(
            realm_id,
            envelope,
            payload_digest,
            plaintext,
        );
    }

    #[cfg(test)]
    pub fn advance_mls_receive_chain_for_effective_scope(
        &self,
        realm_id: &str,

        envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        payload_digest: &str,
        plaintext: &[u8],
    ) {
        let Ok(scope) = mls_realm_scope(realm_id) else {
            return;
        };
        self.advance_mls_receive_chain_for_scope(&scope, envelope, payload_digest, plaintext);
    }

    #[cfg(test)]
    pub fn advance_mls_receive_chain_for_scope(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
        mut envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
        payload_digest: &str,
        plaintext: &[u8],
    ) {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(plaintext);
        if validate_checkpoint_group(&envelope.group_id).is_err() {
            return;
        }
        let Ok(scope_key) = mls_scope_checkpoint_key(effective_scope) else {
            return;
        };
        let previous_snapshot =
            self.mls_checkpoint_for_scope_and_group(effective_scope, &envelope.group_id);
        if previous_snapshot
            .as_ref()
            .is_some_and(|previous| previous.epoch == envelope.epoch)
        {
            // Application decrypt advances only the receive ratchet. Keep the
            // already verified Event anchor for this exact group and epoch;
            // encrypt_state() creates a new envelope with that field empty.
            envelope.group_state_event_id = self
                .mls_group_state_ref_for_scope(effective_scope, &envelope.group_id, envelope.epoch)
                .ok();
        }
        let Ok(realm_id) = mls_scope_checkpoint_key(effective_scope) else {
            return;
        };
        {
            let mut overlay = self.lock_mls_receive_overlay();
            if let Some(previous_snapshot) = previous_snapshot {
                overlay
                    .recovery_snapshots
                    .entry(scope_key.clone())
                    .or_insert(previous_snapshot);
            }
            overlay.snapshots.insert(scope_key, envelope);
            overlay
                .plaintexts
                .entry(realm_id)
                .or_default()
                .insert(payload_digest.to_owned(), encoded);
        }
        // Persist NOW (merged via `effective_state_for_persist`). Failures
        // are latched into `persist_health` like every other persist; the
        // overlay still holds the advancement in memory so the session
        // itself never regresses.
        let _ = self.flush();
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    /// True once a `ak.mls.genesis` event has been submitted for this Realm.
    pub fn mls_genesis_emitted_for(&self, realm_id: &str) -> bool {
        self.mls_genesis_emitted_for_effective_scope(realm_id)
    }

    pub fn mls_genesis_emitted_for_effective_scope(&self, realm_id: &str) -> bool {
        let Ok(scope) = mls_realm_scope(realm_id) else {
            return false;
        };
        self.mls_genesis_emitted_for_scope(&scope)
    }

    pub fn mls_genesis_emitted_for_scope(&self, effective_scope: &arkret_sdk::ScopeRef) -> bool {
        let Ok(key) = mls_scope_checkpoint_key(effective_scope) else {
            return false;
        };
        let emitted = &self.load().mls_genesis_emitted;
        if emitted.contains(&key) {
            return true;
        }
        if matches!(effective_scope, arkret_sdk::ScopeRef::Realm { .. }) {
            let prefix = format!("{key}\u{1f}");
            return emitted
                .iter()
                .any(|candidate| candidate.starts_with(&prefix));
        }
        false
    }

    /// Record that a `ak.mls.genesis` event has been submitted for this
    /// Realm so it is never re-emitted (idempotent).
    pub fn mark_mls_genesis_emitted(&mut self, realm_id: impl Into<String>) -> Result<(), String> {
        self.mark_mls_genesis_emitted_for_effective_scope(realm_id)
    }

    pub fn mark_mls_genesis_emitted_for_effective_scope(
        &mut self,
        realm_id: impl Into<String>,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let realm_id = realm_id.into();
        let key = mls_effective_scope_checkpoint_key(&realm_id)?;
        if self.cached.mls_genesis_emitted.insert(key).is_none() {
            let _ = self.flush();
        }
        Ok(())
    }

    pub(crate) fn mark_mls_genesis_emitted_for_effective_scope_with_event(
        &mut self,
        realm_id: impl Into<String>,

        genesis_event_id: &arkret_sdk::EventId,
    ) -> Result<LocalStatePersistBarrier, String> {
        let realm_id = realm_id.into();
        let scope = mls_realm_scope(&realm_id)?;
        self.mark_mls_genesis_emitted_for_scope_with_event(&scope, genesis_event_id)
    }

    pub(crate) fn mark_mls_genesis_emitted_for_scope_with_event(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        genesis_event_id: &arkret_sdk::EventId,
    ) -> Result<LocalStatePersistBarrier, String> {
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        let scope_key = mls_scope_checkpoint_key(effective_scope)?;
        // A Sidecar scope keys its state per group, and the accepted genesis
        // names the group whose snapshot this device already holds.
        let scoped_key = if self.cached.mls_local_checkpoints.contains_key(&scope_key) {
            Some(scope_key.clone())
        } else if matches!(effective_scope, arkret_sdk::ScopeRef::Realm { .. }) {
            let prefix = format!("{scope_key}\u{1f}");
            self.cached
                .mls_local_checkpoints
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .max_by_key(|(_, snapshot)| snapshot.epoch)
                .map(|(key, _)| key.clone())
        } else {
            None
        };
        let scoped_key = scoped_key.ok_or_else(|| {
            "Sidecar MLS genesis persistence requires an existing group snapshot".to_owned()
        })?;
        let snapshot = self
            .cached
            .mls_local_checkpoints
            .get(&scoped_key)
            .cloned()
            .ok_or_else(|| {
                "accepted MLS Genesis publication requires its private checkpoint".to_owned()
            })?;
        if snapshot.epoch > 0 {
            let current = self
                .cached
                .mls_group_state_refs
                .get(&scoped_key)
                .ok_or_else(|| "later MLS epoch has no accepted state reference".to_owned())?;
            if current.group_id != snapshot.group_id
                || current.epoch != snapshot.epoch
                || snapshot.group_state_event_id.as_ref() != Some(&current.event_id)
            {
                return Err("later MLS epoch is not bound to its accepted state reference".into());
            }
        } else {
            let record = MlsGroupStateRefRecord {
                group_id: snapshot.group_id.clone(),
                epoch: 0,
                event_id: genesis_event_id.clone(),
            };
            if self
                .cached
                .mls_group_state_refs
                .get(&scoped_key)
                .is_some_and(|current| current != &record)
            {
                return Err(
                    "accepted MLS Genesis conflicts with the installed state reference".into(),
                );
            }
            if self.cached.mls_group_state_refs.get(&scoped_key) != Some(&record) {
                self.cached
                    .mls_group_state_refs
                    .insert(scoped_key.clone(), record.clone());
            }
            attach_group_state_ref_to_snapshot(&mut self.cached, &scoped_key, &record);
        }
        self.cached.mls_genesis_emitted.insert(scoped_key);
        self.persist_e2ee_plaintext_cache_if_ready();
        self.begin_durable_flush()
            .map_err(|error| error.to_string())
    }

    /// Remove a creator-side Genesis completion marker after the authenticated
    /// Station authoritatively reports that no accepted Genesis exists.
    ///
    /// This is intentionally limited to an epoch-0 Realm snapshot and refuses
    /// to discard a transition that the accepted-artifact consumer has made
    /// durable. Callers must perform the remote absence check before entering
    /// this local repair boundary.
    pub(crate) fn clear_unaccepted_creator_mls_genesis(
        &mut self,
        realm_id: &str,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let scope = mls_realm_scope(realm_id)?;
        let key = mls_scope_checkpoint_key(&scope)?;
        let snapshot = self
            .cached
            .mls_local_checkpoints
            .get(&key)
            .ok_or_else(|| "cannot repair a missing creator MLS snapshot".to_owned())?;
        if snapshot.epoch != 0 {
            return Err("refusing to repair creator MLS state beyond epoch 0".to_owned());
        }
        // The scope's own current MLS group state is the authority on whether a
        // Genesis was accepted. Repair is only ever the removal of an
        // unaccepted local marker, never the discarding of a transition the
        // Station has already committed.
        if self.current_mls_group_for_scope(&scope).is_some() {
            return Err("refusing to discard an accepted creator MLS transition".to_owned());
        }

        let mut changed = self.cached.mls_genesis_emitted.remove(&key).is_some();
        changed |= self.cached.mls_group_state_refs.remove(&key).is_some();
        if let Some(snapshot) = self.cached.mls_local_checkpoints.get_mut(&key)
            && snapshot.group_state_event_id.take().is_some()
        {
            changed = true;
        }
        if changed {
            self.flush().map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Resolve the only valid MLS group-state reference for an exact local
    /// `(effective scope, group, epoch)` snapshot.
    pub fn mls_group_state_ref_for_effective_scope(
        &self,
        realm_id: &str,

        group_id: &str,
        epoch: u64,
    ) -> Result<arkret_sdk::EventId, String> {
        let scope = mls_realm_scope(realm_id)?;
        self.mls_group_state_ref_for_scope(&scope, group_id, epoch)
    }

    pub fn mls_group_state_ref_for_scope(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
        group_id: &str,
        epoch: u64,
    ) -> Result<arkret_sdk::EventId, String> {
        validate_checkpoint_group(group_id)?;
        let key = mls_scope_checkpoint_key(effective_scope)?;
        let record = self.with_mls_receive_fields(|state, overlay| {
            state
                .mls_group_state_refs
                .get(&key)
                .filter(|record| record.group_id == group_id && record.epoch == epoch)
                .cloned()
                .or_else(|| {
                    let history_key = historical_mls_state_key(&key, group_id, epoch);
                    state
                        .mls_historical_group_state_refs
                        .get(&history_key)
                        .cloned()
                })
                .or_else(|| {
                    overlay
                        .snapshots
                        .get(&key)
                        .or_else(|| state.mls_local_checkpoints.get(&key))
                        .filter(|snapshot| snapshot.group_id == group_id && snapshot.epoch == epoch)
                        .and_then(|snapshot| {
                            snapshot.group_state_event_id.clone().map(|event_id| {
                                MlsGroupStateRefRecord {
                                    group_id: snapshot.group_id.clone(),
                                    epoch: snapshot.epoch,
                                    event_id,
                                }
                            })
                        })
                })
                .or_else(|| {
                    let history_key = historical_mls_state_key(&key, group_id, epoch);
                    state
                        .mls_historical_checkpoints
                        .get(&history_key)
                        .filter(|snapshot| snapshot.group_id == group_id && snapshot.epoch == epoch)
                        .and_then(|snapshot| {
                            snapshot.group_state_event_id.clone().map(|event_id| {
                                MlsGroupStateRefRecord {
                                    group_id: snapshot.group_id.clone(),
                                    epoch: snapshot.epoch,
                                    event_id,
                                }
                            })
                        })
                })
        });
        let record = record.ok_or_else(|| {
            format!(
                "accepted MLS group-state Event is unavailable for scope {key} at epoch {epoch}"
            )
        })?;
        if record.group_id != group_id || record.epoch != epoch {
            return Err(format!(
                "accepted MLS group-state Event does not match group {group_id} epoch {epoch}"
            ));
        }
        Ok(record.event_id)
    }

    /// The installed product view's answer about `effective_scope`'s MLS
    /// activation.
    ///
    /// The view is read from the durable current index; its `mls_group`
    /// absence answers only when it was read at a complete verified cut. A
    /// Realm without such a view is [`ScopeMlsCurrent::Unknown`], never
    /// plaintext. New application bodies are gated by
    /// [`crate::mls::send_gate`], which reads the durable index directly.
    ///
    /// [`ScopeMlsCurrent::Unknown`]: crate::current_projection::ScopeMlsCurrent::Unknown
    pub(crate) fn installed_scope_mls_current(
        &self,
        effective_scope: &arkret_sdk::ScopeRef,
    ) -> crate::current_projection::ScopeMlsCurrent {
        self.current_product_view()
            .map(|view| view.scope_mls_current(effective_scope))
            .unwrap_or(crate::current_projection::ScopeMlsCurrent::Unknown)
    }

    /// Installed groups behind their own verified public current. Unknown
    /// scopes remain pending; enumeration grants no membership or send right.
    pub(crate) fn mls_scopes_needing_tail_recovery(&self) -> Vec<arkret_sdk::ScopeRef> {
        self.installed_mls_scopes()
            .into_iter()
            .filter(|scope| {
                let Some(current) = self.current_mls_group_for_scope(scope) else {
                    return false;
                };
                let Ok(group_id) = scope.canonical_mls_group_id() else {
                    return false;
                };
                self.mls_checkpoint_for_scope_and_group(scope, group_id.as_str())
                    .is_some_and(|base| {
                        base.group_state_event_id.is_some() && base.epoch < current.epoch
                    })
            })
            .collect()
    }

    /// Native scope keys do not encode a parent Realm. A Call additionally
    /// needs the verified parent scope, which can only come from its current.
    fn installed_mls_scopes(&self) -> Vec<arkret_sdk::ScopeRef> {
        use arkret_sdk::{CurrentSelector, CurrentState, ScopeRef};
        let state = self.load();
        let current = self.current_product_view();
        let call_scopes = current
            .iter()
            .flat_map(|view| view.entries.iter())
            .chain(
                state
                    .verified_sidecar_current
                    .values()
                    .flat_map(|snapshot| snapshot.current_state_entries.iter()),
            )
            .filter_map(|row| match row {
                CurrentState::Value {
                    selector:
                        CurrentSelector::MlsGroup {
                            scope_ref: scope @ ScopeRef::Call { call_id, .. },
                        },
                    ..
                } => Some((call_id.as_str(), scope)),
                _ => None,
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        state
            .mls_local_checkpoints
            .iter()
            .filter_map(|(key, checkpoint)| {
                let native = checkpoint.scope_key.as_str();
                let scope = if let Ok(realm_id) = arkret_sdk::RealmId::new(native) {
                    ScopeRef::Realm { realm_id }
                } else {
                    (*call_scopes.get(native)?).clone()
                };
                let group = scope.canonical_mls_group_id().ok()?;
                (group.as_str() == checkpoint.group_id
                    && &mls_scope_checkpoint_key(&scope).ok()? == key)
                    .then_some(scope)
            })
            .collect()
    }

    /// Advance the canonical group-state reference after the matching genesis
    /// or commit Event has been accepted. Rollback and same-epoch forks fail
    /// closed and never overwrite the known winning reference.
    pub fn record_mls_group_state_ref_for_effective_scope(
        &mut self,
        realm_id: impl Into<String>,

        group_id: &str,
        epoch: u64,
        event_id: arkret_sdk::EventId,
    ) -> Result<(), String> {
        let realm_id = realm_id.into();
        let scope = mls_realm_scope(&realm_id)?;
        self.record_mls_group_state_ref_for_scope(&scope, group_id, epoch, event_id)
    }

    pub fn record_mls_group_state_ref_for_scope(
        &mut self,
        effective_scope: &arkret_sdk::ScopeRef,
        group_id: &str,
        epoch: u64,
        event_id: arkret_sdk::EventId,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        validate_checkpoint_group(group_id)?;
        let key = mls_scope_checkpoint_key(effective_scope)?;
        if let Some(current) = self.cached.mls_group_state_refs.get(&key) {
            if current.group_id != group_id {
                return Err(format!(
                    "MLS group-state group conflict for scope {key}: {} != {group_id}",
                    current.group_id
                ));
            }
            if epoch < current.epoch {
                return Err(format!(
                    "MLS group-state rollback for scope {key}: {epoch} < {}",
                    current.epoch
                ));
            }
            if epoch == current.epoch {
                if current.event_id != event_id {
                    return Err(format!(
                        "MLS group-state fork for scope {key} epoch {epoch}"
                    ));
                }
                let current = current.clone();
                if attach_group_state_ref_to_snapshot(&mut self.cached, &key, &current) {
                    self.flush()
                        .map_err(|error| format!("persist MLS group-state reference: {error}"))?;
                }
                return Ok(());
            }
            let history_key = historical_mls_state_key(&key, &current.group_id, current.epoch);
            self.cached
                .mls_historical_group_state_refs
                .insert(history_key, current.clone());
        }
        let record = MlsGroupStateRefRecord {
            group_id: group_id.to_owned(),
            epoch,
            event_id,
        };
        self.cached
            .mls_group_state_refs
            .insert(key.clone(), record.clone());
        attach_group_state_ref_to_snapshot(&mut self.cached, &key, &record);
        prune_historical_mls_author_states(&mut self.cached);
        self.flush()
            .map_err(|error| format!("persist MLS group-state reference: {error}"))
    }

    /// X5.1 — persist the author's own plaintext for an encrypted private
    /// strand field into the local-only sidecar. `field_path` is the dotted
    /// private patch path (e.g. `"body"`, `"synthesis"`); `plaintext` is
    /// the JSON-serialized patch value the writer encrypted. Empty values
    /// are removed rather than stored so a cleared field doesn't keep a
    /// stale plaintext around (consistent with the `unset` write path).
    ///
    /// This data NEVER leaves the device — it is the only place the
    /// author's own encrypted content survives a re-projection, since the
    /// author can never decrypt their own MLS ciphertext.
    pub fn save_private_plaintext(
        &mut self,
        realm_id: &str,
        strand_id: &str,
        field_path: &str,
        plaintext: &str,
    ) {
        let realm_id = realm_id.trim();
        let strand_id = strand_id.trim();
        let field_path = field_path.trim();
        if realm_id.is_empty() || strand_id.is_empty() || field_path.is_empty() {
            return;
        }
        self.ensure_cached_loaded();
        let mut changed = false;
        if plaintext.is_empty() {
            // Cleared field: drop the sidecar entry (and prune empty maps).
            if let Some(strands) = self.cached.mls_private_plaintext.get_mut(realm_id)
                && let Some(fields) = strands.get_mut(strand_id)
            {
                if fields.remove(field_path).is_some() {
                    changed = true;
                }
                if fields.is_empty() {
                    strands.remove(strand_id);
                }
            }
            if let Some(strands) = self.cached.mls_private_plaintext.get(realm_id)
                && strands.is_empty()
            {
                self.cached.mls_private_plaintext.remove(realm_id);
            }
        } else {
            let slot = self
                .cached
                .mls_private_plaintext
                .entry(realm_id.to_owned())
                .or_default()
                .entry(strand_id.to_owned())
                .or_default()
                .entry(field_path.to_owned())
                .or_default();
            if *slot != plaintext {
                *slot = plaintext.to_owned();
                changed = true;
            }
        }
        if changed {
            let _ = self.flush();
            self.persist_e2ee_plaintext_cache_if_ready();
        }
    }

    /// X5.1 — read back a single author-owned plaintext field from the
    /// local sidecar, if present. Returns `None` when no plaintext was
    /// ever stored for this (Realm, strand, field) — the read path then
    /// falls back to decrypting another member's ciphertext.
    pub fn private_plaintext_for(
        &self,
        realm_id: &str,
        strand_id: &str,
        field_path: &str,
    ) -> Option<String> {
        self.with_unoverlaid_account_fields(|state| {
            state
                .mls_private_plaintext
                .get(realm_id.trim())
                .and_then(|strands| strands.get(strand_id.trim()))
                .and_then(|fields| fields.get(field_path.trim()))
                .filter(|plaintext| !plaintext.is_empty())
                .cloned()
        })
    }

    /// Serialize local presentation-cache fixtures, never a remote archive.
    #[cfg(test)]
    pub fn private_plaintext_snapshot_json(&self) -> Vec<u8> {
        self.with_unoverlaid_account_fields(|state| {
            serde_json::to_vec(&state.mls_private_plaintext).unwrap_or_else(|_| b"{}".to_vec())
        })
    }

    /// Inspect the presentation cache in local persistence tests.
    #[cfg(test)]
    pub fn private_plaintext_is_empty(&self) -> bool {
        self.with_unoverlaid_account_fields(|state| state.mls_private_plaintext.is_empty())
    }

    /// Merge local cache fixtures without overwriting an existing value.
    #[cfg(test)]
    pub fn merge_private_plaintext_map(
        &mut self,
        incoming: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
    ) {
        if incoming.is_empty() {
            return;
        }
        self.ensure_cached_loaded();
        let mut changed = false;
        for (realm_id, strands) in incoming {
            let local_strands = self
                .cached
                .mls_private_plaintext
                .entry(realm_id)
                .or_default();
            for (strand_id, fields) in strands {
                let local_fields = local_strands.entry(strand_id).or_default();
                for (field_path, plaintext) in fields {
                    if plaintext.is_empty() {
                        continue;
                    }
                    // Keep existing local value on conflict; only fill gaps.
                    local_fields.entry(field_path).or_insert_with(|| {
                        changed = true;
                        plaintext
                    });
                }
            }
        }
        if changed {
            let _ = self.flush();
            self.persist_e2ee_plaintext_cache_if_ready();
        }
    }

    /// The receiver's `mls_governance_binding_stale` message for this effective
    /// scope, when its last E2EE application ordinary Event was refused for
    /// governance-Seal coverage (`encryption-and-audit.md` §2.4.1
    /// `epoch_update_required`). `None` means no receiver has reported a
    /// coverage gap.
    pub fn mls_coverage_stale_reason(&self, realm_id: &str) -> Option<String> {
        let key = mls_effective_scope_checkpoint_key(realm_id).ok()?;
        self.load()
            .mls_coverage_stale
            .get(&key)
            .filter(|stale| stale.realm_id == realm_id)
            .map(|stale| stale.reason.clone())
    }

    /// Record a receiver's coverage refusal. Last-writer-wins so the stored
    /// message always names the currently missing governance transitions.
    pub fn record_mls_coverage_stale(
        &mut self,
        realm_id: impl Into<String>,

        reason: &str,
    ) -> Result<(), String> {
        self.ensure_cached_loaded();
        let realm_id = realm_id.into();

        let key = mls_effective_scope_checkpoint_key(&realm_id)?;
        self.cached.mls_coverage_stale.insert(
            key,
            crate::state::types::MlsCoverageStale {
                realm_id,
                reason: reason.to_owned(),
            },
        );
        let _ = self.flush();
        Ok(())
    }

    /// Clear the coverage refusal after an accepted `ak.mls.commit`, or after
    /// verified durable current proves that another accepted transition has
    /// already covered the scope's current key-access revision.
    ///
    /// Cleared on acceptance rather than on a successful resend: the accepted
    /// commit binds the latest projected Security Frontier. If it still was not
    /// enough, the next send is refused again and re-arms the
    /// flag with the receiver's new message — the repair never silently
    /// declares itself finished.
    pub fn clear_mls_coverage_stale(&mut self, realm_id: &str) -> Result<(), String> {
        self.ensure_cached_loaded();
        let key = mls_effective_scope_checkpoint_key(realm_id)?;
        if self.cached.mls_coverage_stale.remove(&key).is_some() {
            let _ = self.flush();
        }
        Ok(())
    }
}

pub(crate) fn mls_effective_scope_checkpoint_key(realm_id: &str) -> Result<String, String> {
    mls_realm_scope(realm_id).and_then(|scope| mls_scope_checkpoint_key(&scope))
}

pub(crate) use garth::mls::checkpoint_port::{
    scope_checkpoint_key as mls_scope_checkpoint_key, validate_checkpoint_group,
};

fn mls_realm_scope(realm_id: &str) -> Result<arkret_sdk::ScopeRef, String> {
    let realm_id = arkret_sdk::RealmId::new(realm_id.to_owned())
        .map_err(|error| format!("invalid MLS Realm id: {error}"))?;
    Ok(arkret_sdk::ScopeRef::Realm { realm_id })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use serde_json::json;

    use super::LocalStateStore;

    const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

    fn temp_store(name: &str) -> (LocalStateStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "inkson-mls-sidecar-{name}-{}-{}.json",
            std::process::id(),
            arkret_canonical::Timestamp::now().as_nanosecond()
        ));
        (LocalStateStore::with_path(&path), path)
    }

    fn realm_scope() -> arkret_sdk::ScopeRef {
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
        }
    }

    fn event_id(suffix: &str) -> arkret_sdk::EventId {
        arkret_sdk::EventId::new(format!(
            "ak:event:AXBcp13trH3bPXvj0eHppCpGqJZWL9yqE3cf2Tl4{suffix}"
        ))
        .unwrap()
    }

    fn checkpoint(epoch: u64, body: &[u8]) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
        garth::mls::checkpoint::encrypt_state(REALM, "AQID", epoch, body, "test-secret", &[7; 16])
    }

    #[tokio::test]
    async fn recovery_scope_intent_keeps_the_first_nonce_across_restart() {
        use arkret_models_crypto::{
            ContentEndpoint, ContentRecoveryInventory, ContentRecoveryInventoryEntry,
        };
        let (mut store, path) = temp_store("recovery-scope-intent");
        store.switch_test_account("did:web:alice.example");
        let account = store.active_authority().unwrap();
        let actor = arkret_sdk::ActorId::account(account.clone());
        let authorization = event_id("aaaa");
        let entry = ContentRecoveryInventoryEntry {
            effective_scope: realm_scope(),
            genesis_event_ref: event_id("bbbb"),
        };
        let inventory = ContentRecoveryInventory {
            actor_id: actor.clone(),
            replacement: ContentEndpoint {
                actor_id: actor,
                endpoint: arkret_wire::EndpointId::Device {
                    device_id: arkret_sdk::DeviceId::new(
                        "ak:device:01964137-0000-7000-8000-000000000001".to_owned(),
                    )
                    .unwrap(),
                },
                authorization_event_ref: authorization.clone(),
                signature_key_base64url: arkret_sdk::canonical::base64url_encode([7; 32]),
            },
            authorization_event_ref: authorization.clone(),
            pcr_cut: arkret_sdk::CommittedEventRef {
                event_id: authorization,
                commit_id: arkret_sdk::StreamCommitId::from_digest([8; 32]),
                stream_ref: arkret_sdk::StreamRef::Realm {
                    realm_id: arkret_sdk::RealmId::from_event_id(&event_id("cccc")),
                },
                stream_position: 2,
            },
            entries: vec![entry.clone()],
        };
        let digest = arkret_crypto::content_history::recovery_inventory_digest(&inventory).unwrap();
        let (first, flush) = store
            .reserve_recovery_scope_intent(&account, &inventory, &entry, &digest)
            .unwrap();
        flush.wait().await.unwrap();
        drop(store);
        let mut reopened = LocalStateStore::with_path(&path);
        reopened.switch_test_account("did:web:alice.example");
        let (repeated, flush) = reopened
            .reserve_recovery_scope_intent(&account, &inventory, &entry, &digest)
            .unwrap();
        flush.wait().await.unwrap();
        assert_eq!(repeated, first);
        let mut changed = inventory;
        changed.pcr_cut.stream_position += 1;
        let changed_digest =
            arkret_crypto::content_history::recovery_inventory_digest(&changed).unwrap();
        assert!(
            reopened
                .reserve_recovery_scope_intent(&account, &changed, &entry, &changed_digest)
                .is_err()
        );
    }

    #[test]
    fn field_reads_borrow_only_the_hydrated_active_account() {
        let (mut store, _) = temp_store("borrowed-fields");
        store.ensure_cached_loaded();
        store.with_unoverlaid_account_fields(|state| {
            assert!(std::ptr::eq(state, &store.cached));
        });
        store.with_mls_receive_fields(|state, _| {
            assert!(std::ptr::eq(state, &store.cached));
        });

        store.cached.realm_tree_projections.insert(
            REALM.to_owned(),
            json!({"summary": {"title": "Cached Realm"}}),
        );
        store.cached.mls_private_plaintext.insert(
            REALM.to_owned(),
            imbl::ordmap! {
                "strand".to_owned() => imbl::ordmap! {
                    "body".to_owned() => "author text".to_owned()
                }
            },
        );
        assert!(store.realm_tree_projection(REALM).is_some());
        assert_eq!(
            store.private_plaintext_for(&format!(" {REALM} "), " strand ", " body "),
            Some("author text".to_owned())
        );
        assert!(!store.private_plaintext_is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&store.private_plaintext_snapshot_json())
                .unwrap(),
            json!({REALM: {"strand": {"body": "author text"}}})
        );

        store
            .loaded
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(store.realm_tree_projection(REALM).is_none());
        assert!(
            store
                .private_plaintext_for(REALM, "strand", "body")
                .is_none()
        );
        store
            .loaded
            .store(true, std::sync::atomic::Ordering::Relaxed);
        store.cached_account_key = Some("another-account".to_owned());
        *store.current_view.lock().unwrap() = Some(super::super::CurrentProductView {
            read_grants: None,
            account_key: store.cached_account_key.clone(),
            generation: store.current_generation(),
            view: crate::current_projection::RealmCurrentView {
                realm_id: REALM.to_owned(),
                entries: Vec::new(),
                complete_cut: true,
                realm_stream_position: None,
                since_join_floor: None,
            },
            required_ready: true,
        });
        assert!(store.current_product_view().is_none());
        assert!(!store.current_product_view_ready(REALM));
        store.with_unoverlaid_account_fields(|state| {
            assert!(!std::ptr::eq(state, &store.cached));
        });
        store.with_mls_receive_fields(|state, _| {
            assert!(!std::ptr::eq(state, &store.cached));
        });
        assert!(store.realm_tree_projection(REALM).is_none());
        assert!(
            store
                .private_plaintext_for(REALM, "strand", "body")
                .is_none()
        );
        assert!(store.private_plaintext_is_empty());
    }

    #[test]
    fn receive_field_reads_preserve_overlay_precedence_without_absorbing_it() {
        use base64::Engine as _;
        let (mut store, _) = temp_store("overlay-fields");
        store.ensure_cached_loaded();
        let scope = realm_scope();
        let key = super::mls_scope_checkpoint_key(&scope).unwrap();
        store
            .cached
            .mls_local_checkpoints
            .insert(key.clone(), checkpoint(1, b"base"));
        let historical_key = super::historical_mls_state_key(&key, "AQID", 0);
        store
            .cached
            .mls_historical_checkpoints
            .insert(historical_key, checkpoint(0, b"historical"));
        let encode = |text: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        store.cached.mls_decrypted_plaintext.insert(
            REALM.to_owned(),
            std::collections::BTreeMap::from([
                ("digest".to_owned(), encode(b"base text")),
                ("base-only".to_owned(), encode(b"base only")),
            ])
            .into(),
        );
        let mut advanced = checkpoint(2, b"advanced");
        advanced.group_state_event_id = Some(event_id("bbbb"));
        {
            let mut overlay = store.lock_mls_receive_overlay();
            overlay.snapshots.insert(key.clone(), advanced);
            overlay.plaintexts.insert(
                REALM.to_owned(),
                std::collections::BTreeMap::from([("digest".to_owned(), encode(b"overlay text"))]),
            );
        }
        assert_eq!(store.mls_checkpoint_for_scope(&scope).unwrap().epoch, 2);
        assert_eq!(
            store
                .historical_mls_checkpoint_for_scope(&scope, "AQID", 0)
                .unwrap()
                .epoch,
            0
        );
        assert_eq!(
            store
                .mls_checkpoint_for_scope_and_group(&scope, "AQID")
                .unwrap()
                .epoch,
            2
        );
        assert_eq!(
            store
                .staged_mls_checkpoint_for_scope_and_group(&scope, "AQID")
                .unwrap()
                .epoch,
            2
        );
        assert_eq!(
            store
                .mls_group_state_ref_for_scope(&scope, "AQID", 2)
                .unwrap(),
            event_id("bbbb")
        );
        assert_eq!(
            store.mls_decrypted_plaintext_for(REALM, "digest"),
            Some(b"overlay text".to_vec())
        );
        assert_eq!(
            store.mls_decrypted_plaintext_for(REALM, "base-only"),
            Some(b"base only".to_vec())
        );
        assert!(
            store
                .mls_decrypted_plaintext_for("foreign-realm", "digest")
                .is_none()
        );
        assert_eq!(
            store.cached.mls_local_checkpoints.get(&key).unwrap().epoch,
            1
        );
        assert!(!store.lock_mls_receive_overlay().is_empty());

        store.cached_account_key = Some("another-account".to_owned());
        assert_eq!(store.mls_checkpoint_for_scope(&scope).unwrap().epoch, 2);
        assert!(
            store
                .historical_mls_checkpoint_for_scope(&scope, "AQID", 0)
                .is_none()
        );
        assert!(
            store
                .mls_decrypted_plaintext_for(REALM, "base-only")
                .is_none()
        );
        assert_eq!(
            store.mls_decrypted_plaintext_for(REALM, "digest"),
            Some(b"overlay text".to_vec())
        );
    }

    #[test]
    fn sidecar_checkpoint_overlay_selection_matches_the_merged_snapshot_order() {
        let (mut store, _) = temp_store("sidecar-overlay-order");
        store.ensure_cached_loaded();
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&event_id("aaaa")),
        };
        let prefix = super::mls_scope_checkpoint_key(&scope).unwrap();
        let first = format!("{prefix}\u{1f}a");
        let last = format!("{prefix}\u{1f}z");
        store
            .cached
            .mls_local_checkpoints
            .insert(first.clone(), checkpoint(9, b"shadowed"));
        store
            .cached
            .mls_local_checkpoints
            .insert(last.clone(), checkpoint(2, b"last"));
        store
            .lock_mls_receive_overlay()
            .snapshots
            .insert(first, checkpoint(2, b"first"));
        let expected = store
            .load()
            .mls_local_checkpoints
            .get(&last)
            .unwrap()
            .clone();
        let actual = store.mls_checkpoint_for_scope(&scope).unwrap();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert!(store.mls_checkpoint_for_scope(&realm_scope()).is_none());
    }

    #[tokio::test]
    async fn installed_sidecar_scopes_survive_restart_without_granting_current_authority() {
        let (mut store, path) = temp_store("native-scopes");
        let sidecar_id = arkret_sdk::RealmId::from_event_id(&event_id("aaaa"));
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        };
        let group_id = scope.canonical_mls_group_id().unwrap();
        let snapshot = garth::mls::checkpoint::encrypt_state(
            sidecar_id.as_str(),
            group_id.as_str(),
            1,
            b"installed provider state",
            "test-secret",
            &[7; 16],
        );
        store
            .install_accepted_mls_transition(&scope, snapshot.clone(), &event_id("bbbb"))
            .unwrap()
            .wait()
            .await
            .unwrap();
        drop(store);
        let mut reopened = LocalStateStore::with_path(&path);
        assert_eq!(reopened.installed_mls_scopes(), vec![scope.clone()]);
        assert!(reopened.current_mls_group_for_scope(&scope).is_none());
        assert!(reopened.mls_scopes_needing_tail_recovery().is_empty());

        assert!(reopened.mls_checkpoint_for_scope(&realm_scope()).is_none());
        let wrong_scope = arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&event_id("cccc")),
        };
        reopened
            .save_mls_checkpoint_for_scope(&wrong_scope, checkpoint(1, b"wrong group"))
            .unwrap();
        assert_eq!(reopened.installed_mls_scopes(), vec![scope]);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn installing_a_transition_archives_the_superseded_epoch_and_binds_its_event() {
        let (mut store, path) = temp_store("install");
        let scope = realm_scope();
        store
            .install_accepted_mls_transition(&scope, checkpoint(1, b"one"), &event_id("aaaa"))
            .unwrap()
            .wait()
            .await
            .unwrap();
        store
            .install_accepted_mls_transition(&scope, checkpoint(2, b"two"), &event_id("bbbb"))
            .unwrap()
            .wait()
            .await
            .unwrap();

        assert_eq!(
            store
                .mls_group_state_ref_for_scope(&scope, "AQID", 2)
                .unwrap(),
            event_id("bbbb")
        );
        // The superseded epoch stays addressable as the base of the accepted
        // transition that replaced it.
        assert_eq!(
            store
                .mls_group_state_ref_for_scope(&scope, "AQID", 1)
                .unwrap(),
            event_id("aaaa")
        );
        assert_eq!(store.mls_checkpoint_for_scope(&scope).unwrap().epoch, 2);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_rollback_or_a_same_epoch_fork_is_refused() {
        let (mut store, path) = temp_store("fork");
        let scope = realm_scope();
        store
            .install_accepted_mls_transition(&scope, checkpoint(2, b"two"), &event_id("bbbb"))
            .unwrap()
            .wait()
            .await
            .unwrap();
        assert!(
            store
                .install_accepted_mls_transition(&scope, checkpoint(1, b"one"), &event_id("aaaa"))
                .is_err()
        );
        assert!(
            store
                .install_accepted_mls_transition(&scope, checkpoint(2, b"other"), &event_id("cccc"))
                .is_err()
        );
        assert_eq!(store.mls_checkpoint_for_scope(&scope).unwrap().epoch, 2);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn an_undelivered_current_view_never_reads_as_no_accepted_genesis() {
        use crate::current_projection::{RealmCurrentView, ScopeMlsCurrent};
        let (mut store, path) = temp_store("pending");
        let scope = realm_scope();
        assert_eq!(
            store.installed_scope_mls_current(&scope),
            ScopeMlsCurrent::Unknown
        );
        store.save_realm_tree_projection(REALM, json!({"summary": {"title": "r"}}));
        assert_eq!(
            store.installed_scope_mls_current(&scope),
            ScopeMlsCurrent::Unknown
        );
        // A view read outside a complete verified cut does not answer absence.
        store
            .install_current_product_view(RealmCurrentView::new(REALM, Vec::new(), false).unwrap())
            .unwrap();
        assert_eq!(
            store.installed_scope_mls_current(&scope),
            ScopeMlsCurrent::Unknown
        );
        // A complete cut without this scope's MLS group entry is the
        // authoritative "still plaintext" answer.
        crate::test_support::install_current_entries(&mut store, REALM, Vec::new());
        assert_eq!(
            store.installed_scope_mls_current(&scope),
            ScopeMlsCurrent::NotActivated
        );
        assert!(store.current_mls_group_for_scope(&scope).is_none());
        let _ = std::fs::remove_file(path);
    }
}
