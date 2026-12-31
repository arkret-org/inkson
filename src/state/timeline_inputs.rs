use super::account_items::Shared;
use super::*;

struct Journal<T> {
    source: Shared<Vec<T>>,
    selected: Shared<Vec<T>>,
}

#[derive(Default)]
pub(crate) struct TimelineJournals {
    realm: String,
    operations: Option<Journal<RawOperationRecord>>,
    commits: Option<Journal<VerifiedMessageCommit>>,
    polls: Option<Journal<VerifiedPollInput>>,
}

fn selected_rows<T: Clone>(
    slot: &mut Option<Journal<T>>,
    rows: &Shared<Vec<T>>,
    keep: impl Fn(&T) -> bool,
) -> Shared<Vec<T>> {
    if let Some(previous) = slot
        && previous.source.ptr_eq(rows)
    {
        return previous.selected.clone();
    }
    let selected = if rows.iter().all(&keep) {
        rows.clone()
    } else {
        rows.iter().filter(|row| keep(row)).cloned().collect()
    };
    *slot = Some(Journal {
        source: rows.clone(),
        selected: selected.clone(),
    });
    selected
}

impl LocalStateStore {
    /// Ephemeral projection input only. The store remains the authority for
    /// member read grants, signer evidence and decryption. Never persist this
    /// subset or use it to authorize an operation.
    pub(crate) fn timeline_inputs(
        &self,
        realm: &str,
        journals: &mut TimelineJournals,
    ) -> ClientLocalState {
        if journals.realm != realm {
            *journals = TimelineJournals {
                realm: realm.to_owned(),
                ..Default::default()
            };
        }
        self.with_mls_receive_fields(|state, overlay| {
            // Security inputs can be shared by a project and a private stream.
            // Retain the complete proof and sidecar dependencies even when a
            // public timeline is filtered to one Realm.
            let mut result = ClientLocalState {
                current_reset_required: state.current_reset_required,
                degraded_streams: state.degraded_streams.clone(),
                verified_sidecar_history: state.verified_sidecar_history.clone(),
                verified_sidecar_current: state.verified_sidecar_current.clone(),
                verified_sidecar_current_watermarks: state
                    .verified_sidecar_current_watermarks
                    .clone(),
                mls_roster_conflicts: state.mls_roster_conflicts.clone(),
                historical_agent_event_candidates: state.historical_agent_event_candidates.clone(),
                historical_agent_signer_keys: state.historical_agent_signer_keys.clone(),
                authenticated_identity_links: state.authenticated_identity_links.clone(),
                device_authoring_authority: state.device_authoring_authority.clone(),
                server_trust_domain: state.server_trust_domain.clone(),
                // Untagged operations still require the scope-aware reducer.
                raw_operations: selected_rows(
                    &mut journals.operations,
                    &state.raw_operations,
                    |entry| entry.realm_id.as_deref().is_none_or(|id| id == realm),
                ),
                verified_message_commits: selected_rows(
                    &mut journals.commits,
                    &state.verified_message_commits,
                    |entry| {
                        entry
                            .scope_ref
                            .realm_id()
                            .is_some_and(|id| id.as_str() == realm)
                    },
                ),
                verified_poll_inputs: selected_rows(
                    &mut journals.polls,
                    &state.verified_poll_inputs,
                    |entry| {
                        entry
                            .event
                            .realm_id()
                            .is_some_and(|id| id.as_str() == realm)
                    },
                ),
                ..ClientLocalState::default()
            };
            if let Some(tree) = state.realm_tree_projections.get(realm) {
                result
                    .realm_tree_projections
                    .insert(realm.to_owned(), tree.clone());
            }
            // Sidecar message decryption uses its own scope's root and
            // originals. Include both namespaces but no unrelated drafts.
            for id in std::iter::once(realm)
                .chain(state.verified_sidecar_current.keys().map(String::as_str))
            {
                macro_rules! selected {
                    ($field:ident) => {
                        if let Some(value) = state.$field.get(id) {
                            result.$field.insert(id.to_owned(), value.clone());
                        }
                    };
                }
                selected!(verified_poll_prefixes);
                selected!(mls_private_plaintext);
                selected!(mls_decrypted_plaintext);
                selected!(encrypted_originals);
                selected!(mls_local_checkpoints);
                selected!(mls_group_state_refs);
                selected!(realm_authority_basis);
            }
            if !overlay.is_empty() {
                overlay.apply_to(&mut result);
            }
            result
        })
    }
}
