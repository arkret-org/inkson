//! Local coordinates and verified observations of a single watch cell.
//! The only network carrier is exact current state.

use arkret_models_collaboration::strand_watch_operations::{
    CurrentStrandWatch, StrandWatchCurrentSelector,
};
use arkret_wire::{ActorId, CommitStreamHead, RealmId, StrandId, StreamRef};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StrandWatchTarget {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub watcher_actor_id: ActorId,
}

/// Absence is an explicit Station-confirmed fact, never inferred from a
/// missing snapshot entry or local raw Event order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StrandWatchObservation {
    NeverWritten {
        realm_id: RealmId,
        #[serde(with = "arkret_sdk::canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        #[serde(rename = "effective_stream_head")]
        stream_head: CommitStreamHead,
        selector: StrandWatchCurrentSelector,
    },
    #[serde(rename = "present")]
    Current {
        realm_id: RealmId,
        #[serde(with = "arkret_sdk::canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        #[serde(rename = "effective_stream_head")]
        stream_head: CommitStreamHead,
        current_state: CurrentStrandWatch,
    },
}

impl StrandWatchObservation {
    /// Reject a validly shaped response for a different requested cell or
    /// Realm. Authorization and current authority verification stay server-side.
    pub fn validate_for_request(&self, request: &StrandWatchTarget) -> Result<(), &'static str> {
        let (realm_id, head, selector, revision) = match self {
            Self::NeverWritten {
                realm_id,
                stream_head,
                selector,
                ..
            } => (realm_id, stream_head, selector, None),
            Self::Current {
                realm_id,
                stream_head,
                current_state,
                ..
            } => (
                realm_id,
                stream_head,
                &current_state.selector,
                Some(&current_state.revision),
            ),
        };
        if !matches!(&head.stream_ref, StreamRef::Realm { .. }) {
            return Err("watch-current head is not a Realm namespace");
        }
        if realm_id != &request.realm_id || head.stream_ref.realm_id() != Some(&request.realm_id) {
            return Err("watch-current response Realm differs from request");
        }
        if selector.strand_id != request.strand_id
            || selector.watcher_actor_id != request.watcher_actor_id
        {
            return Err("watch-current response selector differs from request");
        }
        if let Some(revision) = revision
            && (revision.stream_position > head.stream_position
                || (revision.stream_position == head.stream_position
                    && revision.commit_id != head.commit_id))
        {
            return Err("watch-current revision is not bounded by the confirmed stream head");
        }
        Ok(())
    }
}
