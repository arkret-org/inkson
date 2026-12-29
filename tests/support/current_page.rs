//! Typed current rows shared by SQLite and browser integration tests.
use arkret_sdk::CurrentState;
use serde_json::json;

pub const COMMIT: &str = "ak:stream_commit:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq";
pub fn commit_at(position: u64) -> arkret_sdk::StreamCommitId {
    if position == 1 {
        COMMIT.parse().unwrap()
    } else {
        arkret_sdk::StreamCommitId::from_digest(arkret_sdk::canonical::sha256_bytes(
            position.to_be_bytes(),
        ))
    }
}

pub fn row(revision: u64, changed: bool) -> CurrentState {
    serde_json::from_value(json!({
        "selector":{"kind":"realm_profile"},
        "revision":{"commit_id":commit_at(revision),"stream_position":revision},
        "value":{"schema":"ak.schema.realm_profile.v1","title":if changed {"Changed"} else {"Initial"}}
    })).unwrap()
}
pub fn realm_delta_entry(
    realm: &str,
    entries: Vec<CurrentState>,
    stream_heads: serde_json::Value,
) -> serde_json::Value {
    let current = arkret_models_collaboration::sync_frames::current_states::AccountStateView {
        realm_id: realm.parse().unwrap(),
        governance_generation: 1,
        stream_heads: serde_json::from_value(stream_heads).unwrap(),
        entries,
    };
    json!({"current": current})
}
