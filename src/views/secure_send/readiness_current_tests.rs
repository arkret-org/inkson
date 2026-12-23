use arkret_sdk::{CurrentRevision, CurrentSelector, CurrentState};

use super::*;
use crate::current_projection::RealmCurrentView;

fn scope() -> arkret_sdk::ScopeRef {
    arkret_sdk::ScopeRef::Realm {
        realm_id: "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6"
            .parse()
            .unwrap(),
    }
}

fn key(view: Option<&RealmCurrentView>) -> SendReadinessKey {
    let scope = scope();
    let (current, source) = scope_current_evidence(view, &scope);
    SendReadinessKey {
        scope: Some(scope),
        device: "ak:device:01964137-0000-7000-8000-0000000000a1"
            .parse()
            .unwrap(),
        authority: None,
        generation: 7,
        commit_state: AccountCommitState::Ready,
        reset_required: false,
        detail_invalidated: false,
        persistence_healthy: true,
        private_root_available: false,
        live_audience_revision: None,
        creator_revision: 0,
        ui_generation: 0,
        checkpoint: None,
        scope_current: Some(current),
        scope_current_source: source,
    }
}

fn row(epoch: u64, position: u64) -> CurrentState {
    let scope = scope();
    CurrentState::Value {
        selector: CurrentSelector::MlsGroup {
            scope_ref: scope.clone(),
        },
        revision: CurrentRevision {
            commit_id: arkret_sdk::StreamCommitId::from_digest([position as u8; 32]),
            stream_position: position,
        },
        value: serde_json::json!({
            "effective_scope": scope,
            "genesis_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "current_mls_commit_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", "epoch": (epoch).to_string(),
            "current_key_access_revision": "2", "covered_key_access_revision": "2",
            "public_tree_ref": "ak:blob:sha256:431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460"
        }),
    }
}

#[test]
fn verified_scope_current_wakes_unknown_probe_and_fences_same_generation_results() {
    let realm = scope().effective_scope_key().unwrap().to_string();
    let partial = RealmCurrentView::new(&realm, vec![], false).unwrap();
    let plaintext = RealmCurrentView::new(&realm, vec![], true).unwrap();
    let encrypted = RealmCurrentView::new(&realm, vec![row(4, 9)], true).unwrap();
    let next_epoch = RealmCurrentView::new(&realm, vec![row(5, 10)], true).unwrap();
    let next_source = RealmCurrentView::new(&realm, vec![row(4, 10)], true).unwrap();
    let unknown = key(Some(&partial));
    assert!(unknown == key(None));
    assert!(unknown != key(Some(&plaintext)));
    assert!(key(Some(&plaintext)) != key(Some(&encrypted)));
    assert!(key(Some(&encrypted)) != key(Some(&next_epoch)));
    assert!(key(Some(&encrypted)) != key(Some(&next_source)));
    // These transitions happen without an account-generation change. The
    // production async fence must reject every earlier captured key.
    assert_eq!(unknown.generation, key(Some(&next_source)).generation);
    let other = RealmCurrentView::new(
        "ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM",
        vec![],
        true,
    )
    .unwrap();
    assert!(
        key(Some(&other)) == unknown,
        "another Realm cannot unblock this scope"
    );
}

#[test]
fn live_private_audience_wakes_the_same_generation_probe_and_fences_revocation() {
    let blocked = key(None);
    let mut ready = blocked.clone();
    ready.live_audience_revision = Some(0);
    assert!(ready != blocked);
    let mut changed = ready.clone();
    changed.live_audience_revision = Some(1);
    assert!(ready != changed);
    changed.live_audience_revision = None;
    assert!(changed == blocked);
}
