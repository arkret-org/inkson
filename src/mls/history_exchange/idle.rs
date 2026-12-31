//! Scheduling only: a completed no-work pass grants no read, key or write
//! capability. Any changed input must run the native original path again.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot;

use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Input {
    session: OwnStationSessionSnapshot,
    device: (crate::secure_key_store::ActiveDeviceSeedScope, u64),
    visibility: crate::state::RealmListReadFence,
    key_revision: u64,
    digest: [u8; 32],
}

impl Input {
    pub(super) fn capture(
        source: &OwnStationStateClient,
        state: &StateStoreHandle,
        snapshot: &crate::realm_events_engine::OwnRealmSnapshot,
        originals: &[Event],
    ) -> anyhow::Result<Self> {
        let active = require_reader(source, state)?;
        let device = crate::secure_key_store::active_device_seed_scope_snapshot()
            .ok_or_else(|| anyhow::anyhow!("history reader Device ended"))?;
        anyhow::ensure!(device.0 == active, "history reader Device changed");
        let current = snapshot.value()?;
        anyhow::ensure!(
            snapshot.session() == source.session()?,
            "history current belongs to another session"
        );
        // Snapshot timestamps/signatures can change at an unchanged cut.
        // Keep every semantic current/floor input, not just a head number.
        let realm_id = &current.realm_id;
        let (visibility, key_revision) = state.read(|store| {
            (
                store.realm_list_read_fence(realm_id.as_str()),
                store.historical_content_rosters.content_key_revision(),
            )
        });
        Ok(Self {
            session: source.session()?.clone(),
            device,
            visibility,
            key_revision,
            digest: digest(
                current,
                &current.visible_stream_heads,
                originals.iter(),
                current.current_state_entries.iter(),
            )?,
        })
    }
}

fn digest<'a>(
    current: &arkret_sdk::RealmStateSnapshot,
    heads: &[arkret_sdk::CommitStreamHead],
    originals: impl Iterator<Item = &'a Event>,
    entries: impl Iterator<Item = &'a arkret_sdk::CurrentState>,
) -> anyhow::Result<[u8; 32]> {
    let bytes = arkret_sdk::canonical::canonical_json_bytes(&(
        &current.realm_id,
        current.governance_generation,
        heads,
        entries.collect::<Vec<_>>(),
        &current.retention_and_history_floor,
        originals.collect::<Vec<_>>(),
    ))?;
    Ok(arkret_sdk::canonical::sha256_bytes(bytes))
}

/// Only a contiguous, freshly admitted message suffix may extend a completed
/// idle pass. Removing that suffix must reproduce the *entire* former input,
/// including all other heads, floors, current rows and retained ciphertexts.
pub(super) fn message_suffix<'a>(
    input: &Input,
    snapshot: &crate::realm_events_engine::OwnRealmSnapshot,
    pages: &'a [garth::own_station_results::OwnStationScanPage],
    originals: &[Event],
) -> anyhow::Result<
    Option<(
        Input,
        BTreeMap<arkret_sdk::EventId, &'a CommittedEventFullView>,
    )>,
> {
    let current = snapshot.value()?;
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: current.realm_id.clone(),
    };
    let mut heads = current.visible_stream_heads.clone();
    let Some(head) = heads.iter_mut().find(|head| head.stream_ref == stream) else {
        return Ok(None);
    };
    let mut added = BTreeMap::new();
    for page in pages.iter().rev() {
        if page.session() != &input.session {
            return Ok(None);
        }
        for row in page.rows()?.iter().rev() {
            let arkret_sdk::CommittedEventView::Full(full) = row else {
                return Ok(None);
            };
            let commit = &full.commit;
            if full.event.kind != EventKind::MessageCreate
                || commit.stream_ref != stream
                || commit.stream_position != head.stream_position
                || commit.commit_id != head.commit_id
                || head.stream_position == 0
                || added.insert(full.event.event_id.clone(), full).is_some()
            {
                return Ok(None);
            }
            let Some(previous) = &commit.previous_commit_ref else {
                return Ok(None);
            };
            head.stream_position -= 1;
            head.commit_id = previous.clone();
        }
    }
    if added.is_empty()
        || originals
            .iter()
            .filter(|event| {
                added
                    .get(&event.event_id)
                    .is_some_and(|full| &full.event == *event)
            })
            .count()
            != added.len()
    {
        return Ok(None);
    }
    let mut prior = input.clone();
    prior.digest = digest(
        current,
        &heads,
        originals
            .iter()
            .filter(|event| !added.contains_key(&event.event_id)),
        current.current_state_entries.iter().filter(|entry| {
            // A creation can introduce its own current selector. Never
            // subtract an edit or redaction with a different revision.
            !matches!(entry, arkret_sdk::CurrentState::Value {
                selector: arkret_sdk::CurrentSelector::MessageRevision { message_id },
                revision, ..
            } if added.get(&message_id.event_id()).is_some_and(|full|
                revision.commit_id == full.commit.commit_id &&
                revision.stream_position == full.commit.stream_position))
        }),
    )?;
    Ok(Some((prior, added)))
}

#[derive(Clone, Default)]
pub(crate) struct IdleReconciliations(Arc<Mutex<BTreeMap<RealmId, Input>>>);

impl IdleReconciliations {
    pub(super) fn begin(
        &self,
        realm: &RealmId,
        input: &Input,
        no_controls: bool,
    ) -> Option<Option<Input>> {
        let Ok(mut entries) = self.0.lock() else {
            return Some(None);
        };
        let previous = entries.remove(realm).filter(|_| no_controls);
        if previous.as_ref() == Some(input) {
            entries.insert(realm.clone(), input.clone());
            return None;
        }
        Some(previous)
    }

    pub(super) fn finish(&self, realm: &RealmId, input: Input) {
        if let Ok(mut entries) = self.0.lock() {
            // Bounded process-local scheduling state. Eviction only adds work.
            if entries.len() >= 64 {
                entries.pop_first();
            }
            entries.insert(realm.clone(), input);
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut entries) = self.0.lock() {
            entries.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Input {
        let account = arkret_test_kit::subjects::alice_account_id();
        let session = OwnStationSessionSnapshot::new(
            arkret_sdk::StationConnectionBinding {
                service_id: account.station_id.clone(),
                base_url: "http://127.0.0.1:12345/".into(),
                trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example")
                    .unwrap(),
                authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
            },
            account.clone(),
            account.station_id.clone(),
            arkret_wire::SessionGrantRef::new(
                (account.station_id.clone()).clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            0,
            "test-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
        Input {
            session,
            device: (
                crate::secure_key_store::ActiveDeviceSeedScope {
                    authority: account,
                    device_id: arkret_test_kit::subjects::alice_device_id(),
                },
                0,
            ),
            visibility: Default::default(),
            key_revision: 0,
            digest: [1; 32],
        }
    }

    #[test]
    fn only_a_completed_idle_pass_suppresses_twenty_identical_wakeups() {
        let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [9; 32],
        ));
        let idle = IdleReconciliations::default();
        let original = input();
        assert!(idle.begin(&realm, &original, true).is_some());
        // Failed or still-missing passes never call finish and must retry.
        assert!(idle.begin(&realm, &original, true).is_some());
        idle.finish(&realm, original.clone());
        for _ in 0..20 {
            assert!(idle.begin(&realm, &original, true).is_none());
        }
        // A delayed control is work even at a previously completed cut.
        assert!(idle.begin(&realm, &original, false).is_some());
        assert!(idle.begin(&realm, &original, true).is_some());
    }

    #[test]
    fn native_context_and_local_custody_changes_reenter_the_original_path() {
        let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [9; 32],
        ));
        let original = input();
        let mut changes = Vec::new();
        let mut changed = original.clone();
        changed.digest[0] ^= 1;
        changes.push(changed);
        let mut changed = original.clone();
        changed.device.1 += 1;
        changes.push(changed);
        let mut changed = original.clone();
        changed.key_revision += 1;
        changes.push(changed);
        let mut changed = original.clone();
        changed.visibility = crate::state::RealmListReadFence::after_removal_for_test(1);
        changes.push(changed);
        let mut changed = original.clone();
        changed.session = changed.session.with_provider_identity(Default::default());
        changes.push(changed);
        for changed in changes {
            let idle = IdleReconciliations::default();
            idle.finish(&realm, original.clone());
            assert!(idle.begin(&realm, &changed, true).is_some());
            assert!(idle.begin(&realm, &original, true).is_some());
        }
        let idle = IdleReconciliations::default();
        idle.finish(&realm, original.clone());
        idle.clone().clear();
        assert!(idle.begin(&realm, &original, true).is_some());
    }
}
