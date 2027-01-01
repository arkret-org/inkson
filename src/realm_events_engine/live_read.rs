//! A single rendezvous per local store. Only a concurrent Account reader
//! can receive a result. Neither a completed response nor a credential lives
//! in the slot, and dropping either reader cancels the handoff.
use std::sync::Mutex;

use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;
use arkret_sdk::CommitStreamHead;
use garth::own_station_results::{OwnStationReplica, OwnStationScanPage};
use tokio::sync::oneshot;

use super::*;

// Joint diagnostics expose only fixed stage names, never account or stream data.
pub(super) fn observe(_stage: &'static str) {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    web_sys::console::debug_1(&format!("inkson-read {_stage}").into());
}

type ReplyChannel = oneshot::Sender<oneshot::Sender<Publication>>;
#[cfg(not(target_arch = "wasm32"))]
type Request = ReplyChannel;
// Browser providers, like StateStoreHandle callbacks, belong to the UI thread.
// Only the rendezvous endpoint enters the shared store.
#[cfg(target_arch = "wasm32")]
type Request = send_wrapper::SendWrapper<ReplyChannel>;

#[derive(Default)]
pub(crate) struct LiveRead(Mutex<Option<(CommitStreamHead, Request)>>);

impl std::fmt::Debug for LiveRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveRead")
    }
}

pub(super) struct Pending(oneshot::Receiver<oneshot::Sender<Publication>>);

pub(crate) struct Publication {
    pub(super) generation: u64,
    pub(super) list_fence: crate::state::RealmListReadFence,
    pub(super) snapshot: OwnRealmSnapshot,
    pub(super) replica: OwnStationReplica,
    pub(super) pages: Vec<OwnStationScanPage>,
}

impl Publication {
    pub(super) fn matches(
        &self,
        claims: &[&CommittedEventView],
        prior: &Originals,
    ) -> garth::Result<bool> {
        let Some(head) = self.snapshot.value()?.visible_stream_heads.first() else {
            return Ok(false);
        };
        let mut tail = BTreeMap::new();
        for page in &self.pages {
            if page.session() != self.snapshot.session() {
                return Ok(false);
            }
            for row in page.rows()? {
                if row.commit().stream_ref == head.stream_ref && content_message(row) {
                    tail.insert(row.commit().stream_position, row);
                } else {
                    return Ok(false);
                }
            }
        }
        let Some((&first, _)) = tail.first_key_value() else {
            return Ok(false);
        };
        Ok(tail
            .last_key_value()
            .is_some_and(|(_, row)| row.commit().commit_id == head.commit_id)
            && claims.iter().all(|row| {
                let position = row.commit().stream_position;
                if position < first {
                    prior.matches(row, tail[&first], self.snapshot.session())
                } else {
                    tail.get(&position) == Some(row)
                }
            }))
    }
}

pub(super) fn content_message(row: &CommittedEventView) -> bool {
    matches!(row, CommittedEventView::Full(full) if matches!(full.event.kind,
        arkret_sdk::EventKind::MessageCreate | arkret_sdk::EventKind::MessageRevise))
}

impl Pending {
    pub(super) fn publish(&mut self, build: impl FnOnce() -> Publication) {
        if let Ok(reply) = self.0.try_recv()
            && !reply.is_closed()
        {
            let _ = reply.send(build());
        }
    }
}

impl LiveRead {
    pub(super) fn begin(&self, head: CommitStreamHead) -> Pending {
        observe("live-start");
        let (sender, receiver) = oneshot::channel();
        #[cfg(target_arch = "wasm32")]
        let sender = send_wrapper::SendWrapper::new(sender);
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some((head, sender));
        Pending(receiver)
    }

    pub(super) fn request(
        &self,
        head: &CommitStreamHead,
    ) -> Option<oneshot::Receiver<Publication>> {
        let mut slot = self.0.lock().ok()?;
        if &slot.as_ref()?.0 != head {
            return None;
        }
        let (sender, receiver) = oneshot::channel();
        let request = slot.take()?.1;
        #[cfg(target_arch = "wasm32")]
        let request = request.take();
        request.send(sender).ok()?;
        Some(receiver)
    }

    pub(crate) async fn join(
        store: &StateStoreHandle,
        frames: &[AccountSubscribeFrame],
    ) -> Option<Publication> {
        // A summary delta can accompany a detail delta in the same batch.
        // Join only a unique public detail so no other window can consume it.
        if frames
            .iter()
            .any(|f| f.sidecar_windows.as_ref().is_some_and(|w| !w.is_empty()))
        {
            return None;
        }
        let mut entries = frames
            .iter()
            .filter_map(|f| f.realms_page.as_ref())
            .flat_map(|page| page.entries.iter());
        let (realm, entry) = entries.next()?;
        observe("account-detail");
        if entries.next().is_some() {
            return None;
        }
        let current = entry.current.as_ref()?;
        let [head] = current.stream_heads.as_slice() else {
            return None;
        };
        let [window] = entry.streams.as_deref()? else {
            return None;
        };
        if !window.complete
            || window.stream_ref != head.stream_ref
            || window.head_commit_ref != head.commit_id
            || head.stream_position.checked_add(1) != Some(window.next_position)
            || current.realm_id.as_str() != realm
            || !matches!(&head.stream_ref, StreamRef::Realm {realm_id} if *realm_id == current.realm_id)
        {
            return None;
        }
        observe("account-window");
        let receiver = store.read(|s| s.live_read.request(head))?;
        observe("account-wait");
        let result = tokio::select! {
            value = receiver => value.ok()?,
            _ = crate::runtime_helpers::sleep_for(Duration::from_millis(1500)) => return None,
        };
        observe("live-published");
        let snapshot = result.snapshot.value().ok()?;
        if snapshot.realm_id != current.realm_id
            || snapshot.governance_generation != current.governance_generation
            || snapshot.visible_stream_heads != current.stream_heads
            || result.replica.head(&head.stream_ref) != Some(head)
            || result.replica.is_sidecar()
            || !store.read(|s| {
                s.current_generation() == result.generation
                    && s.active_authority().as_ref() == Some(result.snapshot.session().account_id())
                    && !s.current_reset_required()
                    && !s.account_scope_read_denied(realm)
                    && !s.realm_detail_invalidated(realm)
                    && !s.stream_frozen(&head.stream_ref)
                    && s.realm_list_read_fence(realm) == result.list_fence
                    && s.verified_commit_stream_cursor(&head.stream_ref)
                        .ok()
                        .flatten()
                        .as_ref()
                        == Some(head)
            })
        {
            return None;
        }
        observe("cut-match");
        Some(result)
    }
}

// A rolling Account window can repeat rows already installed before the live
// append. Compare their entire disclosed representation. Digests cannot produce
// history, establish a checkpoint or authorize a new disclosure.
#[derive(Default)]
pub(super) struct Originals {
    session: Option<arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot>,
    rows: BTreeMap<u64, [u8; 32]>,
    head: Option<CommitStreamHead>,
}

impl Originals {
    fn digest(row: &CommittedEventView) -> Option<[u8; 32]> {
        Some(arkret_sdk::canonical::sha256_bytes(
            arkret_sdk::canonical::canonical_json_bytes(row).ok()?,
        ))
    }

    fn extends(&self, row: &CommittedEventView) -> bool {
        let commit = row.commit();
        self.head.as_ref().is_some_and(|head| {
            head.stream_ref == commit.stream_ref
                && head.stream_position.checked_add(1) == Some(commit.stream_position)
                && Some(&head.commit_id) == commit.previous_commit_ref.as_ref()
        })
    }

    pub(super) fn remember(&mut self, pages: &[OwnStationScanPage]) {
        let mut skip = pages
            .iter()
            .map(|p| p.rows().map_or(0, |rows| rows.len()))
            .sum::<usize>()
            .saturating_sub(200);
        for page in pages {
            let Ok(rows) = page.rows() else { continue };
            let from = skip.min(rows.len());
            skip -= from;
            for row in &rows[from..] {
                if self.session.as_ref() != Some(page.session()) || !self.extends(row) {
                    self.rows.clear();
                    self.session = Some(page.session().clone());
                }
                let commit = row.commit();
                if let Some(hash) = Self::digest(row) {
                    self.rows.insert(commit.stream_position, hash);
                    if self.rows.len() > 200 {
                        self.rows.pop_first();
                    }
                }
                self.head = Some(CommitStreamHead {
                    stream_ref: commit.stream_ref.clone(),
                    stream_position: commit.stream_position,
                    commit_id: commit.commit_id.clone(),
                });
            }
        }
    }

    fn matches(
        &self,
        row: &CommittedEventView,
        first: &CommittedEventView,
        session: &arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot,
    ) -> bool {
        self.session.as_ref() == Some(session)
            && self.extends(first)
            && row.commit().stream_ref == first.commit().stream_ref
            && self
                .rows
                .get(&row.commit().stream_position)
                .is_some_and(|hash| Self::digest(row).as_ref() == Some(hash))
    }
}

impl AccountRecoveryHistory {
    pub(crate) fn resume(
        saved: Option<(u64, Self)>,
        generation: u64,
        live: Option<Publication>,
    ) -> Self {
        let live = live.filter(|p| p.generation == generation);
        let mut history = Self::default();
        if let Some((previous, old)) = saved {
            if previous == generation {
                history = old;
            } else if previous.checked_add(1) == Some(generation)
                && let Some(publication) = &live
                && let Ok(snapshot) = publication.snapshot.value()
                && old
                    .current_by_realm
                    .get(&snapshot.realm_id)
                    .is_some_and(|(session, _)| session == publication.snapshot.session())
            {
                history.originals = old.originals;
            }
        }
        history.live = live;
        history
    }
}
