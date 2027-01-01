//! Ordinary live projection consumes bound own-Station originals. Subscription
//! frames are hints; only the independent admitted stream scan moves a cursor.
use arkret_models_collaboration::sync_frames::committed_event_subscribe::AnchoredStreamCommit;
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use garth::history_recovery::replay_with_admitted_replica;
use garth::own_station_results::{OwnStationReplica, OwnStationScanPage};

use super::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod sidecar_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use sidecar_tests::private_cut;

const MAX_REPLAY_BYTES: usize = 64 * 1024 * 1024;
pub(super) const DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
const MAX_HINT_BATCH: usize = 64;
const MAX_COVERED_HINTS: usize = 2048;

type HintOriginals = BTreeMap<(StreamRef, u64), [u8; 32]>;

#[derive(Default)]
struct HintAdmission {
    pages: Vec<OwnStationScanPage>,
    originals: HintOriginals,
    generation: Option<u64>,
}

struct InstalledLiveCut {
    changed: usize,
    current_changed: bool,
    material_changed: bool,
    generation: u64,
}

fn content_hint_digest(view: &CommittedEventView) -> garth::Result<Option<[u8; 32]>> {
    if !live_read::content_message(view) {
        return Ok(None);
    }
    Ok(Some(arkret_sdk::canonical::sha256_bytes(
        arkret_sdk::canonical::canonical_json_bytes(view).map_err(protocol)?,
    )))
}

fn admitted_hint_originals(pages: &[OwnStationScanPage]) -> garth::Result<HintOriginals> {
    let mut originals = HintOriginals::new();
    for page in pages {
        for row in page.rows()? {
            if let Some(digest) = content_hint_digest(row)? {
                originals.insert(
                    (
                        row.commit().stream_ref.clone(),
                        row.commit().stream_position,
                    ),
                    digest,
                );
                if originals.len() > MAX_COVERED_HINTS {
                    originals.pop_first();
                }
            }
        }
    }
    Ok(originals)
}

/// An optimization proof for exact content wakeups, not a reusable allow ticket.
/// Its bound response keeps the original provider and authority lease alive.
struct HintCoverage {
    snapshot: OwnRealmSnapshot,
    generation: u64,
    list_fence: crate::state::RealmListReadFence,
    originals: HintOriginals,
}

impl HintCoverage {
    fn covers(
        &self,
        client: &OwnStationStateClient,
        hints: &HintBatch,
        projector: &RealmIngestProjector,
        current: &OwnStationReplica,
    ) -> garth::Result<bool> {
        client.check_session()?;
        let snapshot = self.snapshot.value()?;
        let realm_id = self.snapshot.request().require_realm_id()?;
        if client.session()? != self.snapshot.session()
            || hints.revalidate
            || hints.originals.is_empty()
            || hints
                .originals
                .iter()
                .any(|(key, digest)| self.originals.get(key) != Some(digest))
            || current.snapshot() != Some(snapshot)
        {
            return Ok(false);
        }
        projector
            .state_store
            .read(|store| -> Result<bool, String> {
                if store.active_authority().as_ref() != Some(self.snapshot.session().account_id())
                    || store.current_generation() != self.generation
                    || store.realm_list_read_fence(realm_id.as_str()) != self.list_fence
                    || store.current_product_cut_generation(realm_id.as_str())
                        != Some(self.generation)
                {
                    return Ok(false);
                }
                for stream in &hints.streams {
                    let Some(head) = snapshot
                        .visible_stream_heads
                        .iter()
                        .find(|head| &head.stream_ref == stream)
                    else {
                        return Ok(false);
                    };
                    if current.head(stream) != Some(head)
                        || store.verified_commit_stream_cursor(stream)?.as_ref() != Some(head)
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .map_err(protocol)
    }
}

type HintFrame = arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrame;

/// Disposable wakeups, never historical or authorization evidence. Keep only
/// bounded coordinates so a burst cannot retain dozens of large Event bodies.
#[derive(Default)]
struct HintBatch {
    anchors: Vec<AnchoredStreamCommit>,
    positions: BTreeMap<(StreamRef, u64), arkret_sdk::StreamCommitId>,
    streams: BTreeSet<StreamRef>,
    discover: bool,
    originals: HintOriginals,
    revalidate: bool,
}

impl HintBatch {
    fn push(&mut self, realm: &arkret_sdk::RealmId, frame: &HintFrame) -> garth::Result<bool> {
        let Some(view) = frame.committed_event() else {
            return Ok(false);
        };
        let commit = view.commit();
        if commit.stream_ref.realm_id() != Some(realm) {
            return Err(protocol("subscription names another Realm"));
        }
        let key = (commit.stream_ref.clone(), commit.stream_position);
        if self
            .positions
            .insert(key, commit.commit_id.clone())
            .is_some_and(|prior| prior != commit.commit_id)
        {
            return Err(protocol(
                "subscription hints conflict at one stream position",
            ));
        }
        self.streams.insert(commit.stream_ref.clone());
        if let Some(digest) = content_hint_digest(view)? {
            if self
                .originals
                .insert((commit.stream_ref.clone(), commit.stream_position), digest)
                .is_some_and(|prior| prior != digest)
            {
                self.revalidate = true;
            }
        } else {
            self.revalidate = true;
        }
        self.discover |= matches!(view, CommittedEventView::Full(full) if matches!(full.event.kind,
            arkret_sdk::EventKind::MemberState | arkret_sdk::EventKind::InviteAccept | arkret_sdk::EventKind::RealmInviteLinkAccept | arkret_sdk::EventKind::RealmCreate | arkret_sdk::EventKind::SidecarContextAttach));
        Ok(true)
    }
}

fn collect_ready_hints<F: Fn() -> bool>(
    realm: &arkret_sdk::RealmId,
    mut frame: HintFrame,
    stream: &mut crate::transport::websocket_rail::CommittedRailSource,
    resume: &mut SubscriptionState,
    is_active: &F,
) -> garth::Result<(HintBatch, Option<HintFrame>, bool)> {
    use futures_util::FutureExt;
    let mut hints = HintBatch::default();
    for index in 0..MAX_HINT_BATCH {
        if !hints.push(realm, &frame)? {
            return Ok((hints, Some(frame), false));
        }
        // Do not wait for another hint or consume beyond the batch budget.
        // The outer loop checks cancellation and the independent discovery timer.
        if index + 1 == MAX_HINT_BATCH || !is_active() {
            break;
        }
        match stream.next_frame().now_or_never() {
            Some(result) => match resume.hint_read(result)? {
                Some(next) => frame = next,
                None => return Ok((hints, None, true)),
            },
            None => break,
        }
    }
    Ok((hints, None, false))
}

#[derive(Default)]
pub(super) struct SubscriptionState {
    cursor: Option<String>,
}

impl SubscriptionState {
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    fn reconnect(&mut self, frame: &HintFrame) -> Option<Duration> {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind as Kind;
        if frame.kind == Kind::ResyncRequired {
            self.reset();
        } else if frame.kind != Kind::Dropped
            && let Some(cursor) = &frame.cursor
        {
            self.cursor = Some(cursor.clone());
        }
        frame.reconnect_after_ms.map(Duration::from_millis)
    }

    fn hint_read<T>(&mut self, result: garth::Result<T>) -> garth::Result<T> {
        if result
            .as_ref()
            .is_err_and(|error| error.is_invalid_cursor())
        {
            // Discovery has its own disposable enumeration cursor. Only a
            // failure on the hint surface may reset this subscription handle.
            self.reset();
        }
        result
    }
}

// This subscription selects exactly the Realm stream. Persist its first
// checkpoint before doing historical reads. Reopening a different transport
// must not silently replace an unfinished cut with a newer one.
fn frozen_boundary_key(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
) -> garth::Result<String> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| protocol("no device scope for subscription"))?;
    if &scope.authority != client.session()?.account_id() {
        return Err(protocol("subscription account changed"));
    }
    let local = crate::secure_key_store::UserLocalStore::new(scope.authority, scope.device_id)
        .map_err(protocol)?;
    Ok(local.secret_key(&format!("events-boundary-v1.{realm}")))
}

fn boundary_hints(frame: &HintFrame, realm: &arkret_sdk::RealmId) -> garth::Result<HintBatch> {
    frame.validate().map_err(protocol)?;
    let heads = frame
        .stream_heads
        .as_ref()
        .ok_or_else(|| protocol("missing initial stream heads"))?;
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let mut hints = HintBatch::default();
    for head in heads {
        if head.stream_ref != stream {
            return Err(protocol("checkpoint includes an unselected stream"));
        }
        hints.streams.insert(stream.clone());
        hints.positions.insert(
            (stream.clone(), head.stream_position),
            head.commit_id.clone(),
        );
    }
    Ok(hints)
}

async fn admit_boundary<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    projector: &RealmIngestProjector,
    is_active: &F,
    current: &mut OwnStationReplica,
    frame: &HintFrame,
) -> garth::Result<()> {
    let hints = boundary_hints(frame, realm)?;
    let mut coverage = None;
    drain_hints(
        client,
        realm,
        &hints,
        projector,
        is_active,
        current,
        &mut coverage,
    )
    .await?;
    for ((stream, position), expected) in hints.positions {
        let head = projector
            .state_store
            .read(|store| store.verified_commit_stream_cursor(&stream))
            .map_err(protocol)?
            .ok_or_else(|| protocol("subscription boundary was not durably installed"))?;
        if head.stream_position < position || current.head(&stream) != Some(&head) {
            return Err(protocol(
                "verified stream has not reached the subscription boundary",
            ));
        }
        if head.stream_position == position {
            if head.commit_id != expected {
                return Err(protocol("subscription boundary commit mismatch"));
            }
        } else {
            // A later head alone cannot prove identity at the frozen position.
            let scan = client
                .scan_commit_stream(&StreamScanRequestBody {
                    stream_ref: stream.clone(),
                    direction: arkret_sdk::StreamScanDirection::After(position.checked_sub(1)),
                    limit: 1,
                })
                .await?;
            let [row] = scan.value()?.committed_events.as_slice() else {
                return Err(protocol("missing original at subscription boundary"));
            };
            let commit = row.commit();
            if commit.stream_ref != stream
                || commit.stream_position != position
                || commit.commit_id != expected
            {
                return Err(protocol(
                    "subscription boundary differs from the admitted original",
                ));
            }
        }
    }
    client.check_session()?;
    if !is_active() {
        return Err(protocol(
            "subscription invalidated before boundary promotion",
        ));
    }
    Ok(())
}

pub(super) async fn subscription<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
    projector: &RealmIngestProjector,
    ctx: &RealmEventsEngineContext,
    is_active: &F,
    current: &mut OwnStationReplica,
    resume: &mut SubscriptionState,
    backoff: &mut RetrySchedule,
) -> garth::Result<Option<Duration>> {
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind as Kind;
    if !is_active() {
        return Ok(None);
    }
    client.check_session()?;
    let key = frozen_boundary_key(client, realm)?;
    let secrets = crate::secure_key_store::default_secure_key_store("inkson");
    let previous = secrets
        .read_secret_bytes_durable(&key)
        .await
        .map_err(protocol)?;
    if let Some(bytes) = previous.as_deref().filter(|bytes| !bytes.is_empty()) {
        let frame: HintFrame = serde_json::from_slice(bytes).map_err(protocol)?;
        admit_boundary(client, realm, projector, is_active, current, &frame).await?;
        if !secrets
            .compare_exchange_secret_bytes_durable(&key, Some(bytes), &[])
            .await
            .map_err(protocol)?
        {
            return Err(protocol("subscription boundary changed during recovery"));
        }
        resume.cursor = frame.cursor;
    }
    let opened = crate::transport::websocket_rail::CommittedRailSource::open(
        http,
        &ctx.websocket_rail,
        realm.clone(),
        resume.cursor.clone(),
    )
    .await;
    let mut stream = resume.hint_read(opened)?;
    client.check_session()?;
    let mut admitted_boundary = false;
    if resume.cursor.is_none() {
        let Some(frame) = resume.hint_read(stream.next_frame().await)? else {
            return Ok(None);
        };
        if frame.kind != Kind::Checkpoint {
            return match frame.kind {
                Kind::Unauthorized => Err(garth::Error::Api {
                    status: 401,
                    error: Box::new(arkret_wire::Problem::new(
                        "unauthenticated",
                        401,
                        "subscription authorization ended",
                    )),
                    retry_after: None,
                }),
                Kind::Quarantined => Err(protocol("subscription stream is quarantined")),
                Kind::ResyncRequired => Ok(resume.reconnect(&frame)),
                _ => Err(protocol(
                    "subscription did not establish its initial boundary",
                )),
            };
        }
        admitted_boundary = !boundary_hints(&frame, realm)?.streams.is_empty();
        let bytes = serde_json::to_vec(&frame).map_err(protocol)?;
        client.check_session()?;
        if !secrets
            .compare_exchange_secret_bytes_durable(&key, previous.as_deref(), &bytes)
            .await
            .map_err(protocol)?
        {
            return Err(protocol("subscription boundary changed during open"));
        }
        admit_boundary(client, realm, projector, is_active, current, &frame).await?;
        if !secrets
            .compare_exchange_secret_bytes_durable(&key, Some(&bytes), &[])
            .await
            .map_err(protocol)?
        {
            return Err(protocol("subscription boundary changed during admission"));
        }
        #[cfg(feature = "spec-conformance")]
        ctx.websocket_rail.record_applied_event_control(&frame);
        resume.cursor = frame.cursor;
    }
    // Admission already drained the exact selected stream. A resumed
    // subscription or an empty boundary still needs an independent cut.
    if !admitted_boundary {
        follow_once(client, realm, projector, is_active, current).await?;
    }
    backoff.reset();
    let mut coverage = None;
    let mut rediscovery = Box::pin(crate::runtime_helpers::sleep_for(DISCOVERY_INTERVAL));
    while is_active() {
        client.check_session()?;
        let selected = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let fully_subscribed = current.snapshot().is_some_and(|cut|
            matches!(cut.visible_stream_heads.as_slice(), [head] if head.stream_ref == selected));
        let frame = tokio::select! {
            frame = stream.next_frame() => resume.hint_read(frame)?,
            _ = &mut rediscovery, if !fully_subscribed => {
                coverage = None;
                follow_once(client, realm, projector, is_active, current).await?;
                backoff.reset();
                rediscovery = Box::pin(crate::runtime_helpers::sleep_for(DISCOVERY_INTERVAL));
                continue;
            }
            _ = ctx.effect.cancelled() => return Ok(None),
        };
        client.check_session()?;
        let Some(mut frame) = frame else {
            return Ok(None);
        };
        if frame.committed_event().is_some() {
            let (hints, control, ended) =
                collect_ready_hints(realm, frame, &mut stream, resume, is_active)?;
            drain_hints(
                client,
                realm,
                &hints,
                projector,
                is_active,
                current,
                &mut coverage,
            )
            .await?;
            backoff.reset();
            if !is_active() {
                return Ok(None);
            }
            if hints.discover {
                coverage = None;
                follow_once(client, realm, projector, is_active, current).await?;
                backoff.reset();
            }
            client.check_session()?;
            if ended {
                return Ok(None);
            }
            let Some(next) = control else {
                continue;
            };
            frame = next;
        }
        // Projected deliveries remain invisible until the trace validates
        // exact coverage and the station supplies the same original tails.
        if frame.kind == Kind::CommittedEvent {
            continue;
        }
        if let Some(anchors) = &frame.anchored_stream_commits {
            let mut hints = HintBatch::default();
            for anchor in anchors {
                let stream = &anchor.stream_ref;
                if stream.realm_id() != Some(realm) {
                    return Err(protocol("anchored tail names another Realm"));
                }
                hints.anchors.push(anchor.clone());
                hints.streams.insert(stream.clone());
                hints.positions.insert(
                    (stream.clone(), anchor.stream_position),
                    anchor.commit_id.clone(),
                );
            }
            hints.revalidate = true;
            drain_hints(
                client,
                realm,
                &hints,
                projector,
                is_active,
                current,
                &mut coverage,
            )
            .await?;
            for ((stream, position), id) in hints.positions {
                let head = projector
                    .state_store
                    .read(|s| s.verified_commit_stream_cursor(&stream))
                    .map_err(protocol)?
                    .ok_or_else(|| protocol("anchored tail missing durable checkpoint"))?;
                if head.stream_position < position
                    || (head.stream_position == position && head.commit_id != id)
                    || current.head(&stream) != Some(&head)
                {
                    return Err(protocol("anchored tail was not admitted"));
                }
            }
            backoff.reset();
        }
        // A control frame is always an invalidation barrier, even when it
        // carries no cursor. It is never absorbed by content deduplication.
        coverage = None;
        match frame.kind {
            Kind::Unauthorized => {
                return Err(garth::Error::Api {
                    status: 401,
                    error: Box::new(arkret_wire::Problem::new(
                        "unauthenticated",
                        401,
                        "subscription authorization ended",
                    )),
                    retry_after: None,
                });
            }
            Kind::Quarantined => return Err(protocol("subscription stream is quarantined")),
            _ => {}
        }
        if !is_active() {
            return Ok(None);
        }
        client.check_session()?;
        let terminal = frame.is_terminal();
        #[cfg(feature = "spec-conformance")]
        ctx.websocket_rail.record_applied_event_control(&frame);
        if terminal {
            return Ok(resume.reconnect(&frame));
        }
        if let Some(cursor) = frame.cursor {
            resume.cursor = Some(cursor);
        }
    }
    Ok(None)
}

async fn follow_once<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    projector: &RealmIngestProjector,
    is_active: &F,
    current: &mut OwnStationReplica,
) -> garth::Result<()> {
    client.check_session()?;
    let list_fence = projector
        .state_store
        .read(|store| store.realm_list_read_fence(realm.as_str()));
    let snapshot = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    let realm_stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    if !is_active() {
        return Ok(());
    }
    drain_from_snapshot(
        client,
        realm,
        &realm_stream,
        &snapshot,
        projector,
        is_active,
        current,
        Some(&list_fence),
        &[],
    )
    .await?;
    Ok(())
}

async fn drain_hints<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    hints: &HintBatch,
    projector: &RealmIngestProjector,
    is_active: &F,
    current: &mut OwnStationReplica,
    coverage: &mut Option<HintCoverage>,
) -> garth::Result<()> {
    client.check_session()?;
    if !is_active() || hints.streams.is_empty() {
        return Ok(());
    }
    if let Some(proof) = coverage.as_ref()
        && proof.covers(client, hints, projector, current)?
    {
        return Ok(());
    }
    *coverage = None;
    // Anchored hints always require a fresh scan. Only the result after
    // anchor matching and publication can be handed to the Account rail.
    let mut pending = if hints.positions.len() == 1 {
        hints
            .positions
            .first_key_value()
            .map(|((stream, position), id)| {
                projector.state_store.read(|store| {
                    store.live_read.begin(arkret_sdk::CommitStreamHead {
                        stream_ref: stream.clone(),
                        stream_position: *position,
                        commit_id: id.clone(),
                    })
                })
            })
    } else {
        None
    };
    let list_fence = projector
        .state_store
        .read(|store| store.realm_list_read_fence(realm.as_str()));
    let snapshot = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    for ((stream, position), commit_id) in &hints.positions {
        let head = snapshot
            .value()?
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == stream)
            .ok_or_else(|| protocol("current cut omits a hinted stream"))?;
        if head.stream_position < *position
            || (head.stream_position == *position && &head.commit_id != commit_id)
        {
            return Err(protocol(
                "current cut does not cover the hinted stream head",
            ));
        }
    }
    let mut originals = HintOriginals::new();
    let mut installed_generation = None;
    for stream in &hints.streams {
        if !is_active() {
            return Ok(());
        }
        if stream.realm_id() != Some(realm) {
            continue;
        }
        let admitted = drain_from_snapshot(
            client,
            realm,
            stream,
            &snapshot,
            projector,
            is_active,
            current,
            Some(&list_fence),
            &hints.anchors,
        )
        .await?;
        installed_generation = admitted.generation;
        if let (Some(pending), Some(generation)) = (&mut pending, installed_generation)
            && is_active()
        {
            pending.publish(|| live_read::Publication {
                generation,
                list_fence: list_fence.clone(),
                snapshot: snapshot.clone(),
                replica: current.clone(),
                pages: admitted.pages,
            });
        }
        for (key, digest) in admitted.originals {
            originals.insert(key, digest);
            if originals.len() > MAX_COVERED_HINTS {
                originals.pop_first();
            }
        }
    }
    if let Some(generation) = installed_generation
        && is_active()
        && projector
            .state_store
            .read(|store| store.current_generation())
            == generation
    {
        client.check_session()?;
        snapshot.value()?;
        while originals.len() > MAX_COVERED_HINTS {
            originals.pop_first();
        }
        *coverage = Some(HintCoverage {
            snapshot,
            generation,
            list_fence,
            originals,
        });
    }
    Ok(())
}

#[cfg(test)]
async fn replay(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    stream: &StreamRef,
    snapshot: &OwnRealmSnapshot,
    saved: Option<&arkret_sdk::CommitStreamHead>,
) -> garth::Result<(OwnStationReplica, Vec<OwnStationScanPage>)> {
    replay_with_admitted_replica(
        client,
        stream,
        snapshot,
        saved,
        OwnStationReplica::new(realm.clone()),
    )
    .await
}

pub(super) async fn drain<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    stream: &StreamRef,
    projector: &RealmIngestProjector,
    is_active: &F,
    current: &mut OwnStationReplica,
) -> garth::Result<()> {
    let list_fence = projector
        .state_store
        .read(|store| store.realm_list_read_fence(realm.as_str()));
    let snapshot = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    drain_from_snapshot(
        client,
        realm,
        stream,
        &snapshot,
        projector,
        is_active,
        current,
        Some(&list_fence),
        &[],
    )
    .await
    .map(|_| ())
}

async fn drain_from_snapshot<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
    stream: &StreamRef,
    snapshot: &OwnRealmSnapshot,
    projector: &RealmIngestProjector,
    is_active: &F,
    current: &mut OwnStationReplica,
    list_fence: Option<&crate::state::RealmListReadFence>,
    anchors: &[AnchoredStreamCommit],
) -> garth::Result<HintAdmission> {
    let mut candidate = current.clone();
    let transition = super::PinDisclosureTransition::install(&mut candidate, snapshot)?;
    own_station::validate_current_product(snapshot.value()?, realm)?;
    let saved = projector
        .state_store
        .read(|s| s.verified_commit_stream_cursor(stream))
        .map_err(protocol)?;
    let (replica, pages) =
        replay_with_admitted_replica(client, stream, snapshot, saved.as_ref(), candidate).await?;
    // Match the anchor before publication. The verified live suffix usually
    // contains its original already. An older tail still needs its exact scan.
    for anchor in anchors.iter().filter(|anchor| &anchor.stream_ref == stream) {
        let mut found = false;
        for page in &pages {
            if let Some(row) = page.rows()?.iter().find(|row| {
                row.commit().stream_ref == *stream
                    && row.commit().stream_position == anchor.stream_position
            }) {
                garth::own_station_results::match_segment_original(anchor, row.commit())?;
                found = true;
                break;
            }
        }
        if !found {
            let scan = client
                .scan_commit_stream(&StreamScanRequestBody {
                    stream_ref: stream.clone(),
                    direction: arkret_sdk::StreamScanDirection::After(
                        anchor.stream_position.checked_sub(1),
                    ),
                    limit: 1,
                })
                .await?;
            let [row] = scan.value()?.committed_events.as_slice() else {
                return Err(protocol("missing original for anchored tail"));
            };
            garth::own_station_results::match_segment_original(anchor, row.commit())?;
        }
    }
    let mut rows = Vec::new();
    let originals = admitted_hint_originals(&pages)?;
    for page in &pages {
        rows.extend(page.rows()?.iter().cloned());
    }
    let batch = committed_views_to_client_events(stream, rows)?;
    if !is_active() {
        return Ok(HintAdmission::default());
    }
    client.check_session()?;
    let installed = install_live_cut(
        client,
        snapshot,
        realm,
        std::slice::from_ref(stream),
        projector,
        &replica,
        transition,
        &pages,
        &batch,
        is_active,
        list_fence,
        false,
    )
    .await?;
    let changed = installed.changed;
    let evidence =
        resolve_stream_agent_keys(&client.http_client()?, &projector.state_store, changed > 0)
            .await?;
    client.check_session()?;
    if !is_active() {
        return Ok(HintAdmission::default());
    }
    let finals = projector.state_store.read(|store| {
        batch
            .iter()
            .filter_map(|e| accepted_direct_message_final(e, projector.digest_suite, store))
            .collect::<Vec<_>>()
    });
    if let Some(mut hub) = projector.message_stream_hub {
        for (event, sender) in finals {
            hub.bind_verified_final(event, &sender)
                .map_err(|e| protocol(e.to_string()))?;
        }
    }
    if changed > 0
        || installed.current_changed
        || installed.material_changed
        || evidence
        || batch.iter().any(|e| {
            e.reducer_input()
                .is_some_and(|event| event.kind == arkret_sdk::EventKind::AgentInteractionSet)
        })
    {
        projector
            .realm_live_epoch
            .update(|v| *v = v.wrapping_add(1));
    }
    // Adopt only the candidate whose history and current pointer committed.
    // Cloning preserves independently admitted heads for every other stream.
    client.check_session()?;
    if is_active() {
        *current = replica;
    }
    if is_active() && projector.reconcile_history_keys {
        let history_keys = projector
            .state_store
            .read(|store| store.historical_content_rosters.clone());
        let previous_revision = history_keys.content_key_revision();
        if let Err(error) = crate::runtime_helpers::boxed_future(|| {
            crate::mls::history_exchange::reconcile(
                client,
                &projector.state_store,
                realm,
                snapshot,
                &pages,
            )
        })
        .await
        {
            tracing::warn!(%error, "history key exchange remains pending");
        }
        if is_active() && history_keys.content_key_revision() != previous_revision {
            projector
                .realm_live_epoch
                .update(|v| *v = v.wrapping_add(1));
        }
    }
    Ok(HintAdmission {
        pages,
        originals,
        generation: Some(installed.generation),
    })
}

/// Install real live history and its current original at one durable pointer;
/// the Account cursor is deliberately outside this independent transaction.
#[cfg(test)]
async fn install_live_current_snapshot<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    snapshot: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::StreamRef,
        arkret_sdk::RealmStateSnapshot,
    >,
    realm: &arkret_sdk::RealmId,
    stream: &StreamRef,
    projector: &RealmIngestProjector,
    replica: &OwnStationReplica,
    pages: &[OwnStationScanPage],
    batch: &[ClientEvent],
    is_active: &F,
    list_fence: Option<&crate::state::RealmListReadFence>,
) -> garth::Result<(usize, bool)> {
    let installed = install_live_cut(
        client,
        snapshot,
        realm,
        std::slice::from_ref(stream),
        projector,
        replica,
        None,
        pages,
        batch,
        is_active,
        list_fence,
        false,
    )
    .await?;
    if installed.current_changed || installed.material_changed {
        projector
            .realm_live_epoch
            .update(|epoch| *epoch = epoch.wrapping_add(1));
    }
    Ok((installed.changed, installed.current_changed))
}

async fn install_live_cut<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    snapshot: &OwnRealmSnapshot,
    realm: &arkret_sdk::RealmId,
    streams: &[StreamRef],
    projector: &RealmIngestProjector,
    replica: &OwnStationReplica,
    transition: Option<super::PinDisclosureTransition>,
    pages: &[OwnStationScanPage],
    batch: &[ClientEvent],
    is_active: &F,
    list_fence: Option<&crate::state::RealmListReadFence>,
    complete_sidecars: bool,
) -> garth::Result<InstalledLiveCut> {
    let account = snapshot.session().account_id().clone();
    let source_guard = || -> anyhow::Result<()> {
        anyhow::ensure!(is_active(), "live current route ended");
        snapshot.value()?;
        Ok(())
    };
    let guard = || -> anyhow::Result<()> {
        source_guard()?;
        projector
            .state_store
            .read(|store| store.require_realm_list_read_fence(realm.as_str(), list_fence))?;
        anyhow::ensure!(
            projector.state_store.read(|store| store.active_authority()) == Some(account.clone()),
            "live current account changed"
        );
        Ok(())
    };
    guard().map_err(crate::state::current_index::current_stage_error)?;
    let location = projector
        .state_store
        .read(|store| store.current_index_location());
    let index = crate::state::CurrentIndex::open_committed(&account, location, || {
        guard()?;
        Ok(projector
            .state_store
            .read(|store| store.current_generation()))
    })
    .await
    .map_err(crate::state::current_index::current_stage_error)?;
    guard().map_err(crate::state::current_index::current_stage_error)?;
    let generation = projector
        .state_store
        .read(|store| store.current_generation());
    if index.is_poisoned() {
        confirm_live_current_pointer(&index, &projector.state_store, &account, generation)
            .await
            .map_err(crate::state::current_index::current_stage_error)?;
        guard().map_err(crate::state::current_index::current_stage_error)?;
    }
    let mut stage = index
        .stage_committed_own_station_snapshot_with_history(
            || {
                guard()?;
                Ok(projector
                    .state_store
                    .read(|store| store.current_generation()))
            },
            snapshot,
            transition,
            pages,
            &guard,
        )
        .await
        .map_err(crate::state::current_index::current_stage_error)?;
    let generation = stage.previous_generation();
    let continuity = stage.product_continuity(realm.as_str()).await;
    let published_generation = stage.generation();
    guard().map_err(crate::state::current_index::current_stage_error)?;
    let current_changed = stage.changed();
    projector
        .state_store
        .write(|store| -> anyhow::Result<()> {
            for stream in streams {
                store.require_own_station_checkpoint_current(client, replica, stream)?;
            }
            Ok(())
        })
        .map_err(crate::state::current_index::current_stage_error)?;
    let transaction = projector.state_store.write(|store| {
        store.verified_projection_transaction(|store| {
            source_guard().map_err(|error| error.to_string())?;
            store
                .require_realm_list_read_fence(realm.as_str(), list_fence)
                .map_err(|error| error.to_string())?;
            if store.active_authority() != Some(account.clone()) {
                return Err("live current account changed before transaction".into());
            }
            let mut changed = 0;
            for page in pages {
                changed += store.ingest_verified_message_history(page)?;
                crate::identity::agent_signer_evidence::index_verified_committed_page(store, page)?;
            }
            changed += ingest_realm_batch(store, &projector.realm_id, batch);
            store
                .evict_redacted_material(
                    &projector.realm_id,
                    batch.iter().filter_map(|item| match item {
                        ClientEvent::Committed(delta) => Some(&delta.view),
                        _ => None,
                    }),
                    &[],
                )
                .map_err(|err| err.to_string())?;
            if complete_sidecars {
                store
                    .sidecar_history_at_snapshot(
                        snapshot.value().map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?;
            }
            for stream in streams {
                store.stage_own_station_commit_stream_checkpoint(client, replica, stream, pages)?;
            }
            snapshot.value().map_err(|error| error.to_string())?;
            if !is_active() || store.active_authority() != Some(account.clone()) {
                return Err("live current account or route changed before commit".into());
            }
            stage.arm_account_commit();
            stage.advance_product_generation(store, continuity);
            Ok(changed)
        })
    });
    let changed = match transaction {
        Ok(changed) => changed,
        Err(error) => {
            rollback_live_current_pointer(&index, &projector.state_store, &account, generation)
                .await
                .map_err(crate::state::current_index::current_stage_error)?;
            return Err(protocol(error));
        }
    };
    let durable = match projector
        .state_store
        .read(|store| store.begin_durable_flush())
    {
        Ok(barrier) => barrier.wait().await,
        Err(error) => Err(error),
    };
    if let Err(error) = durable {
        rollback_live_current_pointer(&index, &projector.state_store, &account, generation)
            .await
            .map_err(crate::state::current_index::current_stage_error)?;
        return Err(protocol(error));
    }
    // A late response from an ended provider may not publish a shared pointer.
    // A mere navigation change can retain the already durable original while
    // its view publication is suppressed by the route guard below.
    if let Err(error) = snapshot.value() {
        rollback_live_current_pointer(&index, &projector.state_store, &account, generation)
            .await
            .map_err(crate::state::current_index::current_stage_error)?;
        return Err(protocol(error));
    }
    if projector.state_store.read(|store| store.active_authority()) != Some(account.clone()) {
        index.poison();
        return Err(protocol("live current account ended before publication"));
    }
    stage.finish();
    guard().map_err(crate::state::current_index::current_stage_error)?;
    crate::sync_engine::publish_current_product_view(
        &index,
        &projector.state_store,
        &account,
        realm.as_str(),
        &source_guard,
    )
    .await
    .map_err(crate::state::current_index::current_stage_error)?;
    guard().map_err(crate::state::current_index::current_stage_error)?;
    let material = projector
        .state_store
        .read(|store| store.historical_content_rosters.clone());
    let material_revision = material.revision();
    for page in pages {
        if let Err(error) = crate::mls::historical_content::prepare_accepted_page(
            client,
            &projector.state_store,
            page,
        )
        .await
        {
            tracing::warn!(%error, "live historical attribution remains pending");
        }
    }
    if let Err(error) = crate::mls::historical_content::prepare_retained_realm(
        client,
        &projector.state_store,
        realm,
    )
    .await
    {
        tracing::warn!(%error, "retained historical attribution remains pending");
    }
    guard().map_err(crate::state::current_index::current_stage_error)?;
    projector
        .state_store
        .read(|store| {
            for page in pages {
                crate::identity::metadata::retain_accepted_page_encrypted_originals(store, page)?;
            }
            Ok::<_, String>(())
        })
        .map_err(protocol)?;
    Ok(InstalledLiveCut {
        changed,
        current_changed,
        material_changed: material.revision() != material_revision,
        generation: published_generation,
    })
}

/// Confirm only the pointer belonging to this store. A poisoned independent
/// live transaction can recover without waiting for an Account frame.
async fn confirm_live_current_pointer(
    index: &crate::state::CurrentIndex,
    store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    generation: u64,
) -> anyhow::Result<()> {
    let barrier = store.read(|store| -> anyhow::Result<_> {
        anyhow::ensure!(
            store.active_authority() == Some(account.clone())
                && store.current_generation() == generation,
            "live current store changed before durability confirmation"
        );
        store.begin_durable_flush()
    })?;
    barrier.wait().await?;
    store.read(|store| -> anyhow::Result<()> {
        anyhow::ensure!(
            store.active_authority() == Some(account.clone())
                && store.current_generation() == generation,
            "live current store changed during durability confirmation"
        );
        index.confirm_durable_pointer(generation)
    })
}

async fn rollback_live_current_pointer(
    index: &crate::state::CurrentIndex,
    store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    generation: u64,
) -> anyhow::Result<()> {
    index.poison();
    store.write(|store| -> anyhow::Result<()> {
        anyhow::ensure!(
            store.active_authority() == Some(account.clone()),
            "live current store changed during rollback"
        );
        // Accepted history remains an independently authenticated prefix. Only
        // the failed current pointer and its derived view are withdrawn; no
        // Account cursor or demand baseline is fabricated or advanced.
        store.batch(|store| {
            store.set_current_generation(generation);
            store.clear_current_product_view();
        });
        Ok(())
    })?;
    confirm_live_current_pointer(index, store, account, generation).await
}

/// Single-flight private reads run across project hint failures and reconnects.
/// Only a verified local mapping can bypass directory discovery. Neither the
/// mapping nor a directory entry replaces the session-bound current and scan.
pub(super) async fn follow_private<F>(
    realm: &arkret_sdk::RealmId,
    projector: &RealmIngestProjector,
    is_active: &impl Fn() -> bool,
    discovery_interval: Duration,
    provide: impl Fn(bool) -> F,
) where
    F: std::future::Future<Output = anyhow::Result<arkret_sdk::http_client::Client>>,
{
    let mut backoff = garth::ReconnectScope::Realm(realm).schedule();
    let mut wakeup = projector
        .state_store
        .read(|store| store.sidecar_history_wakeup.subscribe());
    let mut unauthorized = false;
    while is_active() {
        let result = async {
            let http = provide(std::mem::take(&mut unauthorized))
                .await
                .map_err(crate::runtime_helpers::stream_error)?;
            let client = crate::transport::own_station_results::client_for_http(&http).await?;
            let account = client.session()?.account_id().clone();
            let known = projector
                .state_store
                .read(|s| s.private_stream_for_project(&account, realm.as_str()))
                .map_err(protocol)?;
            let sidecar = match known {
                Some(id) => Some(arkret_sdk::RealmId::new(id).map_err(protocol)?),
                None => {
                    garth::sidecar_query::project_directory(&http, &account, realm, || {
                        client.check_session()?;
                        Ok(is_active())
                    })
                    .await?
                }
            };
            if let Some(id) = sidecar
                && is_active()
                && read_sidecar(&client, &id, &projector.state_store, is_active).await?
                && is_active()
            {
                client.check_session()?;
                projector
                    .realm_live_epoch
                    .update(|v| *v = v.wrapping_add(1));
            }
            Ok::<_, garth::Error>(account)
        }
        .await;
        let account = match result {
            Ok(account) => {
                backoff.reset();
                account
            }
            Err(error) => {
                unauthorized = garth::classify_error(&error) == garth::RunErrorClass::Unauthorized;
                if !retry_after(&mut backoff, is_active, &error).await {
                    return;
                }
                continue;
            }
        };
        // Preserve fast catch-up for an Account frame ahead of local history.
        // The independent timer also discovers a new head when no frame arrives.
        let mut next = Box::pin(crate::runtime_helpers::sleep_for(discovery_interval));
        while is_active() {
            tokio::select! {
                _ = &mut next => break,
                changed = wakeup.changed() => if changed.is_err() { return; },
            }
            if projector.state_store.read(|s| {
                s.private_stream_for_project(&account, realm.as_str())
                    .ok()
                    .flatten()
                    .is_some_and(|id| s.has_pending_sidecar_history(&id))
            }) {
                break;
            }
        }
    }
}

pub(super) async fn read_sidecar<F: Fn() -> bool>(
    client: &OwnStationStateClient,
    sidecar: &arkret_sdk::RealmId,
    state: &crate::runtime::input::StateStoreHandle,
    is_active: &F,
) -> garth::Result<bool> {
    let stream = StreamRef::Realm {
        realm_id: sidecar.clone(),
    };
    let snapshot = client.snapshot_head(&stream).await?;
    let account = snapshot.session().account_id().clone();
    let retained = state
        .read(|store| store.retained_sidecar_replica(sidecar.as_str()))
        .filter(|candidate| {
            candidate
                .complete_sidecar_head(client, &stream)
                .ok()
                .flatten()
                .is_some()
        });
    let keep = retained.is_some();
    let mut replica = retained.unwrap_or_else(|| OwnStationReplica::for_sidecar(sidecar.clone()));
    replica.install_bound_snapshot(&snapshot)?;
    let current = snapshot.value()?;
    if !is_active() {
        return Ok(false);
    }
    if current
        .retention_and_history_floor
        .stream_floors
        .iter()
        .any(|floor| floor.oldest_position > 0)
    {
        state
            .write(|store| -> anyhow::Result<()> {
                client.check_session()?;
                anyhow::ensure!(
                    is_active() && store.active_authority().as_ref() == Some(&account),
                    "Private session changed"
                );
                store.require_sidecar_current_not_superseded(current)?;
                store.invalidate_sidecar_current(Some(sidecar.as_str()));
                Ok(())
            })
            .map_err(protocol)?;
        state
            .read(|store| store.begin_durable_flush())
            .map_err(protocol)?
            .wait()
            .await
            .map_err(protocol)?;
        return Err(protocol(
            "Private history is below the current readable floor",
        ));
    }
    if keep && state.read(|store| store.holds_complete_private_cut(current)) {
        client.check_session()?;
        // The Account subscription may publish an older prefix after the
        // private tail was installed. A matching poll can repair that race
        // without a second scan, but only at the durable, replayed head.
        let id = sidecar.as_str();
        if state.read(|store| store.private_audience_extension(id, current).is_none()) {
            return Ok(false);
        }
        if let Some(head) = replica.complete_sidecar_head(client, &stream)?
            && current.visible_stream_heads.as_slice() == std::slice::from_ref(head)
        {
            let read = state
                .read(|store| store.capture_committed_account_read())
                .map_err(protocol)?;
            let durable = read.sidecar_current(id).await.map_err(protocol)?;
            client.check_session()?;
            if !is_active() || &durable != current {
                return Ok(false);
            }
            return state
                .write(|store| -> anyhow::Result<bool> {
                    client.check_session()?;
                    if !is_active()
                        || !read.matches(store)
                        || store.active_authority().as_ref() != Some(&account)
                        || store.current_reset_required()
                        || store.persist_error().is_some()
                        || store
                            .verified_commit_stream_cursor(&stream)
                            .map_err(anyhow::Error::msg)?
                            .as_ref()
                            != Some(head)
                    {
                        return Ok(false);
                    }
                    store.require_sidecar_current_not_superseded(current)?;
                    Ok(store.extend_private_audience(id, current))
                })
                .map_err(protocol);
        }
    }
    let (replica, pages) = replica
        .replay_sidecar_history(client, &snapshot, &stream, keep)
        .await?;
    let mut bytes = 0usize;
    for page in &pages {
        bytes = bytes
            .checked_add(serde_json::to_vec(page.rows()?).map_err(protocol)?.len())
            .ok_or_else(|| protocol("Private replay capacity overflow"))?;
        if bytes > MAX_REPLAY_BYTES {
            return Err(protocol("Private replay exceeds bounded capacity"));
        }
    }
    client.check_session()?;
    if !is_active() {
        return Ok(false);
    }
    let changed = state
        .write(|store| {
            store.verified_projection_transaction(|store| {
                if !is_active() || store.active_authority().as_ref() != Some(&account) {
                    return Err("Private account changed before replay".into());
                }
                store
                    .require_sidecar_current_not_superseded(
                        snapshot.value().map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .require_own_station_checkpoint_current(client, &replica, &stream)
                    .map_err(|e| e.to_string())?;
                let mut changed = 0;
                for page in &pages {
                    changed += store.ingest_verified_message_history(page)?;
                    crate::identity::agent_signer_evidence::index_verified_committed_page(
                        store, page,
                    )?;
                }
                store
                    .sidecar_history_at_snapshot(current)
                    .map_err(|e| e.to_string())?;
                store.stage_own_station_commit_stream_checkpoint(
                    client, &replica, &stream, &pages,
                )?;
                changed += store.install_own_station_sidecar_current(&snapshot)?;
                client.check_session().map_err(|e| e.to_string())?;
                if !is_active() {
                    return Err("Private route changed before replay".into());
                }
                Ok(changed)
            })
        })
        .map_err(protocol)?;
    state
        .read(|store| store.begin_durable_flush())
        .map_err(protocol)?
        .wait()
        .await
        .map_err(protocol)?;
    client.check_session()?;
    let extended = state.write(|store| {
        if is_active()
            && store.active_authority().as_ref() == Some(&account)
            && store
                .verified_commit_stream_cursor(&stream)
                .ok()
                .flatten()
                .as_ref()
                == replica.head(&stream)
        {
            let extended = store.extend_private_audience(sidecar.as_str(), current);
            store.retain_sidecar_replica(sidecar.as_str(), replica);
            return extended;
        }
        false
    });
    let evidence = resolve_stream_agent_keys(&client.http_client()?, state, changed > 0).await?;
    Ok(changed > 0 || evidence || extended)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod tests;
