//! Session-local, verified ciphertext. An explicit download remains a consumer across virtual row
//! changes.
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::rc::{Rc, Weak};

use futures_util::FutureExt;
use futures_util::future::{LocalBoxFuture, Shared, WeakShared};

use super::artifact::Builder;

const CACHE_BYTES: u64 = 96 * 1024 * 1024;
const CACHE_ENTRIES: usize = 32;
type Transfer = LocalBoxFuture<'static, Result<Rc<Builder>, ReadFailure>>;

/// Only carry local, typed outcomes across the shared transfer and UI boundary.
/// A remote Problem's detail is neither permission evidence nor display text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ReadFailure {
    #[error("message recovery material pending")]
    WaitingMaterial,
    #[error("attachment key unavailable")]
    NoAttachmentKey,
    #[error("attachment access denied")]
    AccessDenied,
    #[error("message original unavailable")]
    OriginalUnavailable,
    #[error("attachment bytes unavailable")]
    BlobUnavailable,
    #[error("could not load and verify attachment")]
    Failed,
}

impl ReadFailure {
    pub(crate) fn classify(error: anyhow::Error) -> Self {
        if let Some(kind) = error.downcast_ref::<Self>() {
            return *kind;
        }
        if matches!(
            error.downcast_ref::<garth::Error>(),
            Some(garth::Error::Api { status: 403, .. })
        ) {
            return Self::AccessDenied;
        }
        let mut cause = error.downcast_ref::<arkret_sdk::http_client::Error>();
        while let Some(client) = cause {
            use arkret_sdk::http_client::Error;
            match client {
                Error::Shared(source) => cause = Some(source.as_ref()),
                Error::Api { status: 403, .. } => return Self::AccessDenied,
                _ => break,
            }
        }
        Self::Failed
    }

    fn at_stage(error: anyhow::Error, stage: Self) -> Self {
        match Self::classify(error) {
            Self::Failed => stage,
            kind => kind,
        }
    }

    pub(crate) fn original(error: impl Into<anyhow::Error>) -> Self {
        Self::at_stage(error.into(), Self::OriginalUnavailable)
    }

    pub(crate) fn blob(error: anyhow::Error) -> Self {
        Self::at_stage(error, Self::BlobUnavailable)
    }
}

/// Owned by a single explicit file request on the timeline. Holding a paused
/// transfer does not poll it, issue new ranges or authorize a replacement row.
#[derive(Default)]
pub(crate) struct FileDemand {
    held: RefCell<Option<Shared<Transfer>>>,
    cancelled: Cell<bool>,
}

impl FileDemand {
    pub(crate) fn release(&self) {
        self.held.borrow_mut().take();
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.set(true);
        self.release();
    }

    pub(crate) fn active(&self) -> bool {
        !self.cancelled.get()
    }
}

struct PendingTransfer {
    read: WeakShared<Transfer>,
    owner: Option<Weak<FileDemand>>,
}

impl PendingTransfer {
    fn resume(&self) -> Option<Shared<Transfer>> {
        if let Some(owner) = &self.owner
            && !owner.upgrade()?.active()
        {
            return None;
        }
        self.read.upgrade()
    }
}

pub(crate) struct Downloads {
    // Only the latest transfer can bridge a gap. A new transfer displaces
    // the idle one before acquiring a permit, even across timelines.
    handoff: RefCell<Weak<FileDemand>>,
    epoch: Cell<u64>,
    pending: RefCell<HashMap<String, PendingTransfer>>,
    complete: RefCell<VecDeque<(String, Rc<Builder>)>>,
    permits: Rc<tokio::sync::Semaphore>,
}

impl Default for Downloads {
    fn default() -> Self {
        Self {
            handoff: RefCell::default(),
            epoch: Cell::new(0),
            pending: Default::default(),
            complete: Default::default(),
            permits: Rc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}

impl Downloads {
    fn release_handoff(&self) {
        if let Some(demand) = self.handoff.take().upgrade() {
            demand.release();
        }
    }

    pub(crate) fn clear(&self) {
        self.release_handoff();
        self.epoch.set(self.epoch.get().wrapping_add(1));
        self.pending.borrow_mut().clear();
        self.complete.borrow_mut().clear();
    }

    pub(crate) fn discard(&self, key: &str, data: &Rc<Builder>) {
        self.complete
            .borrow_mut()
            .retain(|(id, entry)| id != key || !Rc::ptr_eq(entry, data));
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.get()
    }

    #[cfg(test)]
    async fn get(
        &self,
        key: String,
        fetch: impl Future<Output = anyhow::Result<Builder>> + 'static,
    ) -> anyhow::Result<Rc<Builder>> {
        self.get_for(None, key, fetch).await
    }

    pub(crate) async fn get_for(
        &self,
        demand: Option<&Rc<FileDemand>>,
        key: String,
        fetch: impl Future<Output = anyhow::Result<Builder>> + 'static,
    ) -> anyhow::Result<Rc<Builder>> {
        let active = || demand.is_none_or(|request| request.active());
        anyhow::ensure!(active(), "file request cancelled");
        {
            let mut complete = self.complete.borrow_mut();
            if let Some(index) = complete.iter().position(|(id, _)| id == &key)
                && let Some(entry) = complete.remove(index)
            {
                let data = entry.1.clone();
                complete.push_back(entry);
                return Ok(data);
            }
        }
        let epoch = self.epoch();
        let transfer = {
            let mut pending = self.pending.borrow_mut();
            pending.retain(|_, transfer| transfer.resume().is_some());
            if let Some(existing) = pending.get(&key).and_then(PendingTransfer::resume) {
                existing
            } else {
                let permits = self.permits.clone();
                let transfer = async move {
                    let _permit = permits.acquire().await.map_err(|_| ReadFailure::Failed)?;
                    fetch.await.map(Rc::new).map_err(ReadFailure::classify)
                }
                .boxed_local()
                .shared();
                if let Some(weak) = transfer.downgrade() {
                    pending.insert(
                        key.clone(),
                        PendingTransfer {
                            read: weak,
                            owner: demand.map(Rc::downgrade),
                        },
                    );
                }
                transfer
            }
        };
        // Upgrade the exact pending key *before* dropping the previous
        // owner. Reattachment still follows the caller's fresh checks.
        self.release_handoff();
        if let Some(demand) = demand {
            demand.held.replace(Some(transfer.clone()));
            self.handoff.replace(Rc::downgrade(demand));
        }
        let mut read = transfer.clone();
        let result = std::future::poll_fn(|cx| {
            if !active() || epoch != self.epoch() {
                return std::task::Poll::Ready(Err(ReadFailure::Failed));
            }
            std::pin::Pin::new(&mut read).poll(cx)
        })
        .await;
        if let Some(demand) = demand {
            demand
                .held
                .borrow_mut()
                .take_if(|held| held.ptr_eq(&transfer));
        }
        anyhow::ensure!(active(), "file request cancelled");
        let data = result?;
        anyhow::ensure!(epoch == self.epoch(), "attachment cache was cleared");
        let mut complete = self.complete.borrow_mut();
        if data.size() <= CACHE_BYTES && !complete.iter().any(|(id, _)| id == &key) {
            let mut bytes = data.size() + complete.iter().map(|(_, item)| item.size()).sum::<u64>();
            while bytes > CACHE_BYTES || complete.len() >= CACHE_ENTRIES {
                if let Some((_, first)) = complete.pop_front() {
                    bytes -= first.size();
                }
            }
            complete.push_back((key, data.clone()));
        }
        Ok(data)
    }
}

/// AEAD boundaries stay intact inside each HTTP byte range, including the tag on an empty file.
#[derive(Clone, Copy)]
pub(crate) struct Segments {
    size: u64,
    segment: u64,
    count: u32,
}

impl Segments {
    pub(crate) fn new(size: u64, segment: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(size <= 64 * 1024 * 1024, "attachment exceeds client limit");
        let count = arkret_models_crypto::stream_segment_count(size, segment.try_into()?)?;
        Ok(Self {
            size,
            segment,
            count,
        })
    }

    pub(crate) fn offset(self, index: u32) -> u64 {
        self.size.min(u64::from(index) * self.segment) + u64::from(index) * 16
    }

    pub(crate) fn total(self) -> u64 {
        self.offset(self.count)
    }

    pub(crate) fn batches(self) -> impl Iterator<Item = std::ops::Range<u32>> {
        let width = ((1024 * 1024 / self.segment).clamp(1, 4)) as u32;
        (0..self.count)
            .step_by(width as usize)
            .map(move |start| start..(start + width).min(self.count))
    }

    pub(crate) fn length(self, batch: &std::ops::Range<u32>) -> usize {
        (self.offset(batch.end) - self.offset(batch.start)) as usize
    }

    pub(crate) fn parts(
        self,
        batch: std::ops::Range<u32>,
        bytes: &[u8],
    ) -> impl Iterator<Item = (u32, &[u8])> {
        let base = self.offset(batch.start);
        batch.map(move |i| {
            (
                i,
                &bytes[(self.offset(i) - base) as usize..(self.offset(i + 1) - base) as usize],
            )
        })
    }

    pub(crate) async fn read(
        self,
        staged: &Builder,
        batch: &std::ops::Range<u32>,
    ) -> anyhow::Result<Vec<u8>> {
        staged
            .read_range(self.offset(batch.start), self.length(batch))
            .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::task::Poll;

    use futures_util::poll;

    use super::*;

    #[test]
    fn ranges_cover_default_maximum_empty_and_short_final_segments() {
        let maximum = Segments::new(64 << 20, 256 << 10).unwrap();
        assert_eq!(maximum.batches().count(), 64);
        assert_eq!(maximum.total(), (64 << 20) + 256 * 16);
        assert_eq!(maximum.length(&(0..4)), (1 << 20) + 64);
        for size in [0, 1, 262144, 262145, (1 << 20) + 11] {
            let segments = Segments::new(size, 262144).unwrap();
            let mut offset = 0;
            let mut count = 0;
            for batch in segments.batches() {
                assert_eq!(segments.offset(batch.start), offset);
                let bytes = vec![0; segments.length(&batch)];
                for (i, part) in segments.parts(batch, &bytes) {
                    assert_eq!(i, count);
                    assert_eq!(
                        part.len() as u64,
                        (size.saturating_sub(i as u64 * 262144)).min(262144) + 16
                    );
                    offset += part.len() as u64;
                    count += 1;
                }
            }
            assert_eq!(offset, segments.total());
        }
    }

    #[tokio::test]
    async fn maximum_ciphertext_can_be_staged_and_replayed_in_bounded_batches() {
        let segments = Segments::new(64 << 20, 256 << 10).unwrap();
        let mut staged = Builder::new("application/octet-stream", false).unwrap();
        for batch in segments.batches() {
            let mut bytes = Vec::with_capacity(segments.length(&batch));
            for index in batch {
                bytes.resize(bytes.len() + (256 << 10) + 16, index as u8);
            }
            staged.push(&bytes).unwrap();
        }
        assert_eq!(staged.size(), 67_112_960);
        for batch in segments.batches() {
            let bytes = segments.read(&staged, &batch).await.unwrap();
            assert_eq!(bytes.len(), (1 << 20) + 64);
            for (index, part) in segments.parts(batch, &bytes) {
                assert!(part.iter().all(|byte| *byte == index as u8));
            }
        }
    }

    #[tokio::test]
    async fn concurrent_readers_survive_first_cancellation_and_remount_without_fetching() {
        let downloads = Downloads::default();
        let (ready, wait) = tokio::sync::oneshot::channel();
        let mut first = Box::pin(downloads.get("same".into(), async {
            wait.await?;
            let mut data = Builder::new("application/octet-stream", false)?;
            data.push(b"verified bytes")?;
            Ok(data)
        }));
        assert!(matches!(poll!(&mut first), Poll::Pending));
        let mut second =
            Box::pin(downloads.get("same".into(), async { panic!("duplicate fetch") }));
        assert!(matches!(poll!(&mut second), Poll::Pending));
        drop(first);
        ready.send(()).unwrap();
        let value = second.await.unwrap();
        assert_eq!(value.read_range(0, 14).await.unwrap(), b"verified bytes");
        let reused = downloads
            .get("same".into(), async { panic!("repeated fetch") })
            .await
            .unwrap();
        assert!(Rc::ptr_eq(&value, &reused));
        downloads.clear();
        assert!(
            downloads
                .get("same".into(), async { anyhow::bail!("cold") })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_file_cannot_resume_or_satisfy_a_new_click() {
        let downloads = Downloads::default();
        let old = Rc::new(FileDemand::default());
        let (ready, wait) = tokio::sync::oneshot::channel::<()>();
        let mut pending = Box::pin(downloads.get_for(Some(&old), "file".into(), async {
            wait.await?;
            panic!("cancelled read resumed")
        }));
        assert!(poll!(&mut pending).is_pending());
        old.cancel();
        ready.send(()).unwrap();
        let next = Rc::new(FileDemand::default());
        downloads
            .get_for(Some(&next), "file".into(), async {
                Builder::new("application/octet-stream", false)
            })
            .await
            .unwrap();
        assert!(pending.await.is_err());
        assert!(
            downloads
                .get_for(Some(&old), "file".into(), async {
                    panic!("cancelled request was restarted")
                })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn paused_file_releases_on_clear_or_competing_read() {
        for clear in [true, false] {
            let downloads = Downloads::default();
            let request = Rc::new(FileDemand::default());
            let (ready, wait) = tokio::sync::oneshot::channel::<()>();
            let mut pending = Box::pin(downloads.get_for(Some(&request), "file".into(), async {
                wait.await?;
                unreachable!()
            }));
            assert!(poll!(&mut pending).is_pending());
            drop(pending);
            assert!(!ready.is_closed());
            if clear {
                downloads.clear();
            } else {
                downloads
                    .get("other".into(), async {
                        Builder::new("application/octet-stream", false)
                    })
                    .await
                    .unwrap();
            }
            assert!(ready.is_closed());
            assert_eq!(downloads.permits.available_permits(), 2);
        }
    }

    #[tokio::test]
    async fn unavailable_attachment_preserves_sibling_and_allows_independent_retry() {
        let downloads = Downloads::default();
        let read = || async {
            let mut data = Builder::new("application/octet-stream", false)?;
            data.push(b"verified")?;
            Ok(data)
        };
        let sibling = downloads.get("sibling".into(), read()).await.unwrap();
        let error = downloads
            .get("missing".into(), async {
                Err(ReadFailure::BlobUnavailable.into())
            })
            .await
            .err()
            .unwrap();
        assert_eq!(ReadFailure::classify(error), ReadFailure::BlobUnavailable);
        let reused = downloads
            .get("sibling".into(), async { panic!("sibling evicted") })
            .await
            .unwrap();
        assert!(Rc::ptr_eq(&sibling, &reused));
        let retry = downloads.get("missing".into(), read()).await.unwrap();
        assert_eq!(retry.read_range(0, 8).await.unwrap(), b"verified");
    }

    #[tokio::test]
    async fn failed_cancelled_and_cleared_transfers_do_not_publish() {
        let downloads = Downloads::default();
        let (ready, wait) = tokio::sync::oneshot::channel::<()>();
        let mut abandoned = Box::pin(downloads.get("key".into(), async {
            wait.await?;
            unreachable!()
        }));
        assert!(poll!(&mut abandoned).is_pending());
        drop(abandoned);
        assert!(ready.send(()).is_err());
        let (ready, wait) = tokio::sync::oneshot::channel::<()>();
        let mut old = Box::pin(downloads.get("key".into(), async {
            wait.await?;
            Builder::new("application/octet-stream", false)
        }));
        assert!(poll!(&mut old).is_pending());
        downloads.clear();
        ready.send(()).unwrap();
        assert!(old.await.is_err());
        assert!(
            downloads
                .get("key".into(), async { anyhow::bail!("incomplete") })
                .await
                .is_err()
        );
        assert!(
            downloads
                .get("key".into(), async {
                    Builder::new("application/octet-stream", false)
                })
                .await
                .is_ok()
        );
    }
}
