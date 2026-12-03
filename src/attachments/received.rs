//! Session-local, verified ciphertext. Only active consumers own a pending transfer.
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::rc::Rc;

use futures_util::FutureExt;
use futures_util::future::{LocalBoxFuture, WeakShared};

use super::artifact::Builder;

const CACHE_BYTES: u64 = 96 * 1024 * 1024;
const CACHE_ENTRIES: usize = 32;
type Transfer = LocalBoxFuture<'static, Result<Rc<Builder>, String>>;

pub(crate) struct Downloads {
    epoch: Cell<u64>,
    pending: RefCell<HashMap<String, WeakShared<Transfer>>>,
    complete: RefCell<VecDeque<(String, Rc<Builder>)>>,
    permits: Rc<tokio::sync::Semaphore>,
}

impl Default for Downloads {
    fn default() -> Self {
        Self {
            epoch: Cell::new(0),
            pending: Default::default(),
            complete: Default::default(),
            permits: Rc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}

impl Downloads {
    pub(crate) fn clear(&self) {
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

    pub(crate) async fn get(
        &self,
        key: String,
        fetch: impl Future<Output = anyhow::Result<Builder>> + 'static,
    ) -> anyhow::Result<Rc<Builder>> {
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
            pending.retain(|_, transfer| transfer.upgrade().is_some());
            if let Some(existing) = pending.get(&key).and_then(WeakShared::upgrade) {
                existing
            } else {
                let permits = self.permits.clone();
                let transfer = async move {
                    let _permit = permits.acquire().await.map_err(|e| e.to_string())?;
                    fetch
                        .await
                        .map(Rc::new)
                        .map_err(|error| format!("{error:#}"))
                }
                .boxed_local()
                .shared();
                if let Some(weak) = transfer.downgrade() {
                    pending.insert(key.clone(), weak);
                }
                transfer
            }
        };
        let data = transfer.await.map_err(anyhow::Error::msg)?;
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

    pub(crate) fn parts<'a>(
        self,
        batch: std::ops::Range<u32>,
        bytes: &'a [u8],
    ) -> impl Iterator<Item = (u32, &'a [u8])> {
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
