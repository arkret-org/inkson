//! Account-owned browser URLs. The registry retains only a bounded set of
//! successful renders. A mounted view owns its URL even after LRU eviction.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use futures_util::FutureExt as _;
use futures_util::future::{LocalBoxFuture, WeakShared};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;

pub(super) struct ObjectUrl {
    pub(super) url: String,
    bytes: usize,
    revoked: Cell<bool>,
}

impl ObjectUrl {
    #[cfg(target_arch = "wasm32")]
    pub(super) fn new(bytes: &[u8], mime: &str) -> Result<Rc<Self>, String> {
        // A navigable blob URL inherits the application origin. Never give
        // untrusted active documents (notably SVG) that origin.
        let url = if mime == "image/svg+xml" {
            use base64::Engine as _;
            format!(
                "data:image/svg+xml;base64,{}",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            )
        } else {
            let parts = js_sys::Array::new();
            parts.push(js_sys::Uint8Array::from(bytes).as_ref());
            let properties = web_sys::BlobPropertyBag::new();
            properties.set_type(match mime {
                "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp"
                | "image/avif" => mime,
                value if value.starts_with("audio/") || value.starts_with("video/") => mime,
                _ => "application/octet-stream",
            });
            let blob = web_sys::Blob::new_with_blob_sequence_and_options(&parts, &properties)
                .map_err(|_| "Cannot create the media Blob")?;
            web_sys::Url::create_object_url_with_blob(&blob)
                .map_err(|_| "Cannot create the media URL")?
        };
        Ok(Rc::new(Self {
            url,
            bytes: bytes.len(),
            revoked: Cell::new(false),
        }))
    }

    fn revoke(&self) {
        if !self.revoked.replace(true) && self.url.starts_with("blob:") {
            #[cfg(target_arch = "wasm32")]
            let _ = web_sys::Url::revoke_object_url(&self.url);
        }
    }
}
impl Drop for ObjectUrl {
    fn drop(&mut self) {
        self.revoke();
    }
}

type Key = (
    u64,
    String,
    arkret_sdk::AccountId,
    arkret_sdk::DeviceId,
    String,
    String,
);
type Flight = LocalBoxFuture<'static, Result<Rc<ObjectUrl>, String>>;

#[derive(Default)]
pub(crate) struct BlobUrls {
    epoch: Cell<u64>,
    pending: RefCell<BTreeMap<Key, WeakShared<Flight>>>,
    live: RefCell<BTreeMap<Key, Weak<ObjectUrl>>>,
    recent: RefCell<VecDeque<Rc<ObjectUrl>>>,
}

impl BlobUrls {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.get()
    }

    pub(crate) fn clear(&self) {
        self.epoch.set(self.epoch.get().wrapping_add(1));
        self.pending.borrow_mut().clear();
        for url in self
            .live
            .take()
            .into_values()
            .filter_map(|url| url.upgrade())
        {
            url.revoke();
        }
        self.recent.borrow_mut().clear();
    }

    fn retain(&self, url: Rc<ObjectUrl>) {
        if url.bytes > MAX_BYTES {
            return;
        }
        let mut recent = self.recent.borrow_mut();
        recent.retain(|old| !Rc::ptr_eq(old, &url));
        let mut bytes = recent.iter().map(|entry| entry.bytes).sum::<usize>() + url.bytes;
        while bytes > MAX_BYTES || recent.len() >= MAX_ENTRIES {
            let Some(old) = recent.pop_front() else { break };
            bytes -= old.bytes;
        }
        recent.push_back(url);
    }

    pub(super) async fn read(
        &self,
        key: Key,
        load: impl Future<Output = Result<Rc<ObjectUrl>, String>> + 'static,
    ) -> Result<Rc<ObjectUrl>, String> {
        if let Some(url) = self.live.borrow().get(&key).and_then(Weak::upgrade) {
            self.retain(url.clone());
            return Ok(url);
        }
        let epoch = self.epoch();
        let flight = {
            let mut pending = self.pending.borrow_mut();
            pending.retain(|_, weak| weak.upgrade().is_some_and(|read| read.peek().is_none()));
            if let Some(read) = pending.get(&key).and_then(WeakShared::upgrade) {
                read
            } else {
                let flight = load.boxed_local().shared();
                if let Some(weak) = flight.downgrade() {
                    pending.insert(key.clone(), weak);
                }
                flight
            }
        };
        let result = flight.await;
        if epoch != self.epoch() {
            return Err(crate::i18n::tr("content.media.session_ended"));
        }
        let url = result?;
        let mut live = self.live.borrow_mut();
        live.retain(|_, url| url.strong_count() > 0);
        live.insert(key, Rc::downgrade(&url));
        self.retain(url.clone());
        Ok(url)
    }
}

impl Drop for BlobUrls {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn key() -> Key {
        let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
        (
            0,
            "https://station.example".into(),
            account.authority,
            account.device_id,
            "avatar".into(),
            "image/png".into(),
        )
    }

    fn url(bytes: usize) -> Rc<ObjectUrl> {
        Rc::new(ObjectUrl {
            url: "blob:test".into(),
            bytes,
            revoked: Cell::new(false),
        })
    }

    #[tokio::test]
    async fn concurrent_readers_share_one_url_until_session_clear() {
        let registry = BlobUrls::default();
        let count = Rc::new(Cell::new(0usize));
        let reads = (0..30).map(|_| {
            let count = count.clone();
            registry.read(key(), async move {
                count.set(count.get() + 1);
                tokio::task::yield_now().await;
                Ok(url(42))
            })
        });
        let urls = futures_util::future::try_join_all(reads).await.unwrap();
        assert_eq!(count.get(), 1);
        assert!(urls.iter().all(|other| Rc::ptr_eq(other, &urls[0])));
        let cached = registry
            .read(key(), async { panic!("repeated fetch") })
            .await
            .unwrap();
        assert!(Rc::ptr_eq(&cached, &urls[0]));
        let mut other = key();
        other.0 += 1;
        let next = registry
            .read(other, async { Ok(url(MAX_BYTES)) })
            .await
            .unwrap();
        assert!(!Rc::ptr_eq(&cached, &next));
        assert_eq!(registry.recent.borrow().len(), 1);
        assert!(!cached.revoked.get());
        registry.clear();
        assert!(cached.revoked.get() && next.revoked.get());
        assert!(registry.live.borrow().is_empty());
    }

    #[tokio::test]
    async fn retired_flight_cannot_repopulate_a_new_session() {
        let registry = Rc::new(BlobUrls::default());
        let retire = registry.clone();
        assert!(
            registry
                .read(key(), async move {
                    retire.clear();
                    Ok(url(42))
                })
                .await
                .is_err()
        );
        assert!(registry.live.borrow().is_empty());
        assert!(
            registry
                .read(key(), async { Err("transient".into()) })
                .await
                .is_err()
        );
        assert!(registry.read(key(), async { Ok(url(42)) }).await.is_ok());
    }
}
