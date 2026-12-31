use super::*;

impl CurrentIndex {
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn open(
        authority: &AccountId,
        committed_generation: u64,
        location: CurrentIndexLocation,
    ) -> anyhow::Result<Self> {
        Self::open_committed(authority, location, move || Ok(committed_generation)).await
    }

    /// Open the index with the account store's committed generation read only
    /// once the staging lease is held. A frame staged while this opener waits
    /// has by then either finished or poisoned the index, so the pointer read
    /// here is the one the lease holder left behind. A generation captured
    /// before waiting for the lease can be exactly one commit old and would
    /// refuse a perfectly consistent index.
    pub(crate) async fn open_committed(
        authority: &AccountId,
        location: CurrentIndexLocation,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
    ) -> anyhow::Result<Self> {
        Self::open_committed_using(
            authority,
            location,
            committed_generation,
            platform::Backend::open,
        )
        .await
    }

    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    pub(crate) async fn open_existing_committed(
        authority: &AccountId,
        location: CurrentIndexLocation,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
    ) -> anyhow::Result<Self> {
        let backend = platform::Backend::initialized()?;
        Self::open_committed_using(authority, location, committed_generation, move |_| {
            std::future::ready(Ok(backend))
        })
        .await
    }

    pub(super) async fn open_committed_using<F, Fut>(
        authority: &AccountId,
        location: CurrentIndexLocation,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        open_backend: F,
    ) -> anyhow::Result<Self>
    where
        F: FnOnce(CurrentIndexLocation) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<platform::Backend>>,
    {
        #[cfg(not(target_arch = "wasm32"))]
        let location =
            tokio::task::spawn_blocking(move || -> anyhow::Result<CurrentIndexLocation> {
                let path = std::path::absolute(location.path)?;
                let parent = path
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("current location lacks parent"))?;
                std::fs::create_dir_all(parent)?;
                let path = if path.exists() {
                    std::fs::canonicalize(path)?
                } else {
                    std::fs::canonicalize(parent)?.join(
                        path.file_name()
                            .ok_or_else(|| anyhow::anyhow!("current location lacks filename"))?,
                    )
                };
                Ok(CurrentIndexLocation { path })
            })
            .await??;
        let prefix = format!("{}{}/", CURRENT_PREFIX, hash(authority)?);
        #[cfg(not(target_arch = "wasm32"))]
        let storage_id = location.path.to_string_lossy().to_string();
        #[cfg(target_arch = "wasm32")]
        let storage_id = "inkson.secret.inkson/entries".to_owned();
        let registry_key = format!("{storage_id}/{prefix}");
        let mut read_committed = Some(committed_generation);
        let (shared, fresh) = {
            let mut registry = SHARED_INDICES
                .get_or_init(Default::default)
                .lock()
                .map_err(|_| anyhow::anyhow!("current registry poisoned"))?;
            registry.retain(|_, value| {
                Arc::strong_count(value) > 1 || value.poisoned.load(Ordering::Acquire)
            });
            match registry.get(&registry_key).cloned() {
                Some(shared) => (shared, None),
                None => {
                    // The entry is invisible until inserted, and its lease is
                    // taken before that, so no other opener can stage between
                    // this pointer read and this opener's own check.
                    let committed = match read_committed.take() {
                        Some(read) => read()?,
                        None => unreachable!("committed generation read twice"),
                    };
                    let lease = Arc::new(Mutex::new(()));
                    let guard = lease.clone().try_lock_owned()?;
                    let shared = Arc::new(SharedGeneration {
                        generation: Arc::new(AtomicU64::new(committed)),
                        lease,
                        poisoned: AtomicBool::new(false),
                        pending: AtomicU64::new(0),
                        publication: Default::default(),
                    });
                    registry.insert(registry_key, shared.clone());
                    (shared, Some((guard, committed)))
                }
            }
        };
        let (_lease, committed_generation) = match (fresh, read_committed) {
            (Some(fresh), _) => fresh,
            (None, Some(read)) => {
                let guard = shared.lease.clone().lock_owned().await;
                (guard, read()?)
            }
            (None, None) => unreachable!("committed generation was never read"),
        };
        let _cross = publication_lock::PublicationLock::acquire(location.clone()).await?;
        let backend = open_backend(location.clone()).await?;
        let scope = super::super::account_storage_scope(authority)?;
        let published = backend
            .get(&super::super::account_store::root_key(&scope))
            .await?;
        if let Some(root) = published.as_ref() {
            if super::super::account_store::published_generation(root)? != committed_generation {
                return Err(CurrentGenerationChanged.into());
            }
            if !shared.poisoned.load(Ordering::Acquire)
                && shared.generation.load(Ordering::Acquire) < committed_generation
            {
                shared
                    .generation
                    .store(committed_generation, Ordering::Release);
            }
        }
        anyhow::ensure!(
            shared.generation.load(Ordering::Acquire) == committed_generation
                || (shared.poisoned.load(Ordering::Acquire)
                    && shared.pending.load(Ordering::Acquire) == committed_generation),
            "account current pointer differs from active durable generation"
        );
        if committed_generation > 0
            && backend
                .get(&format!("{prefix}stage/{}", version(committed_generation)))
                .await?
                .is_none()
        {
            let manifests = format!("{prefix}stage/");
            let retained = backend
                .keys(&manifests, None, None, 8)
                .await?
                .iter()
                .map(|key| split_version(key).map(|(_, generation)| generation))
                .collect::<anyhow::Result<Vec<_>>>()?;
            anyhow::bail!(
                "committed current generation {committed_generation} is missing its durable manifest ({prefix}); retained generations: {retained:?}"
            );
        }
        #[cfg(test)]
        let account_scope = published.as_ref().map(|_| scope.clone());
        #[cfg(not(test))]
        let account_scope = Some(scope);
        Ok(Self {
            preview: None,
            backend,
            location,
            account_scope,
            prefix,
            generation: shared.generation.clone(),
            lease: shared.lease.clone(),
            _shared: shared.clone(),
        })
    }

    pub(super) async fn acquire_lease(&self) -> anyhow::Result<CurrentLease> {
        let local = self.lease.clone().lock_owned().await;
        let cross = publication_lock::PublicationLock::acquire(self.location.clone()).await?;
        if let Some(scope) = &self.account_scope {
            let published = self
                .backend
                .get(&super::super::account_store::root_key(scope))
                .await?;
            let actual = published
                .as_ref()
                .map(|root| super::super::account_store::published_generation(root))
                .transpose()?;
            if actual.unwrap_or(0) != self.generation.load(Ordering::Acquire) {
                return Err(CurrentGenerationChanged.into());
            }
        }

        Ok(CurrentLease {
            _local: local,
            _cross: Arc::new(cross),
        })
    }

    pub(in super::super) fn account_publication(
        location: CurrentIndexLocation,
        authority: &AccountId,
        generation: u64,
    ) -> anyhow::Result<Option<AccountPublication>> {
        #[cfg(not(target_arch = "wasm32"))]
        let storage_id = std::fs::canonicalize(location.path)?
            .to_string_lossy()
            .to_string();
        #[cfg(target_arch = "wasm32")]
        let storage_id = {
            let _ = location;
            "inkson.secret.inkson/entries".to_owned()
        };
        let key = format!("{storage_id}/{}{}/", CURRENT_PREFIX, hash(authority)?);
        let registry = SHARED_INDICES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow::anyhow!("current registry poisoned"))?;
        let result = registry
            .get(&key)
            .and_then(|shared| shared.publication.lock().ok()?.clone())
            .filter(|batch| batch.generation == generation);
        Ok(result)
    }

    pub(crate) fn poison(&self) {
        self._shared.poisoned.store(true, Ordering::Release);
    }
    pub(crate) fn is_poisoned(&self) -> bool {
        self._shared.poisoned.load(Ordering::Acquire)
    }
    /// Call only after the account pointer has been confirmed durable.
    pub(crate) fn confirm_durable_pointer(&self, generation: u64) -> anyhow::Result<()> {
        let current = self.generation.load(Ordering::Acquire);
        let pending = self._shared.pending.load(Ordering::Acquire);
        anyhow::ensure!(
            current == generation
                || (pending == generation && current.checked_add(1) == Some(generation)),
            "durable current pointer differs"
        );
        self.generation.store(generation, Ordering::Release);
        self._shared.pending.store(0, Ordering::Release);
        self._shared
            .publication
            .lock()
            .map_err(|_| anyhow::anyhow!("current publication lock poisoned"))?
            .take();
        self._shared.poisoned.store(false, Ordering::Release);
        crate::state::notify_current_change();
        Ok(())
    }
    fn preview_value(&self, prefix: &str, generation: u64) -> Option<&[u8]> {
        let publication = self
            .preview
            .as_ref()
            .filter(|p| p.generation == generation)?;
        let key = format!("{prefix}{}", version(generation));
        let index = publication
            .writes
            .binary_search_by(|(k, _)| k.cmp(&key))
            .ok()?;
        Some(&publication.writes[index].1)
    }

    pub(super) async fn latest<T: serde::de::DeserializeOwned>(
        &self,
        prefix: &str,
        generation: u64,
    ) -> anyhow::Result<Option<T>> {
        if let Some(bytes) = self.preview_value(prefix, generation) {
            return Ok(Some(serde_json::from_slice(bytes)?));
        }
        let rows = self
            .backend
            .scan(
                prefix,
                Some(&format!("{prefix}{}", version(generation))),
                None,
                1,
            )
            .await?;
        rows.into_iter()
            .next()
            .map(|(_, bytes)| serde_json::from_slice(&bytes).map_err(Into::into))
            .transpose()
    }
    pub(super) async fn latest_generation(
        &self,
        prefix: &str,
        generation: u64,
    ) -> anyhow::Result<u64> {
        if self.preview_value(prefix, generation).is_some() {
            return Ok(generation);
        }
        let rows = self
            .backend
            .keys(
                prefix,
                Some(&format!("{prefix}{}", version(generation))),
                None,
                1,
            )
            .await?;
        rows.first()
            .map(|key| {
                key.strip_prefix(prefix)
                    .ok_or_else(|| anyhow::anyhow!("invalid version key"))
                    .and_then(|suffix| Ok(u64::MAX - suffix.parse::<u64>()?))
            })
            .transpose()
            .map(|value| value.unwrap_or(0))
    }
    /// Row key. The selector union is Realm-relative — `RealmProfile` names a
    /// different row in every Realm — so the Realm is part of the key and never
    /// re-derived from the selector.
    pub(super) fn row_prefix(
        &self,
        realm: &str,
        selector: &CurrentSelector,
    ) -> anyhow::Result<String> {
        Ok(format!(
            "{}row/{}/{}/",
            self.prefix,
            hash(&realm)?,
            hash(selector)?
        ))
    }
    pub(super) fn progress_prefix(&self, realm: &str) -> anyhow::Result<String> {
        Ok(format!("{}progress/{}/", self.prefix, hash(&realm)?))
    }
    /// Coverage marks are per Realm. Baseline coverage is a set of independent
    /// commit-stream heads, not a per-target enumeration, so one mark answers
    /// for every selector of the Realm.
    pub(super) fn mark_prefix(&self, realm: &str) -> anyhow::Result<String> {
        Ok(format!("{}coverage/{}/", self.prefix, hash(&realm)?))
    }
    pub(super) fn seen_prefix(
        &self,
        snapshot: &str,
        realm: &str,
        selector: &CurrentSelector,
    ) -> anyhow::Result<String> {
        Ok(format!(
            "{}seen/{}/{}/{}/",
            self.prefix,
            snapshot_key(snapshot)?,
            hash(&realm)?,
            hash(selector)?
        ))
    }
    pub(super) async fn seen_digest(
        &self,
        snapshot: &str,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<Option<arkret_wire::Hash>> {
        let digest = self
            .latest::<arkret_wire::Hash>(&self.seen_prefix(snapshot, realm, selector)?, generation)
            .await?;
        if let Some(digest) = &digest {
            anyhow::ensure!(
                digest.digest_suite()? == arkret_sdk::DigestSuite::Sha256,
                "frozen current row marker requires a canonical SHA256 digest"
            );
        }
        Ok(digest)
    }
    pub(super) fn gc_state_key(&self) -> String {
        format!("{}gc-state", self.prefix)
    }
    pub(super) fn gc_mark_prefix(&self) -> String {
        format!("{}gc-mark/", self.prefix)
    }
    pub(super) fn gc_mark_key(&self, epoch: u64, snapshot: &str) -> String {
        format!("{}{epoch:020}/{snapshot}", self.gc_mark_prefix())
    }
    pub(super) async fn load_state<T: serde::de::DeserializeOwned + Default>(
        &self,
        key: &str,
    ) -> anyhow::Result<T> {
        Ok(self
            .backend
            .get(key)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?
            .unwrap_or_default())
    }
    pub(super) async fn progress_at(
        &self,
        realm: &str,
        generation: u64,
    ) -> anyhow::Result<CurrentRealmProgress> {
        let prefix = self.progress_prefix(realm)?;
        let mut progress: CurrentRealmProgress =
            self.latest(&prefix, generation).await?.unwrap_or_default();
        let reset = self
            .latest::<u64>(&format!("{}reset/", self.prefix), generation)
            .await?
            .unwrap_or(0);
        if self.latest_generation(&prefix, generation).await? < reset {
            progress.reset();
        }
        Ok(progress)
    }
    pub(super) async fn strongest_mark(
        &self,
        realm: &str,
        generation: u64,
    ) -> anyhow::Result<Option<CoverageMark>> {
        self.latest::<CoverageMark>(&self.mark_prefix(realm)?, generation)
            .await
    }
    pub(super) async fn raw_selector(
        &self,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<Option<CurrentState>> {
        let prefix = self.row_prefix(realm, selector)?;
        let row_generation = self.latest_generation(&prefix, generation).await?;
        if let Some(retired) = self.retired(realm, selector, generation).await?
            && retired.generation >= row_generation
        {
            return Ok(None);
        }
        self.latest(&prefix, generation).await
    }
    pub(super) fn retired_prefix(
        &self,
        realm: &str,
        selector: &CurrentSelector,
    ) -> anyhow::Result<String> {
        Ok(format!(
            "{}retired/{}/{}/",
            self.prefix,
            hash(&realm)?,
            hash(selector)?
        ))
    }
    pub(super) async fn retired(
        &self,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<Option<RetiredEntry>> {
        self.latest(&self.retired_prefix(realm, selector)?, generation)
            .await
    }
}
