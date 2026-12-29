use super::*;

impl IndexedDbSecureKeyStore {
    pub(super) fn write_lock(
        &self,
        key: &str,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, SecureKeyStoreError> {
        Ok(self
            .write_locks
            .lock()
            .map_err(|error| SecureKeyStoreError::Backend(format!("write lock: {error}")))?
            .entry(key.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone())
    }

    pub(super) fn begin_mutation(&self, key: &str) -> Result<u64, SecureKeyStoreError> {
        let mut mutations = self
            .mutations
            .lock()
            .map_err(|err| SecureKeyStoreError::Backend(format!("mutation lock: {err}")))?;
        let revision = mutations.entry(key.to_owned()).or_default();
        *revision = revision.wrapping_add(1);
        Ok(*revision)
    }

    pub(super) fn check_mutation(
        mutations: &Mutex<HashMap<String, u64>>,
        key: &str,
        revision: u64,
    ) -> Result<(), SecureKeyStoreError> {
        if !Self::mutation_is_current(mutations, key, revision)? {
            return Err(SecureKeyStoreError::Backend(
                "secret mutation superseded".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn mutation_is_current(
        mutations: &Mutex<HashMap<String, u64>>,
        key: &str,
        revision: u64,
    ) -> Result<bool, SecureKeyStoreError> {
        let current = mutations
            .lock()
            .map_err(|err| SecureKeyStoreError::Backend(format!("mutation lock: {err}")))?;
        Ok(current.get(key).copied() == Some(revision))
    }
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    #[doc(hidden)]
    pub fn close_database_for_test(&self) {
        self.db.0.close();
    }

    /// IndexedDB database version. Bump when the object-store schema
    /// changes; the `onupgradeneeded` handler will fire.
    const DB_VERSION: u32 = 1;
    pub(super) const OBJECT_STORE_ENTRIES: &'static str = "entries";
    pub(super) const OBJECT_STORE_KEYS: &'static str = "wrapping_keys";
    pub(super) const WRAPPING_KEY_PRIMARY: &'static str = "primary";
    const OPEN_DB_TIMEOUT_MS: i32 = 12_000;
    pub(super) const WEB_CRYPTO_TIMEOUT_MS: u64 = 12_000;

    /// Open / create the IndexedDB database, generate (or recover) the
    /// non-extractable AES-GCM wrapping key, then decrypt every
    /// existing entry into the in-process cache. Returns a fully
    /// initialised store ready for sync access via the
    /// [`SecureKeyStore`] trait.
    pub async fn new_async(service_name: &str) -> Result<Self, SecureKeyStoreError> {
        let db_name = format!("inkson.secret.{service_name}");
        Self::trace_bootstrap_stage("1/3 open IndexedDB");
        let db = Self::open_db(&db_name).await?;
        Self::trace_bootstrap_stage("2/3 load or generate wrapping key");
        let crypto_key = Self::load_or_generate_wrapping_key(&db).await?;
        Self::trace_bootstrap_stage("3/3 decrypt cached entries");
        let cache = Self::load_and_decrypt_cache(&db, &crypto_key).await?;
        Self::trace_bootstrap_stage("ready");
        Ok(Self {
            service_name: service_name.to_owned(),
            db_name,
            cache: Arc::new(Mutex::new(cache)),
            mutations: Arc::new(Mutex::new(HashMap::new())),
            write_locks: Arc::new(Mutex::new(HashMap::new())),
            crypto_key: IndexedDbSendBoundary(send_wrapper::SendWrapper::new(Arc::new(crypto_key))),
            db: IndexedDbSendBoundary(send_wrapper::SendWrapper::new(Arc::new(db))),
        })
    }

    pub(super) fn trace_bootstrap_stage(stage: &'static str) {
        // Debug wasm intentionally filters normal INFO traffic. Keep these few
        // milestones visible there so a browser-specific IndexedDB/WebCrypto
        // stall identifies its exact async boundary instead of leaving only an
        // eternal splash with no diagnostic signal.
        #[cfg(debug_assertions)]
        tracing::warn!(target: "secure_store", stage, "secure-store bootstrap stage");
        #[cfg(not(debug_assertions))]
        tracing::info!(target: "secure_store", stage, "secure-store bootstrap stage");
    }

    pub(super) async fn await_web_crypto_promise(
        promise: js_sys::Promise,
        operation: &'static str,
    ) -> Result<wasm_bindgen::JsValue, SecureKeyStoreError> {
        use wasm_bindgen_futures::JsFuture;

        let operation_future = JsFuture::from(promise);
        tokio::pin!(operation_future);
        tokio::select! {
            result = &mut operation_future => result.map_err(|err| {
                SecureKeyStoreError::Backend(format!("{operation} awaited: {err:?}"))
            }),
            () = crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(
                Self::WEB_CRYPTO_TIMEOUT_MS,
            )) => Err(SecureKeyStoreError::Backend(format!(
                "{operation} timed out after {}ms",
                Self::WEB_CRYPTO_TIMEOUT_MS,
            ))),
        }
    }

    /// Await a one-shot IndexedDB request, resolving to its `result()`
    /// or rejecting with its `error()`.
    ///
    /// The guard owns callbacks across `.await` and detaches them before
    /// dropping their Rust owners, including when the future is cancelled.
    pub(super) async fn idb_request_result(
        request: &web_sys::IdbRequest,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;
        type EventClosure = Closure<dyn FnMut(web_sys::Event)>;
        type TimerClosure = Closure<dyn FnMut()>;
        let on_success: std::rc::Rc<std::cell::RefCell<Option<EventClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let on_error: std::rc::Rc<std::cell::RefCell<Option<EventClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let on_timeout: std::rc::Rc<std::cell::RefCell<Option<TimerClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let timer_handle = std::rc::Rc::new(std::cell::Cell::new(None::<i32>));
        let window = web_sys::window()
            .ok_or_else(|| JsValue::from_str("indexedDB request: browser window unavailable"))?;
        let on_success_slot = on_success.clone();
        let on_error_slot = on_error.clone();
        let on_timeout_slot = on_timeout.clone();
        let timer_handle_slot = timer_handle.clone();
        let settled = std::rc::Rc::new(std::cell::Cell::new(false));
        let promise = js_sys::Promise::new(&mut |resolve, reject| {
            let success_settled = settled.clone();
            let success_resolve = resolve.clone();
            let success_reject = reject.clone();
            let success_window = window.clone();
            let success_timer_handle = timer_handle.clone();
            let error_settled = settled.clone();
            let error_reject = reject.clone();
            let error_window = window.clone();
            let error_timer_handle = timer_handle.clone();
            let success = Closure::wrap(Box::new(move |event: web_sys::Event| {
                if success_settled.replace(true) {
                    return;
                }
                if let Some(handle) = success_timer_handle.get() {
                    success_window.clear_timeout_with_handle(handle);
                }
                match event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbRequest>().ok())
                {
                    Some(req) => match req.result() {
                        Ok(value) => {
                            let _ = success_resolve.call1(&JsValue::NULL, &value);
                        }
                        Err(err) => {
                            let _ = success_reject.call1(&JsValue::NULL, &err);
                        }
                    },
                    None => {
                        let _ = success_reject.call1(
                            &JsValue::NULL,
                            &JsValue::from_str("indexedDB request: event has no IdbRequest target"),
                        );
                    }
                }
            }) as Box<dyn FnMut(web_sys::Event)>);
            let error = Closure::wrap(Box::new(move |event: web_sys::Event| {
                if error_settled.replace(true) {
                    return;
                }
                if let Some(handle) = error_timer_handle.get() {
                    error_window.clear_timeout_with_handle(handle);
                }
                let err = event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbRequest>().ok())
                    .and_then(|req| req.error().ok().flatten())
                    .map(JsValue::from)
                    .unwrap_or_else(|| JsValue::from_str("indexedDB request error"));
                let _ = error_reject.call1(&JsValue::NULL, &err);
            }) as Box<dyn FnMut(web_sys::Event)>);
            let timeout_settled = settled.clone();
            let timeout_reject = reject.clone();
            let timeout = Closure::wrap(Box::new(move || {
                if timeout_settled.replace(true) {
                    return;
                }
                let _ = timeout_reject.call1(
                    &JsValue::NULL,
                    &JsValue::from_str(&format!(
                        "indexedDB request timed out after {}ms",
                        Self::OPEN_DB_TIMEOUT_MS
                    )),
                );
            }) as Box<dyn FnMut()>);
            request.set_onsuccess(Some(success.as_ref().unchecked_ref()));
            request.set_onerror(Some(error.as_ref().unchecked_ref()));
            match window.set_timeout_with_callback_and_timeout_and_arguments_0(
                timeout.as_ref().unchecked_ref(),
                Self::OPEN_DB_TIMEOUT_MS,
            ) {
                Ok(handle) => timer_handle_slot.set(Some(handle)),
                Err(err) => {
                    let _ = reject.call1(&JsValue::NULL, &err);
                }
            }
            *on_success_slot.borrow_mut() = Some(success);
            *on_error_slot.borrow_mut() = Some(error);
            *on_timeout_slot.borrow_mut() = Some(timeout);
        });
        // Cancellation must detach callbacks before their Rust owners drop.
        let _guard = IdbRequestGuard {
            request: request.clone(),
            open_request: None,
            window,
            timer: timer_handle,
            _events: vec![on_success, on_error],
            _timeout: on_timeout,
        };
        JsFuture::from(promise).await
    }

    pub(super) async fn open_db(
        db_name: &str,
    ) -> Result<web_sys::IdbDatabase, SecureKeyStoreError> {
        use wasm_bindgen::JsCast;
        let window = web_sys::window().ok_or({
            SecureKeyStoreError::Unsupported("web_sys::window unavailable (non-browser host)")
        })?;
        let factory = window
            .indexed_db()
            .map_err(|err| SecureKeyStoreError::Backend(format!("indexedDB: {err:?}")))?
            .ok_or(SecureKeyStoreError::Unsupported(
                "window.indexedDB unavailable",
            ))?;
        let open_req = factory
            .open_with_u32(db_name, Self::DB_VERSION)
            .map_err(|err| SecureKeyStoreError::Backend(format!("indexedDB.open: {err:?}")))?;
        // onupgradeneeded synchronously creates the two object stores
        // when version bumps (first install: version goes 0 → 1).
        let on_upgrade = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            move |event: web_sys::Event| {
                let request: web_sys::IdbOpenDbRequest = match event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbOpenDbRequest>().ok())
                {
                    Some(r) => r,
                    None => return,
                };
                let db_value = match request.result() {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let db: web_sys::IdbDatabase = match db_value.dyn_into() {
                    Ok(d) => d,
                    Err(_) => return,
                };
                let _ = db.create_object_store(Self::OBJECT_STORE_ENTRIES);
                let _ = db.create_object_store(Self::OBJECT_STORE_KEYS);
            },
        );
        // An open request cannot be cancelled before its upgrade transaction
        // starts. Let the browser own this callback so cancellation still
        // creates a complete v1 database, rather than an empty database at v1.
        let on_upgrade = on_upgrade.into_js_value();
        open_req.set_onupgradeneeded(Some(on_upgrade.unchecked_ref()));
        let open_result = Self::idb_open_request_result(&open_req, Self::OPEN_DB_TIMEOUT_MS).await;
        open_req.set_onupgradeneeded(None);
        let result = open_result.map_err(|err| {
            SecureKeyStoreError::Backend(format!("indexedDB open awaited: {err:?}"))
        })?;
        let db: web_sys::IdbDatabase = result.dyn_into().map_err(|_| {
            SecureKeyStoreError::Backend("open did not return IdbDatabase".to_owned())
        })?;
        let close = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            |event: web_sys::Event| {
                if let Some(db) = event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbDatabase>().ok())
                {
                    db.close();
                }
            },
        )
        .into_js_value();
        db.set_onversionchange(Some(close.unchecked_ref()));
        Ok(db)
    }

    pub(super) async fn idb_open_request_result(
        request: &web_sys::IdbOpenDbRequest,
        timeout_ms: i32,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;
        type EventClosure = Closure<dyn FnMut(web_sys::Event)>;
        type TimerClosure = Closure<dyn FnMut()>;

        let on_success: std::rc::Rc<std::cell::RefCell<Option<EventClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let on_error: std::rc::Rc<std::cell::RefCell<Option<EventClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let on_blocked: std::rc::Rc<std::cell::RefCell<Option<EventClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let on_timeout: std::rc::Rc<std::cell::RefCell<Option<TimerClosure>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let timer_handle = std::rc::Rc::new(std::cell::Cell::new(None::<i32>));
        let settled = std::rc::Rc::new(std::cell::Cell::new(false));
        let window = web_sys::window()
            .ok_or_else(|| JsValue::from_str("indexedDB open: browser window unavailable"))?;

        let on_success_slot = on_success.clone();
        let on_error_slot = on_error.clone();
        let on_blocked_slot = on_blocked.clone();
        let on_timeout_slot = on_timeout.clone();
        let timer_handle_slot = timer_handle.clone();
        let request_for_handlers = request.clone();
        let promise = js_sys::Promise::new(&mut |resolve, reject| {
            let success_settled = settled.clone();
            let success_resolve = resolve.clone();
            let success_reject = reject.clone();
            let success_window = window.clone();
            let success_timer_handle = timer_handle.clone();
            let success = Closure::wrap(Box::new(move |event: web_sys::Event| {
                if success_settled.replace(true) {
                    return;
                }
                if let Some(handle) = success_timer_handle.get() {
                    success_window.clear_timeout_with_handle(handle);
                }
                match event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbOpenDbRequest>().ok())
                {
                    Some(req) => match req.result() {
                        Ok(value) => {
                            let _ = success_resolve.call1(&JsValue::NULL, &value);
                        }
                        Err(err) => {
                            let _ = success_reject.call1(&JsValue::NULL, &err);
                        }
                    },
                    None => {
                        let _ = success_reject.call1(
                            &JsValue::NULL,
                            &JsValue::from_str(
                                "indexedDB open: event has no IdbOpenDbRequest target",
                            ),
                        );
                    }
                }
            }) as Box<dyn FnMut(web_sys::Event)>);

            let error_settled = settled.clone();
            let error_reject = reject.clone();
            let error_window = window.clone();
            let error_timer_handle = timer_handle.clone();
            let error = Closure::wrap(Box::new(move |event: web_sys::Event| {
                if error_settled.replace(true) {
                    return;
                }
                if let Some(handle) = error_timer_handle.get() {
                    error_window.clear_timeout_with_handle(handle);
                }
                let err = event
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::IdbOpenDbRequest>().ok())
                    .and_then(|req| req.error().ok().flatten())
                    .map(JsValue::from)
                    .unwrap_or_else(|| JsValue::from_str("indexedDB open request error"));
                let _ = error_reject.call1(&JsValue::NULL, &err);
            }) as Box<dyn FnMut(web_sys::Event)>);

            let blocked_settled = settled.clone();
            let blocked_reject = reject.clone();
            let blocked_window = window.clone();
            let blocked_timer_handle = timer_handle.clone();
            let blocked = Closure::wrap(Box::new(move |_event: web_sys::Event| {
                if blocked_settled.replace(true) {
                    return;
                }
                if let Some(handle) = blocked_timer_handle.get() {
                    blocked_window.clear_timeout_with_handle(handle);
                }
                let _ = blocked_reject.call1(
                    &JsValue::NULL,
                    &JsValue::from_str(
                        "indexedDB open blocked by another tab or stale database connection",
                    ),
                );
            }) as Box<dyn FnMut(web_sys::Event)>);

            let timeout_settled = settled.clone();
            let timeout_reject = reject.clone();
            let timeout = Closure::wrap(Box::new(move || {
                if timeout_settled.replace(true) {
                    return;
                }
                let _ = timeout_reject.call1(
                    &JsValue::NULL,
                    &JsValue::from_str(&format!("indexedDB open timed out after {timeout_ms}ms")),
                );
            }) as Box<dyn FnMut()>);

            request_for_handlers.set_onsuccess(Some(success.as_ref().unchecked_ref()));
            request_for_handlers.set_onerror(Some(error.as_ref().unchecked_ref()));
            request_for_handlers.set_onblocked(Some(blocked.as_ref().unchecked_ref()));
            match window.set_timeout_with_callback_and_timeout_and_arguments_0(
                timeout.as_ref().unchecked_ref(),
                timeout_ms,
            ) {
                Ok(handle) => timer_handle_slot.set(Some(handle)),
                Err(err) => {
                    let _ = reject.call1(&JsValue::NULL, &err);
                }
            }
            *on_success_slot.borrow_mut() = Some(success);
            *on_error_slot.borrow_mut() = Some(error);
            *on_blocked_slot.borrow_mut() = Some(blocked);
            *on_timeout_slot.borrow_mut() = Some(timeout);
        });

        let _guard = IdbRequestGuard {
            request: request.clone().unchecked_into(),
            open_request: Some(request.clone()),
            window,
            timer: timer_handle,
            _events: vec![on_success, on_error, on_blocked],
            _timeout: on_timeout,
        };
        JsFuture::from(promise).await
    }
}
