use super::*;

impl IndexedDbSecureKeyStore {
    pub(super) async fn idb_write_committed(
        tx: &web_sys::IdbTransaction,
        request: &web_sys::IdbRequest,
    ) -> Result<(), SecureKeyStoreError> {
        use wasm_bindgen::JsCast;
        use wasm_bindgen::closure::Closure;
        struct Guard {
            tx: web_sys::IdbTransaction,
            _done: Closure<dyn FnMut(web_sys::Event)>,
            _failed: Closure<dyn FnMut(web_sys::Event)>,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                self.tx.set_oncomplete(None);
                self.tx.set_onabort(None);
                self.tx.set_onerror(None);
                let _ = self.tx.abort();
            }
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let sender = std::rc::Rc::new(std::cell::RefCell::new(Some(sender)));
        let done_sender = sender.clone();
        let done = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            if let Some(sender) = done_sender.borrow_mut().take() {
                let _ = sender.send(Ok(()));
            }
        });
        let failed = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            if let Some(sender) = sender.borrow_mut().take() {
                let _ = sender.send(Err(SecureKeyStoreError::Backend(
                    "secret transaction aborted".into(),
                )));
            }
        });
        tx.set_oncomplete(Some(done.as_ref().unchecked_ref()));
        tx.set_onabort(Some(failed.as_ref().unchecked_ref()));
        tx.set_onerror(Some(failed.as_ref().unchecked_ref()));
        let _guard = Guard {
            tx: tx.clone(),
            _done: done,
            _failed: failed,
        };
        let (request_result, completion) = tokio::join!(Self::idb_request_result(request), async {
            tokio::select! {
                result = receiver => result.map_err(|_| SecureKeyStoreError::Backend("secret transaction channel closed".into()))?,
                _ = crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(12)) =>
                    Err(SecureKeyStoreError::Backend("secret transaction completion timeout".into())),
            }
        });
        request_result
            .map_err(|err| SecureKeyStoreError::Backend(format!("secret request: {err:?}")))?;
        completion
    }

    pub(super) async fn idb_put_value(
        db: &web_sys::IdbDatabase,
        store: &str,
        key: &str,
        value: &wasm_bindgen::JsValue,
    ) -> Result<(), SecureKeyStoreError> {
        use wasm_bindgen::JsValue;
        let tx = db
            .transaction_with_str_and_mode(store, web_sys::IdbTransactionMode::Readwrite)
            .map_err(|err| SecureKeyStoreError::Backend(format!("tx open rw: {err:?}")))?;
        let obj_store = tx
            .object_store(store)
            .map_err(|err| SecureKeyStoreError::Backend(format!("objectStore: {err:?}")))?;
        let request = obj_store
            .put_with_key(value, &JsValue::from_str(key))
            .map_err(|err| SecureKeyStoreError::Backend(format!("put: {err:?}")))?;
        Self::idb_write_committed(&tx, &request).await
    }

    /// `add` (insert-if-absent) variant of [`idb_put_value`]. Rejects with a
    /// `ConstraintError` when `key` already exists, which callers use for atomic
    /// first-writer-wins semantics (IndexedDB serialises the readwrite
    /// transactions, so exactly one concurrent `add` for the same key succeeds).
    pub(super) async fn idb_add_value(
        db: &web_sys::IdbDatabase,
        store: &str,
        key: &str,
        value: &wasm_bindgen::JsValue,
    ) -> Result<(), SecureKeyStoreError> {
        use wasm_bindgen::JsValue;
        let tx = db
            .transaction_with_str_and_mode(store, web_sys::IdbTransactionMode::Readwrite)
            .map_err(|err| SecureKeyStoreError::Backend(format!("tx open rw: {err:?}")))?;
        let obj_store = tx
            .object_store(store)
            .map_err(|err| SecureKeyStoreError::Backend(format!("objectStore: {err:?}")))?;
        let request = obj_store
            .add_with_key(value, &JsValue::from_str(key))
            .map_err(|err| SecureKeyStoreError::Backend(format!("add: {err:?}")))?;
        Self::idb_write_committed(&tx, &request).await
    }

    pub(super) async fn idb_delete_value(
        db: &web_sys::IdbDatabase,
        store: &str,
        key: &str,
    ) -> Result<(), SecureKeyStoreError> {
        use wasm_bindgen::JsValue;
        let tx = db
            .transaction_with_str_and_mode(store, web_sys::IdbTransactionMode::Readwrite)
            .map_err(|err| SecureKeyStoreError::Backend(format!("tx open rw: {err:?}")))?;
        let obj_store = tx
            .object_store(store)
            .map_err(|err| SecureKeyStoreError::Backend(format!("objectStore: {err:?}")))?;
        let request = obj_store
            .delete(&JsValue::from_str(key))
            .map_err(|err| SecureKeyStoreError::Backend(format!("delete: {err:?}")))?;
        Self::idb_write_committed(&tx, &request).await
    }

    /// Read every entry in `store` as `(key, value)` via `getAll` +
    /// `getAllKeys`, each awaited through [`Self::idb_request_result`].
    pub(super) async fn idb_all_entries(
        db: &web_sys::IdbDatabase,
        store: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, SecureKeyStoreError> {
        use wasm_bindgen::JsValue;
        let prefix = "inkson.current.v1/";
        let before = web_sys::IdbKeyRange::upper_bound_with_open(&JsValue::from_str(prefix), true)
            .map_err(|e| SecureKeyStoreError::Backend(format!("secret cache range: {e:?}")))?;
        let after = web_sys::IdbKeyRange::lower_bound(&JsValue::from_str(&format!("{prefix}~")))
            .map_err(|e| SecureKeyStoreError::Backend(format!("secret cache range: {e:?}")))?;
        let mut entries = Self::idb_entries_in_range(db, store, before.as_ref()).await?;
        entries.extend(Self::idb_entries_in_range(db, store, after.as_ref()).await?);
        Ok(entries)
    }

    pub(super) async fn idb_entries_in_range(
        db: &web_sys::IdbDatabase,
        store: &str,
        range: &wasm_bindgen::JsValue,
    ) -> Result<Vec<(String, Vec<u8>)>, SecureKeyStoreError> {
        use js_sys::{Object, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        let tx = db
            .transaction_with_str(store)
            .map_err(|err| SecureKeyStoreError::Backend(format!("tx open: {err:?}")))?;
        let obj_store = tx
            .object_store(store)
            .map_err(|err| SecureKeyStoreError::Backend(format!("objectStore: {err:?}")))?;
        // getAll + getAllKeys is the simplest cross-browser way to
        // enumerate without cursor-callback gymnastics.
        let values_req = obj_store
            .get_all_with_key(range)
            .map_err(|err| SecureKeyStoreError::Backend(format!("getAll: {err:?}")))?;
        let keys_req = obj_store
            .get_all_keys_with_key(range)
            .map_err(|err| SecureKeyStoreError::Backend(format!("getAllKeys: {err:?}")))?;
        // Both requests begin as soon as they are created. Install both event
        // handlers before yielding to the browser; otherwise getAllKeys can
        // finish while getAll is awaited and its one-shot success event is
        // lost, leaving secure-store startup pending forever.
        let (values, keys) = tokio::join!(
            Self::idb_request_result(&values_req),
            Self::idb_request_result(&keys_req)
        );
        let values = values
            .map_err(|err| SecureKeyStoreError::Backend(format!("getAll awaited: {err:?}")))?;
        let keys = keys
            .map_err(|err| SecureKeyStoreError::Backend(format!("getAllKeys awaited: {err:?}")))?;
        let values_arr: js_sys::Array = values.into();
        let keys_arr: js_sys::Array = keys.into();
        let len = std::cmp::min(values_arr.length(), keys_arr.length()) as usize;
        let mut out = Vec::with_capacity(len);
        for i in 0..len as u32 {
            let key_value = keys_arr.get(i);
            let entry_value = values_arr.get(i);
            let Some(key_str) = key_value.as_string() else {
                continue;
            };
            // entry_value is an Object with { iv: Uint8Array, ct: Uint8Array }.
            let obj: Object = match entry_value.dyn_into() {
                Ok(o) => o,
                Err(_) => continue,
            };
            let iv = Reflect::get(&obj, &JsValue::from_str("iv"))
                .ok()
                .and_then(|v| v.dyn_into::<Uint8Array>().ok());
            let ct = Reflect::get(&obj, &JsValue::from_str("ct"))
                .ok()
                .and_then(|v| v.dyn_into::<Uint8Array>().ok());
            let (Some(iv), Some(ct)) = (iv, ct) else {
                continue;
            };
            let mut iv_bytes = vec![0u8; iv.length() as usize];
            iv.copy_to(&mut iv_bytes);
            let mut ct_bytes = vec![0u8; ct.length() as usize];
            ct.copy_to(&mut ct_bytes);
            let mut packed = Vec::with_capacity(iv_bytes.len() + ct_bytes.len());
            packed.extend_from_slice(&iv_bytes);
            packed.extend_from_slice(&ct_bytes);
            out.push((key_str, packed));
        }
        Ok(out)
    }

    /// Encrypt `plain` against the non-extractable CryptoKey via
    /// `SubtleCrypto.encrypt({ name: "AES-GCM", iv })`. Returns
    /// `[iv (12 bytes) || ciphertext]` so the on-disk record is
    /// self-contained.
    pub(super) async fn subtle_encrypt(
        crypto_key: &wasm_bindgen::JsValue,
        plain: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), SecureKeyStoreError> {
        Self::subtle_encrypt_bound(crypto_key, plain, b"").await
    }

    pub(super) async fn subtle_encrypt_bound(
        crypto_key: &wasm_bindgen::JsValue,
        plain: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), SecureKeyStoreError> {
        use js_sys::{Object, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        let window = web_sys::window().ok_or(SecureKeyStoreError::Unsupported(
            "web_sys::window unavailable",
        ))?;
        let subtle = window
            .crypto()
            .map_err(|err| SecureKeyStoreError::Backend(format!("crypto: {err:?}")))?
            .subtle();
        let mut iv = [0u8; 12];
        getrandom::fill(&mut iv)
            .map_err(|err| SecureKeyStoreError::Backend(format!("getrandom iv: {err}")))?;
        let iv_array = Uint8Array::new_with_length(12);
        iv_array.copy_from(&iv);
        let algo = Object::new();
        if !aad.is_empty() {
            Reflect::set(&algo, &"additionalData".into(), &Uint8Array::from(aad)).map_err(
                |err| SecureKeyStoreError::Backend(format!("AES-GCM additional data: {err:?}")),
            )?;
        }
        Reflect::set(
            &algo,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|err| SecureKeyStoreError::Backend(format!("algo name: {err:?}")))?;
        Reflect::set(&algo, &JsValue::from_str("iv"), &iv_array)
            .map_err(|err| SecureKeyStoreError::Backend(format!("algo iv: {err:?}")))?;
        let plain_array = Uint8Array::new_with_length(plain.len() as u32);
        plain_array.copy_from(plain);
        let key_typed: web_sys::CryptoKey = crypto_key
            .clone()
            .dyn_into()
            .map_err(|_| SecureKeyStoreError::Backend("wrapping key not CryptoKey".to_owned()))?;
        let promise = subtle
            .encrypt_with_object_and_buffer_source(&algo, &key_typed, plain_array.as_ref())
            .map_err(|err| SecureKeyStoreError::Backend(format!("subtle.encrypt: {err:?}")))?;
        let result = Self::await_web_crypto_promise(promise, "subtle.encrypt AES-GCM").await?;
        let buf: js_sys::ArrayBuffer = result.dyn_into().map_err(|_| {
            SecureKeyStoreError::Backend("encrypt did not return ArrayBuffer".to_owned())
        })?;
        let view = Uint8Array::new(&buf);
        let mut ct = vec![0u8; view.length() as usize];
        view.copy_to(&mut ct);
        Ok((iv.to_vec(), ct))
    }

    pub(super) async fn subtle_decrypt(
        crypto_key: &wasm_bindgen::JsValue,
        packed: &[u8],
    ) -> Result<Vec<u8>, SecureKeyStoreError> {
        Self::subtle_decrypt_bound(crypto_key, packed, b"").await
    }

    pub(super) async fn subtle_decrypt_bound(
        crypto_key: &wasm_bindgen::JsValue,
        packed: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecureKeyStoreError> {
        use js_sys::{Object, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        if packed.len() < 12 {
            return Err(SecureKeyStoreError::Backend(
                "subtle_decrypt: packed too short".to_owned(),
            ));
        }
        let (iv, ct) = packed.split_at(12);
        let window = web_sys::window().ok_or(SecureKeyStoreError::Unsupported(
            "web_sys::window unavailable",
        ))?;
        let subtle = window
            .crypto()
            .map_err(|err| SecureKeyStoreError::Backend(format!("crypto: {err:?}")))?
            .subtle();
        let iv_array = Uint8Array::new_with_length(12);
        iv_array.copy_from(iv);
        let algo = Object::new();
        if !aad.is_empty() {
            Reflect::set(&algo, &"additionalData".into(), &Uint8Array::from(aad)).map_err(
                |err| SecureKeyStoreError::Backend(format!("AES-GCM additional data: {err:?}")),
            )?;
        }
        Reflect::set(
            &algo,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|err| SecureKeyStoreError::Backend(format!("algo name: {err:?}")))?;
        Reflect::set(&algo, &JsValue::from_str("iv"), &iv_array)
            .map_err(|err| SecureKeyStoreError::Backend(format!("algo iv: {err:?}")))?;
        let ct_array = Uint8Array::new_with_length(ct.len() as u32);
        ct_array.copy_from(ct);
        let key_typed: web_sys::CryptoKey = crypto_key
            .clone()
            .dyn_into()
            .map_err(|_| SecureKeyStoreError::Backend("wrapping key not CryptoKey".to_owned()))?;
        let promise = subtle
            .decrypt_with_object_and_buffer_source(&algo, &key_typed, ct_array.as_ref())
            .map_err(|err| SecureKeyStoreError::Backend(format!("subtle.decrypt: {err:?}")))?;
        let result = Self::await_web_crypto_promise(promise, "subtle.decrypt AES-GCM").await?;
        let buf: js_sys::ArrayBuffer = result.dyn_into().map_err(|_| {
            SecureKeyStoreError::Backend("decrypt did not return ArrayBuffer".to_owned())
        })?;
        let view = Uint8Array::new(&buf);
        let mut out = vec![0u8; view.length() as usize];
        view.copy_to(&mut out);
        Ok(out)
    }

    /// Persist `(iv, ct)` against `key` in the entries object store.
    /// Called from sync trait paths via `spawn_local`. Takes a borrowed
    /// `IdbDatabase` so the cached connection is reused instead of
    /// re-opening per write.
    pub(super) async fn persist_entry_value(
        db: &web_sys::IdbDatabase,
        crypto_key: &wasm_bindgen::JsValue,
        key: &str,
        plain: &[u8],
        mutations: &Mutex<HashMap<String, u64>>,
        revision: u64,
        write_lock: &tokio::sync::Mutex<()>,
    ) -> Result<(), SecureKeyStoreError> {
        use js_sys::{Object, Reflect, Uint8Array};
        use wasm_bindgen::JsValue;
        // Serialize encryption and the IndexedDB transaction together. A
        // stale WebCrypto result must never create a transaction after a newer
        // write/delete has already committed. Skip stale tasks before crypto.
        let _write_guard = write_lock.lock().await;
        if !Self::mutation_is_current(mutations, key, revision)? {
            return Ok(());
        }
        let (iv, ct) = Self::subtle_encrypt(crypto_key, plain).await?;
        let entry = Object::new();
        let iv_array = Uint8Array::new_with_length(iv.len() as u32);
        iv_array.copy_from(&iv);
        let ct_array = Uint8Array::new_with_length(ct.len() as u32);
        ct_array.copy_from(&ct);
        Reflect::set(&entry, &JsValue::from_str("iv"), &iv_array)
            .map_err(|err| SecureKeyStoreError::Backend(format!("entry iv: {err:?}")))?;
        Reflect::set(&entry, &JsValue::from_str("ct"), &ct_array)
            .map_err(|err| SecureKeyStoreError::Backend(format!("entry ct: {err:?}")))?;
        if !Self::mutation_is_current(mutations, key, revision)? {
            return Ok(());
        }
        // Background writes coalesce. Durable callers check the revision
        // again after this await before publishing anything to the cache.
        Self::idb_put_value(db, Self::OBJECT_STORE_ENTRIES, key, entry.as_ref()).await
    }
}
