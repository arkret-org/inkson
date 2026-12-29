use super::*;

impl IndexedDbSecureKeyStore {
    pub(super) async fn load_or_generate_wrapping_key(
        db: &web_sys::IdbDatabase,
    ) -> Result<wasm_bindgen::JsValue, SecureKeyStoreError> {
        // Read the existing CryptoKey if present; else generate +
        // store. IndexedDB preserves the `extractable: false`
        // attribute on round-trip via structured clone.
        if let Some(existing) =
            Self::idb_get_value(db, Self::OBJECT_STORE_KEYS, Self::WRAPPING_KEY_PRIMARY).await?
        {
            return Ok(existing);
        }
        let key = Self::generate_wrapping_key().await?;
        // Only the first writer may install a primary. Replacing it would
        // orphan every secret already encrypted by a concurrent initializer.
        match Self::idb_add_value(
            db,
            Self::OBJECT_STORE_KEYS,
            Self::WRAPPING_KEY_PRIMARY,
            &key,
        )
        .await
        {
            Ok(()) => Ok(key),
            Err(_) => Self::idb_get_value(db, Self::OBJECT_STORE_KEYS, Self::WRAPPING_KEY_PRIMARY)
                .await?
                .ok_or_else(|| {
                    SecureKeyStoreError::Backend(
                        "wrapping key add lost the race but primary is still absent".to_owned(),
                    )
                }),
        }
    }

    async fn generate_wrapping_key() -> Result<wasm_bindgen::JsValue, SecureKeyStoreError> {
        use js_sys::{Array, Object, Reflect};
        use wasm_bindgen::JsValue;
        let window = web_sys::window().ok_or(SecureKeyStoreError::Unsupported(
            "web_sys::window unavailable",
        ))?;
        let subtle = window
            .crypto()
            .map_err(|err| browser_store_error("crypto", err))?
            .subtle();
        let algorithm = Object::new();
        Reflect::set(&algorithm, &"name".into(), &"AES-GCM".into())
            .map_err(|err| browser_store_error("AES-GCM name", err))?;
        Reflect::set(&algorithm, &"length".into(), &JsValue::from_f64(256.0))
            .map_err(|err| browser_store_error("AES-GCM length", err))?;
        let usages = Array::of2(&"encrypt".into(), &"decrypt".into());
        let promise = subtle
            .generate_key_with_object(&algorithm, false, &usages)
            .map_err(|err| browser_store_error("subtle.generateKey", err))?;
        Self::await_web_crypto_promise(promise, "subtle.generateKey AES-GCM").await
    }

    pub(super) async fn load_and_decrypt_cache(
        db: &web_sys::IdbDatabase,
        crypto_key: &wasm_bindgen::JsValue,
    ) -> Result<HashMap<String, Vec<u8>>, SecureKeyStoreError> {
        let entries = Self::idb_all_entries(db, Self::OBJECT_STORE_ENTRIES).await?;
        let mut out = HashMap::with_capacity(entries.len());
        let mut orphaned = Vec::new();
        let decrypt_deadline = crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(
            Self::WEB_CRYPTO_TIMEOUT_MS,
        ));
        tokio::pin!(decrypt_deadline);
        for (key_name, wrapped_bytes) in entries {
            let decrypt = Self::subtle_decrypt(crypto_key, &wrapped_bytes);
            tokio::pin!(decrypt);
            let result = tokio::select! {
                result = &mut decrypt => result,
                () = &mut decrypt_deadline => {
                    return Err(SecureKeyStoreError::Backend(format!(
                        "secure-store cache decrypt phase timed out after {}ms",
                        Self::WEB_CRYPTO_TIMEOUT_MS,
                    )));
                }
            };
            match result {
                Ok(plain) => {
                    out.insert(key_name, plain);
                }
                Err(err) => {
                    tracing::warn!(?err, key=%key_name, "indexedDB entry decrypt failed");
                    // A missing outbound root means an empty queue. Keep damaged
                    // originals in place so the authenticated read fails closed.
                    if !key_name.starts_with(crate::outbound_store::OUTBOUND_QUEUE_KEY_PREFIX) {
                        orphaned.push(key_name);
                    }
                }
            }
        }
        // Self-heal. If the wrapping key decrypted at least one entry it IS the
        // valid key, so the failures are entries a transient second store
        // encrypted under a different wrapping key before this one won — now
        // permanently undecryptable ghosts. Purge them so their values
        // re-bootstrap cleanly (DPoP repaired from the signing seed, the MLS
        // KeyPackage republished with a fresh init key) instead of staying dead
        // and forcing "no local KeyPackage identity state" forever. Guard on
        // `!out.is_empty()`: if EVERYTHING failed the loaded key itself is wrong
        // (not the entries), so keep them rather than wipe the whole store.
        if !out.is_empty() && !orphaned.is_empty() {
            let mut purged = 0_usize;
            for key_name in &orphaned {
                match Self::idb_delete_value(db, Self::OBJECT_STORE_ENTRIES, key_name).await {
                    Ok(()) => purged += 1,
                    Err(error) => {
                        tracing::warn!(
                            target: "secure_store",
                            ?error,
                            key = %key_name,
                            "secure-store orphaned entry cleanup stopped after a failed delete"
                        );
                        // Every request is individually timeout-bounded. Stop after
                        // the first backend failure so a damaged database cannot
                        // multiply that bound by the number of orphaned entries.
                        break;
                    }
                }
            }
            if purged > 0 {
                tracing::warn!(
                    count = purged,
                    remaining = orphaned.len() - purged,
                    "secure store: purged orphaned (undecryptable) entries to self-heal a past wrapping-key mismatch"
                );
            }
        }
        Ok(out)
    }

    pub(super) async fn idb_get_value(
        db: &web_sys::IdbDatabase,
        store: &str,
        key: &str,
    ) -> Result<Option<wasm_bindgen::JsValue>, SecureKeyStoreError> {
        use wasm_bindgen::JsValue;
        let tx = db
            .transaction_with_str(store)
            .map_err(|err| browser_store_error("tx open", err))?;
        let obj_store = tx
            .object_store(store)
            .map_err(|err| browser_store_error("objectStore", err))?;
        let request = obj_store
            .get(&JsValue::from_str(key))
            .map_err(|err| browser_store_error("get", err))?;
        let value = Self::idb_request_result(&request)
            .await
            .map_err(|err| SecureKeyStoreError::Backend(format!("get awaited: {err:?}")))?;
        if value.is_undefined() || value.is_null() {
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    pub(super) fn packed_entry(
        value: &wasm_bindgen::JsValue,
    ) -> Result<Vec<u8>, SecureKeyStoreError> {
        use js_sys::{Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        let component = |name| {
            Reflect::get(value, &JsValue::from_str(name))
                .map_err(|error| SecureKeyStoreError::Backend(format!("entry {name}: {error:?}")))?
                .dyn_into::<Uint8Array>()
                .map(|array| array.to_vec())
                .map_err(|_| SecureKeyStoreError::Backend(format!("invalid entry {name}")))
        };
        let mut packed = component("iv")?;
        let ciphertext = component("ct")?;
        if packed.len() != 12 || ciphertext.len() < 16 {
            return Err(SecureKeyStoreError::Backend(
                "invalid encrypted entry length".into(),
            ));
        }
        packed.extend(ciphertext);
        Ok(packed)
    }

    pub(super) async fn compare_exchange_entry(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
        records: &[(String, Option<Vec<u8>>)],
    ) -> Result<bool, SecureKeyStoreError> {
        use js_sys::{Object, Reflect, Uint8Array};
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::{JsCast, JsValue};

        if records.iter().any(|(name, _)| name == key) {
            return Err(SecureKeyStoreError::Backend(
                "secondary record aliases primary".into(),
            ));
        }
        let write_lock = self.write_lock(key)?;
        let _write_guard = write_lock.lock().await;

        let snapshot = Self::idb_get_value(&self.db.0, Self::OBJECT_STORE_ENTRIES, key)
            .await?
            .as_ref()
            .map(Self::packed_entry)
            .transpose()?;
        let plain = match &snapshot {
            Some(packed) => Some(Self::subtle_decrypt(&self.crypto_key.0, packed).await?),
            None => None,
        };
        if plain.as_deref() != expected {
            return Ok(false);
        }
        let revision = self.begin_mutation(key)?;
        // WebCrypto finishes before opening the readwrite transaction. Its
        // callback then compares exact ciphertext and queues put without await.
        let mut writes = Vec::with_capacity(records.len() + 1);
        for (name, value) in std::iter::once((key, Some(replacement))).chain(
            records
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_deref())),
        ) {
            let wrapped = if let Some(value) = value {
                let (iv, ciphertext) = Self::subtle_encrypt(&self.crypto_key.0, value).await?;
                let entry = Object::new();
                for (field, bytes) in [("iv", iv.as_slice()), ("ct", ciphertext.as_slice())] {
                    Reflect::set(&entry, &JsValue::from_str(field), &Uint8Array::from(bytes))
                        .map_err(|error| {
                            SecureKeyStoreError::Backend(format!("entry {field}: {error:?}"))
                        })?;
                }
                Some(entry)
            } else {
                None
            };
            writes.push((JsValue::from_str(name), wrapped));
        }
        let tx = self
            .db
            .0
            .transaction_with_str_and_mode(
                Self::OBJECT_STORE_ENTRIES,
                web_sys::IdbTransactionMode::Readwrite,
            )
            .map_err(|error| {
                SecureKeyStoreError::Backend(format!("compare exchange tx: {error:?}"))
            })?;
        let store = tx
            .object_store(Self::OBJECT_STORE_ENTRIES)
            .map_err(|error| {
                SecureKeyStoreError::Backend(format!("compare exchange store: {error:?}"))
            })?;
        let request = store.get(&JsValue::from_str(key)).map_err(|error| {
            SecureKeyStoreError::Backend(format!("compare exchange get: {error:?}"))
        })?;
        let changed = std::rc::Rc::new(std::cell::Cell::new(false));
        let callback_changed = changed.clone();
        let callback_request = request.clone();
        let callback_tx = tx.clone();
        let checked = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            let result = (|| -> Result<(), SecureKeyStoreError> {
                let value = callback_request.result().map_err(|error| {
                    SecureKeyStoreError::Backend(format!("compare exchange result: {error:?}"))
                })?;
                let current = if value.is_null() || value.is_undefined() {
                    None
                } else {
                    Some(Self::packed_entry(&value)?)
                };
                if current != snapshot {
                    return Ok(());
                }
                for (name, entry) in &writes {
                    match entry {
                        Some(entry) => store.put_with_key(entry.as_ref(), name),
                        None => store.delete(name),
                    }
                    .map_err(|error| {
                        SecureKeyStoreError::Backend(format!("compare exchange record: {error:?}"))
                    })?;
                }
                callback_changed.set(true);
                Ok(())
            })();
            if result.is_err() {
                let _ = callback_tx.abort();
            }
        });
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let sender = std::rc::Rc::new(std::cell::RefCell::new(Some(sender)));
        let done_sender = sender.clone();
        let done = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            if let Some(sender) = done_sender.borrow_mut().take() {
                let _ = sender.send(Ok(changed.get()));
            }
        });
        let failed = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            if let Some(sender) = sender.borrow_mut().take() {
                let _ = sender.send(Err(SecureKeyStoreError::Backend(
                    "secret compare exchange aborted".into(),
                )));
            }
        });
        struct Guard {
            tx: web_sys::IdbTransaction,
            request: web_sys::IdbRequest,
            _checked: Closure<dyn FnMut(web_sys::Event)>,
            _done: Closure<dyn FnMut(web_sys::Event)>,
            _failed: Closure<dyn FnMut(web_sys::Event)>,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                self.request.set_onsuccess(None);
                self.tx.set_oncomplete(None);
                self.tx.set_onabort(None);
                self.tx.set_onerror(None);
                let _ = self.tx.abort();
            }
        }
        request.set_onsuccess(Some(checked.as_ref().unchecked_ref()));
        tx.set_oncomplete(Some(done.as_ref().unchecked_ref()));
        tx.set_onabort(Some(failed.as_ref().unchecked_ref()));
        tx.set_onerror(Some(failed.as_ref().unchecked_ref()));
        let _guard = Guard {
            tx,
            request,
            _checked: checked,
            _done: done,
            _failed: failed,
        };
        let committed = tokio::select! {
            result = receiver => result.map_err(|_| SecureKeyStoreError::Backend("secret compare exchange channel closed".into()))?,
            _ = crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(12)) =>
                Err(SecureKeyStoreError::Unavailable),
        }?;
        if committed && Self::mutation_is_current(&self.mutations, key, revision)? {
            let mut cache = self
                .cache
                .lock()
                .map_err(|error| SecureKeyStoreError::Backend(format!("cache lock: {error}")))?;
            cache.insert(key.to_owned(), replacement.to_owned());
            for (name, value) in records {
                if let Some(bytes) = value {
                    cache.insert(name.clone(), bytes.clone());
                } else {
                    cache.remove(name);
                }
            }
        }
        Ok(committed)
    }
}

fn browser_store_error(
    operation: &'static str,
    error: wasm_bindgen::JsValue,
) -> SecureKeyStoreError {
    let name = js_sys::Reflect::get(&error, &wasm_bindgen::JsValue::from_str("name"))
        .ok()
        .and_then(|name| name.as_string());
    match name.as_deref() {
        Some("SecurityError" | "NotAllowedError") => SecureKeyStoreError::AccessDenied,
        Some("AbortError" | "TimeoutError") => SecureKeyStoreError::Unavailable,
        Some("InvalidAccessError" | "DataError") => SecureKeyStoreError::InvalidKey,
        _ => SecureKeyStoreError::Backend(operation.to_owned()),
    }
}
