//! An interrupted acquisition must also release a grant still in flight.
use wasm_bindgen::prelude::*;
use web_sys::{AbortController, AbortSignal};

#[wasm_bindgen(module = "/src/web_lock.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = tryWebLock)]
    async fn try_web_lock(name: &str, signal: &AbortSignal) -> Result<JsValue, JsValue>;
}

#[derive(Debug)]
pub(crate) struct WebLock(Option<AbortController>);

impl WebLock {
    pub(crate) async fn try_acquire(name: &str) -> Result<Option<Self>, String> {
        let controller = AbortController::new().map_err(|e| format!("{e:?}"))?;
        let signal = controller.signal();
        let guard = Self(Some(controller));
        let acquired = try_web_lock(name, &signal)
            .await
            .map_err(|e| format!("{e:?}"))?;
        Ok(acquired.is_truthy().then_some(guard))
    }

    pub(crate) fn hold_until_unload(mut self) {
        self.0.take();
    }
}

impl Drop for WebLock {
    fn drop(&mut self) {
        if let Some(controller) = self.0.take() {
            controller.abort();
        }
    }
}
