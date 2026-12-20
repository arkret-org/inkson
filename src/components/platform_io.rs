//! Application host services that are outside the portable widget contract.
#[cfg(target_arch = "wasm32")]
pub async fn copy_text(value: &str) -> Result<(), String> {
    let window = web_sys::window().ok_or("Browser window unavailable")?;
    wasm_bindgen_futures::JsFuture::from(window.navigator().clipboard().write_text(value))
        .await
        .map(|_| ())
        .map_err(|error| format!("Clipboard failed: {error:?}"))
}
#[cfg(not(target_arch = "wasm32"))]
thread_local! {static CLIPBOARD:std::cell::RefCell<Option<arboard::Clipboard>>=const{std::cell::RefCell::new(None)};}
#[cfg(not(target_arch = "wasm32"))]
fn write_native_clipboard(value: &str) -> Result<(), String> {
    CLIPBOARD.with(|clipboard| {
        let mut clipboard = clipboard.borrow_mut();
        if clipboard.is_none() {
            *clipboard = Some(arboard::Clipboard::new().map_err(|error| error.to_string())?);
        }
        clipboard
            .as_mut()
            .ok_or_else(|| "OS clipboard is unavailable".to_owned())?
            .set_text(value)
            .map_err(|error| error.to_string())
    })
}
#[cfg(not(target_arch = "wasm32"))]
pub async fn copy_text(value: &str) -> Result<(), String> {
    write_native_clipboard(value)
}
pub fn copy_text_to_clipboard(value: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        let value = value.to_owned();
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = copy_text(&value).await {
                tracing::warn!(%error,"clipboard write failed");
            }
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Err(error) = write_native_clipboard(value) {
            tracing::warn!(%error,"clipboard write failed");
        }
    }
}
pub fn download_text_as_file(filename: &str, value: &str) {
    if let Err(error) = try_download_text_as_file(filename, value) {
        tracing::warn!(%error, "download failed");
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn try_download_text_as_file(filename: &str, value: &str) -> Result<bool, String> {
    use wasm_bindgen::JsCast;
    let result = (|| -> Result<(), wasm_bindgen::JsValue> {
        let window = web_sys::window()
            .ok_or_else(|| wasm_bindgen::JsValue::from_str("Browser window unavailable"))?;
        let document = window
            .document()
            .ok_or_else(|| wasm_bindgen::JsValue::from_str("Browser document unavailable"))?;
        let parts = js_sys::Array::new();
        parts.push(&wasm_bindgen::JsValue::from_str(value));
        let options = web_sys::BlobPropertyBag::new();
        options.set_type(if filename.ends_with(".json") {
            "application/json;charset=utf-8"
        } else {
            "text/plain;charset=utf-8"
        });
        let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &options)?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)?;
        let anchor = document
            .create_element("a")?
            .dyn_into::<web_sys::HtmlAnchorElement>()?;
        anchor.set_href(&url);
        anchor.set_download(filename);
        let body = document
            .body()
            .ok_or_else(|| wasm_bindgen::JsValue::from_str("Browser document body unavailable"))?;
        body.append_child(&anchor)?;
        anchor.click();
        anchor.remove();
        let revoke = url.clone();
        let callback = wasm_bindgen::closure::Closure::once_into_js(move || {
            let _ = web_sys::Url::revoke_object_url(&revoke);
        });
        window.set_timeout_with_callback_and_timeout_and_arguments_0(
            callback.unchecked_ref(),
            1000,
        )?;
        Ok(())
    })();
    result.map(|()| true).map_err(|error| format!("{error:?}"))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn write_private_json(path: &std::path::Path, value: &str) -> std::io::Result<()> {
    write_private_file(path, value.as_bytes())
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn write_private_file(path: &std::path::Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(value)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn try_download_text_as_file(filename: &str, value: &str) -> Result<bool, String> {
    let dialog = rfd::FileDialog::new().set_file_name(filename);
    let dialog = if filename.ends_with(".json") {
        dialog.add_filter("JSON", &["json"])
    } else {
        dialog.add_filter("Text", &["txt"])
    };
    let Some(path) = dialog.save_file() else {
        return Ok(false);
    };
    write_private_file(&path, value.as_bytes())
        .map(|()| true)
        .map_err(|error| error.to_string())
}
#[cfg(not(target_arch = "wasm32"))]
pub async fn choose_image() -> Result<Option<(Vec<u8>, String, String)>, String> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let result = (|| {
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Image", &["png", "jpg", "jpeg", "gif", "webp"])
                .pick_file()
            else {
                return Ok(None);
            };
            let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
            let media_type = match image::guess_format(&bytes).map_err(|error| error.to_string())? {
                image::ImageFormat::Png => "image/png",
                image::ImageFormat::Jpeg => "image/jpeg",
                image::ImageFormat::Gif => "image/gif",
                image::ImageFormat::WebP => "image/webp",
                _ => return Err("Unsupported image format".into()),
            };
            let filename = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "avatar".into());
            Ok(Some((bytes, media_type.to_owned(), filename)))
        })();
        let _ = sender.send(result);
    });
    receiver
        .await
        .map_err(|_| "Image picker stopped".to_owned())?
}

/// Read the user's explicitly selected private handoff as strict UTF-8.
pub async fn choose_json() -> anyhow::Result<Option<String>> {
    let Some(file) = rfd::AsyncFileDialog::new()
        .add_filter("JSON", &["json"])
        .pick_file()
        .await
    else {
        return Ok(None);
    };
    #[cfg(not(target_arch = "wasm32"))]
    let bytes = tokio::fs::read(file.path()).await?;
    #[cfg(target_arch = "wasm32")]
    let bytes = {
        let data = wasm_bindgen_futures::JsFuture::from(file.inner().array_buffer())
            .await
            .map_err(|_| anyhow::anyhow!("could not read JSON file"))?;
        js_sys::Uint8Array::new(&data).to_vec()
    };
    Ok(Some(String::from_utf8(bytes)?))
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn download_artifact(url: &str, name: &str) -> anyhow::Result<()> {
    use wasm_bindgen::JsCast;
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| anyhow::anyhow!("download document unavailable"))?;
    let anchor = document
        .create_element("a")
        .map_err(|error| anyhow::anyhow!("download anchor: {error:?}"))?
        .dyn_into::<web_sys::HtmlAnchorElement>()
        .map_err(|_| anyhow::anyhow!("download anchor unavailable"))?;
    anchor.set_href(url);
    anchor.set_download(name);
    let body = document
        .body()
        .ok_or_else(|| anyhow::anyhow!("download document body unavailable"))?;
    body.append_child(&anchor)
        .map_err(|error| anyhow::anyhow!("download anchor: {error:?}"))?;
    anchor.click();
    anchor.remove();
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn choose_destination(name: String) -> anyhow::Result<Option<std::path::PathBuf>> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = sender.send(rfd::FileDialog::new().set_file_name(&name).save_file());
    });
    Ok(receiver.await?)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn pick_files() -> Vec<std::path::PathBuf> {
    rfd::FileDialog::new().pick_files().unwrap_or_default()
}
/// Read `navigator.onLine`. Defaults to `true` off-wasm and when the
/// navigator is unavailable so non-browser builds never block sends.
pub(crate) fn navigator_online() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .map(|window| window.navigator().on_line())
            .unwrap_or(true)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        true
    }
}

pub(crate) fn link_base(fallback: impl FnOnce() -> String) -> String {
    #[cfg(target_arch = "wasm32")]
    if let Some(url) = web_sys::window().and_then(|window| window.location().href().ok()) {
        return url;
    }
    fallback()
}

pub(crate) async fn share_link(url: String) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if let Some(window) = web_sys::window() {
            let navigator = window.navigator();
            if let Ok(share) = js_sys::Reflect::get(
                navigator.as_ref(),
                &wasm_bindgen::JsValue::from_str("share"),
            ) && let Ok(share) = share.dyn_into::<js_sys::Function>()
            {
                let data = js_sys::Object::new();
                let _ = js_sys::Reflect::set(
                    &data,
                    &wasm_bindgen::JsValue::from_str("url"),
                    &wasm_bindgen::JsValue::from_str(&url),
                );
                match share.call1(navigator.as_ref(), &data) {
                    Ok(result) => {
                        if let Ok(promise) = result.dyn_into::<js_sys::Promise>() {
                            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    }
    if let Err(error) = crate::components::platform_io::copy_text(&url).await {
        tracing::warn!(%error,"card link copy failed");
    }
}
#[cfg(target_arch = "wasm32")]
pub(crate) fn take_browser_invite() -> Option<String> {
    let window = web_sys::window()?;
    let fragment = window.location().hash().ok()?;
    if !fragment.starts_with("#realm/") || !fragment.contains("lt=invite") {
        return None;
    }
    let path = window.location().pathname().ok()?;
    let query = window.location().search().ok()?;
    window
        .history()
        .ok()?
        .replace_state_with_url(
            &wasm_bindgen::JsValue::NULL,
            "",
            Some(&format!("{path}{query}")),
        )
        .ok()?;
    let value = format!("web+arkret:{}", &fragment[1..]);
    Some(value)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn take_browser_invite() -> Option<String> {
    None
}
