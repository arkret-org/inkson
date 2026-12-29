mod projection;
pub(crate) use projection::{
    AlertHistory, cursor_covers, notification_filter, notification_suppressed, notification_unread,
};

use crate::state::LocalStateStore;

pub const NOTIFICATION_SOUND_ENABLED_KEY: &str = "notification.sound.enabled.v1";

pub fn notification_sound_enabled(store: &LocalStateStore) -> bool {
    private_bool_preference(
        store.load_plain_local_data(NOTIFICATION_SOUND_ENABLED_KEY),
        true,
    )
}

pub fn set_notification_sound_enabled(store: &mut LocalStateStore, enabled: bool) {
    store.save_plain_local_data(NOTIFICATION_SOUND_ENABLED_KEY, enabled.to_string());
}

fn private_bool_preference(value: Option<String>, default_value: bool) -> bool {
    match value.as_deref().map(str::trim) {
        Some("true" | "1" | "yes" | "on") => true,
        Some("false" | "0" | "no" | "off") => false,
        Some(_) | None => default_value,
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(module = "/assets/notification_sound.js")]
extern "C" {
    #[wasm_bindgen::prelude::wasm_bindgen(js_name=initializeNotificationAudio)]
    fn initialize_web_audio();
    #[wasm_bindgen::prelude::wasm_bindgen(js_name=playNotificationSound)]
    fn play_web_sound(critical: bool);
}

pub fn initialize_notification_audio() {
    #[cfg(target_arch = "wasm32")]
    initialize_web_audio();
}

pub fn play_notification_sound(sound: chime::NotificationSound) {
    if sound == chime::NotificationSound::None {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    play_web_sound(sound == chime::NotificationSound::Critical);
    #[cfg(target_os = "windows")]
    play_windows_sound(sound);
    #[cfg(not(any(target_arch = "wasm32", target_os = "windows")))]
    {
        let path = match crate::presentation::host::asset_directory() {
            Ok(directory) => directory.join("notification.wav"),
            Err(error) => {
                tracing::warn!(%error,"notification audio asset directory unavailable");
                return;
            }
        };
        std::thread::spawn(move || {
            use std::process::{Command, Stdio};
            #[cfg(target_os = "macos")]
            let result = Command::new("afplay")
                .arg(&path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            let result = Command::new("paplay")
                .arg(&path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .or_else(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        Command::new("aplay")
                            .arg("-q")
                            .arg(&path)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                    } else {
                        Err(error)
                    }
                });
            if let Err(error) = result {
                tracing::warn!(%error,"notification audio playback failed");
            }
        });
    }
}

#[cfg(target_os = "windows")]
fn play_windows_sound(sound: chime::NotificationSound) {
    use windows_sys::Win32::Media::Audio::{
        PlaySoundW, SND_ALIAS, SND_ASYNC, SND_MEMORY, SND_NODEFAULT,
    };
    // Both sources have static lifetimes, including during asynchronous playback.
    let (source, mode) = if sound == chime::NotificationSound::Critical {
        (windows_sys::core::w!("SystemHand"), SND_ALIAS)
    } else {
        (
            include_bytes!("../assets/notification.wav").as_ptr().cast(),
            SND_MEMORY,
        )
    };
    // SAFETY: The alias is NUL terminated, the embedded RIFF buffer remains
    // valid for the entire process, and neither mode takes a module handle.
    #[allow(unsafe_code)]
    let played = unsafe {
        PlaySoundW(
            source,
            std::ptr::null_mut(),
            mode | SND_ASYNC | SND_NODEFAULT,
        )
    };
    if played == 0 {
        tracing::warn!("Windows notification playback failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_sound_pref_defaults_on_and_parses_false_values() {
        let mut store = crate::state::isolated_store_for_tests("notification-sound-pref");

        assert!(notification_sound_enabled(&store));

        set_notification_sound_enabled(&mut store, false);
        assert!(!notification_sound_enabled(&store));

        set_notification_sound_enabled(&mut store, true);
        assert!(notification_sound_enabled(&store));
    }
}
