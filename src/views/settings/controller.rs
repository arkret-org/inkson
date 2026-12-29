use std::rc::Rc;

use glory::prelude::*;

use super::*;
use crate::presentation::{InksonContext, SharedStateStore, revise_if_mounted};

/// Signals the settings writes fold their outcome back into.
#[derive(Clone)]
pub(super) struct SettingsController {
    pub context: Rc<InksonContext>,
    pub account_avatar: crate::account_avatar::AccountAvatarContext,
    pub owner: glory::ui::WeakScope,
    pub invite_locator: Cage<InviteLocatorState>,
    pub profile_avatar_blob_ref: Cage<String>,
    pub avatar_upload_status: Cage<String>,
    pub avatar_uploading: Cage<bool>,
    pub avatar_cache_status: Cage<String>,
    pub avatar_removing: Cage<bool>,
    pub avatar_reading: Cage<bool>,
    pub avatar_file_read: crate::components::avatar_uploader::ImageReadState,
    pub settings_session: SettingsSessionSignals,
    pub avatar_selection_epoch: Cage<AvatarSelectionEpoch>,
    pub pending_avatar_crop: Cage<Option<PendingAvatarCrop>>,
    pub avatar_crop_zoom: Cage<i32>,
    pub avatar_crop_x: Cage<i32>,
    pub avatar_crop_y: Cage<i32>,
    /// Bumped so every rendered `<img>` for the account avatar re-fetches
    /// after an upload or a removal, instead of showing the cached bytes.
    pub avatar_refresh_nonce: Cage<u64>,
    pub profile_display_name: Cage<String>,
    pub profile_bio: Cage<String>,
    pub profile_text_status: Cage<String>,
    pub profile_text_saving: Cage<bool>,
    pub mimi_directory: Cage<String>,
    pub mimi_receipt: Cage<String>,
    pub mimi_directory_loading: Cage<bool>,
    pub mimi_query_loading: Cage<bool>,
    pub mimi_proxy_loading: Cage<bool>,
    pub mimi_proxy_receipt: Cage<String>,

    pub push_state: Cage<String>,
    /// The UI theme preference, republished alongside every avatar change so
    /// the merged `ak.client.ui_state` patch never drops it.
    pub theme: Cage<String>,
    pub state_store: SharedStateStore,
}

pub(super) use crate::account_avatar::{SettingsSessionSignals, SettingsSessionStamp};

/// UI cleanup subscribes to the same live roots as the synchronous completion
/// fence; it does not create a second session authority or decide acceptance.
pub(super) fn avatar_selection_boundary(scope: &Scope, controller: SettingsController) {
    let previous = scope.cage(None::<SettingsSessionStamp>);
    scope.effect(move || {
        let subject = controller.settings_session.capture();
        if previous.get_untracked().as_ref() != Some(&subject) {
            controller.clone().cancel_avatar_crop();
            controller.avatar_uploading.revise(|value| {
                *value = false;
            });
            controller.avatar_removing.revise(|value| {
                *value = false;
            });
            controller.avatar_cache_status.revise(|value| value.clear());
            controller.mimi_directory_loading.revise(|value| {
                *value = false;
            });
            controller.mimi_query_loading.revise(|value| {
                *value = false;
            });
            controller.mimi_proxy_loading.revise(|value| {
                *value = false;
            });
            previous.revise(|value| {
                *value = Some(subject);
            });
        }
    });
}

mod profile;
mod register_push;
mod remove_avatar;

#[cfg(test)]
mod tests;
