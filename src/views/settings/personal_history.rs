//! Recovery stays reachable when the daily MLS backup series is empty.
use std::rc::Rc;

use glory::prelude::*;
use zeroize::Zeroizing;

use super::widgets::*;
use crate::mls::account_recovery::{
    PersonalHistoryProgress, UnavailableHistoryItem, personal_history_progress,
    restore_replacement_pcr,
};
use crate::presentation::{InksonContext, View};
use crate::transport::auth::{ApiCallError, with_authed_api};

#[derive(Clone)]
struct HistoryPanel {
    context: Rc<InksonContext>,
    owner: glory::ui::WeakScope,
    words: Cage<String>,
    visible: Cage<bool>,
    busy: Cage<bool>,
    status: Cage<String>,
    last_verified: Cage<Option<(u64, String)>>,
}

fn history_failure_message(
    error: &ApiCallError,
    pending: &str,
    generation: u64,
    last_verified: Option<(u64, String)>,
) -> String {
    let item = error.inner().downcast_ref::<UnavailableHistoryItem>();
    let missing = match item {
        Some(UnavailableHistoryItem::Original(event)) => crate::i18n::tr_args(
            "settings.personal_history.unavailable_original",
            &[("event", event.to_string())],
        ),
        Some(UnavailableHistoryItem::Blob { reference, event }) => crate::i18n::tr_args(
            "settings.personal_history.unavailable_blob",
            &[
                ("blob", reference.to_string()),
                ("event", event.to_string()),
            ],
        ),
        Some(UnavailableHistoryItem::Root { root, event }) => crate::i18n::tr_args(
            "settings.personal_history.unavailable_root",
            &[("root", root.to_string()), ("event", event.to_string())],
        ),
        None => error.display(),
    };
    let reason = format!("{pending} {missing}");
    match last_verified.filter(|(checked, _)| *checked == generation) {
        Some((_, progress)) => format!(
            "{reason} {}",
            crate::i18n::tr_args(
                "settings.personal_history.last_verified",
                &[("progress", progress)]
            ),
        ),
        None => reason,
    }
}

impl HistoryPanel {
    fn refresh(&self, restore: bool) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let Some(account) = self.context.active_account.get() else {
            return;
        };
        if self.busy.get() {
            return;
        }
        let words = if restore {
            let Some(secret) =
                crate::recovery_crypto::normalize_recovery_key_input(&self.words.get())
            else {
                self.status
                    .revise(|v| *v = self.context.tr("mls_unlock.status.invalid_recovery_key"));
                return;
            };
            self.words.revise(|v| v.clear());
            Some(Zeroizing::new(secret))
        } else {
            None
        };
        self.busy.revise(|v| *v = true);
        let panel = self.clone();
        let generation = self.context.session_generation.get();
        let base = account.server_url.to_string();
        let token = self.context.token.get();
        let authority = account.authority.clone();
        let device = account.device_id.clone();
        let state = self.context.state_store.handle();
        spawn(&owner, async move {
            let result = with_authed_api(&base, token, |api| async move {
                let secure = crate::secure_key_store::default_secure_key_store("inkson");
                let cleanup = if let Some(words) = words {
                    let keys = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(&words, "", 0)?;
                    restore_replacement_pcr(&api, secure.as_ref(), &state, &authority, &device, &keys.backup_hpke_serialized_private_key).await?.map(|p| p.cleanup)
                } else { None };
                Ok((personal_history_progress(&api, secure.as_ref(), &authority, &device).await?, cleanup))
            }).await;
            if panel.owner.upgrade().is_none()
                || !panel.context.session_matches(generation, &Some(account))
            {
                return;
            }
            let (result, cleanup) = match result {
                Ok((progress, cleanup)) => (Ok(progress), cleanup),
                Err(error) => (Err(error), None),
            };
            let failed = result.is_err();
            let message = match result {
                Ok(None) => None,
                Ok(Some(PersonalHistoryProgress::Preparing)) => {
                    Some(panel.context.tr("settings.personal_history.preparing"))
                }
                Ok(Some(PersonalHistoryProgress::Prepared {
                    restored,
                    total,
                    groups,
                    cleanup_verified,
                })) => Some(format!(
                    "{} {}",
                    crate::i18n::tr_args(
                        "settings.personal_history.progress",
                        &[
                            ("restored", restored.to_string()),
                            ("total", total.to_string()),
                            ("groups", groups.to_string()),
                        ],
                    ),
                    if cleanup_verified {
                        panel.context.tr("settings.personal_history.cleanup_done")
                    } else {
                        panel
                            .context
                            .tr("settings.personal_history.cleanup_pending")
                    }
                )),
                Err(error) => Some(history_failure_message(
                    &error,
                    &panel.context.tr("mls_unlock.history.pending"),
                    generation,
                    panel.last_verified.get(),
                )),
            };
            let message = if failed {
                message
            } else {
                panel.last_verified.revise(|previous| {
                    *previous = message.as_ref().map(|text| (generation, text.clone()));
                });
                message.map(|mut text| {
                    if let Some(Err(error)) = cleanup {
                        text.push_str(&format!(" {error:#}"));
                    }
                    text
                })
            };
            panel.visible.revise(|v| *v = message.is_some());
            panel.status.revise(|v| *v = message.unwrap_or_default());
            panel.busy.revise(|v| *v = false);
        });
    }
}

pub(super) fn page(scope: &Scope, context: Rc<InksonContext>) -> View {
    let panel = HistoryPanel {
        context: context.clone(),
        owner: scope.downgrade(),
        words: scope.cage(String::new()),
        visible: scope.cage(false),
        busy: scope.cage(false),
        status: scope.cage(String::new()),
        last_verified: scope.cage(None),
    };
    panel.refresh(false);
    reactive(panel.visible, move |scope, visible| {
        if !visible {
            return empty();
        }
        let words = panel.words;
        let busy = panel.busy;
        let button = panel.clone();
        let refresh = panel.clone();
        stack(
            "event settings-personal-history",
            vec![
                heading(
                    3,
                    "",
                    context.translated(scope, "settings.personal_history.title"),
                ),
                status(panel.status),
                Box::new(
                    sapid::field("personal-history-words")
                        .unstyled()
                        .label(context.translated(scope, "mls_unlock.placeholder"))
                        .control(move |field| {
                            sapid::password_input()
                                .unstyled()
                                .class("input")
                                .field(field)
                                .value(words)
                                .on_value_change(move |value| words.revise(|v| *v = value))
                        }),
                ),
                line(
                    "actions",
                    vec![
                        action(
                            scope,
                            context.clone(),
                            "restore-personal-history",
                            "settings.personal_history.restore",
                            "primary",
                            scope.bond(move || !busy.get() && !words.get().trim().is_empty()),
                            move || button.refresh(true),
                        ),
                        action(
                            scope,
                            context.clone(),
                            "refresh-personal-history",
                            "settings.personal_history.refresh",
                            "secondary",
                            scope.bond(move || !busy.get()),
                            move || refresh.refresh(false),
                        ),
                    ],
                ),
            ],
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_root_names_its_original_and_preserves_only_current_session_progress() {
        crate::i18n::with_test_locale(crate::i18n::UiLocale::En, || {
            let root = arkret_sdk::Hash::new(format!("sha256:{}", "35".repeat(32))).unwrap();
            let event =
                arkret_sdk::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [19; 32]);
            let error = ApiCallError::Unavailable(anyhow::anyhow!("backup not readable").context(
                UnavailableHistoryItem::Root {
                    root: root.clone(),
                    event: event.clone(),
                },
            ));
            let pending = crate::i18n::tr("mls_unlock.history.pending");
            let reason =
                format!("{pending} Could not recover root {root} for personal original {event}.");
            let progress =
                "Opened and saved 4/9 personal originals. Group security cleanup is pending.";
            let previous = Some((7, progress.to_owned()));
            assert_eq!(
                history_failure_message(&error, &pending, 7, previous.clone()),
                format!("{reason} Last verified progress: {progress}")
            );
            assert_eq!(
                history_failure_message(&error, &pending, 8, previous),
                reason
            );
            assert_eq!(history_failure_message(&error, &pending, 7, None), reason);
        });
    }
}
