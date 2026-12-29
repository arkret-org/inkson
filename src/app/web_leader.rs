//! Only the browser tab holding the origin lock may start encrypted writers.
use glory::Scope;

use crate::presentation::View;

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Debug, Eq, PartialEq)]
enum LeaderState {
    Pending,
    Leader,
    Follower,
    Unavailable,
}

pub(super) fn gate(scope: &Scope) -> View {
    #[cfg(not(target_arch = "wasm32"))]
    {
        super::glory_root::bootstrap(scope)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let state = scope.cage(LeaderState::Pending);
        if let Err(error) = scope.spawn(async move {
            let next = match browser::acquire_leadership().await {
                Ok(browser::Leadership::WebLock) => LeaderState::Leader,
                Ok(browser::Leadership::Follower) => LeaderState::Follower,
                Err(error) => {
                    tracing::error!(%error, "browser single-leader gate unavailable");
                    LeaderState::Unavailable
                }
            };
            state.revise(|value| *value = next);
        }) {
            scope.report_error(error);
        }
        crate::presentation::widgets::reactive_distinct(state, |scope, state| match state {
            LeaderState::Leader => super::glory_root::bootstrap(scope),
            LeaderState::Pending => crate::presentation::widgets::startup_screen(
                crate::i18n::tr("startup.check"),
                crate::i18n::tr("startup.check_detail"),
            ),
            LeaderState::Follower => gate_page(
                crate::i18n::tr("startup.follower"),
                crate::i18n::tr("startup.follower_detail"),
            ),
            LeaderState::Unavailable => gate_page(
                crate::i18n::tr("startup.unavailable"),
                crate::i18n::tr("startup.unavailable_detail"),
            ),
        })
    }
}

#[cfg(target_arch = "wasm32")]
fn gate_page(title: String, message: String) -> View {
    use glory::ui::view;

    use crate::presentation::widgets::{heading, paragraph};
    let mut children = vec![heading(1, "", title), paragraph("muted", message)];
    children.push(Box::new(
        sapid::button()
            .unstyled()
            .class("btn btn-primary")
            .label(crate::i18n::tr("startup.try_again"))
            .on_press(|| {
                if let Some(window) = web_sys::window()
                    && let Err(error) = window.location().reload()
                {
                    tracing::warn!(?error, "leader retry reload failed");
                }
            }),
    ));
    Box::new(
        view().class("auth-shell").fill(Box::new(
            glory::ui::view()
                .class("auth-card auth-panel")
                .role(glory::render::Role::Status)
                .fill(children),
        ) as View),
    )
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use crate::web_lock::WebLock;

    #[derive(Debug)]
    pub(super) enum Leadership {
        WebLock,
        Follower,
    }

    pub(super) async fn acquire_leadership() -> Result<Leadership, String> {
        match WebLock::try_acquire("inkson:web-writer:v1").await? {
            Some(lock) => {
                lock.hold_until_unload();
                Ok(Leadership::WebLock)
            }
            None => Ok(Leadership::Follower),
        }
    }
}
