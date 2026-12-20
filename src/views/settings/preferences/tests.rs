use glory::render::{Event, Props};

use super::*;

#[test]
fn actual_notification_control_retains_live_localized_status_and_persists_toggle() {
    let directory = tempfile::Builder::new()
        .prefix("notification-kind-ui-")
        .tempdir()
        .unwrap();
    let app = glory::App::memory();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: SharedStateStore::new(crate::state::LocalStateStore::with_path(
                directory.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: Vec::new(),
        },
        Route::NotificationsSettings,
        |_| Box::pin(std::future::pending()),
    );
    context.locale.revise(|locale| *locale = UiLocale::En);
    app.mount(notifications(app.scope(), context.clone()))
        .unwrap();
    app.flush().unwrap();
    let mut pending = app.tree().roots().to_vec();
    let control = loop {
        let id = pending.pop().expect("mention switch is mounted");
        let tree = app.tree();
        let node = tree.node(id).unwrap();
        let view = node.descriptor.view();
        if matches!(view.props, Props::Check(_))
            && view.name.as_deref() == Some("Mention notifications")
        {
            break id;
        }
        pending.extend(node.children.iter().copied());
    };
    for locale in [UiLocale::En, UiLocale::Zh, UiLocale::En] {
        context.locale.revise(|value| *value = locale);
        app.flush().unwrap();
        let was_enabled = context
            .state_store
            .read(|store| store.notification_kind_enabled("mention"));
        assert!(
            app.dispatch(control, Event::CheckedChanged(!was_enabled))
                .unwrap()
        );
        app.flush().unwrap();
        let enabled = context
            .state_store
            .read(|store| store.notification_kind_enabled("mention"));
        assert_eq!(enabled, !was_enabled);
        let tree = app.tree();
        let view = tree.node(control).unwrap().descriptor.view();
        assert_eq!(
            view.name.as_deref(),
            Some(context.tr("settings.notifications.kind_mention").as_str())
        );
        let Props::Check(props) = view.props else {
            panic!("same live switch remains mounted")
        };
        assert_eq!(props.checked, enabled);
        assert_eq!(props.mode, glory::render::CheckMode::Switch);
    }
}
