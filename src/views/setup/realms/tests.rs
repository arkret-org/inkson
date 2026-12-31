use super::realm_create_available;

#[test]
fn realm_create_reports_clock_skew_from_cached_and_live_devices() {
    use crate::i18n::{UiLocale, tr_args, with_test_locale};
    let skew = || {
        arkret_wire::WireError::from(arkret_wire::DeviceTimeError::ClockSkew {
            ahead_ms: 30001,
            limit_ms: 30000,
        })
    };
    for error in [
        anyhow::Error::new(skew()),
        anyhow::Error::new(garth::Error::from(skew())).context("device query"),
    ] {
        let (key, args) = super::device_time_notice(&error).unwrap();
        for (locale, hint) in [(UiLocale::En, "time sync"), (UiLocale::Zh, "时间同步")] {
            let text = with_test_locale(locale, || tr_args(key, &args));
            assert!(text.contains(hint) && text.contains("30001") && text.contains("30000"));
        }
    }
    assert!(super::device_time_notice(&anyhow::anyhow!("unrelated failure")).is_none());
}

#[test]
fn production_step_content_is_a_valid_multiline_button() {
    for step in super::NEW_REALM_STEPS {
        let app = glory::ui::App::memory();
        let selected = app.scope().cage(false);
        app.mount(
            sapid::button()
                .unstyled()
                .fill(super::realm_step_contents(step))
                .on_press(move || selected.revise(|value| *value = true)),
        )
        .unwrap();
        app.flush().unwrap();
        let button = app.tree().roots()[0];
        app.dispatch(button, glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert!(selected.get_untracked());
    }
}
#[test]
fn realm_create_does_not_wait_for_background_grant_rotation() {
    assert!(realm_create_available(true, true, true, true, false, false));
}

#[test]
fn realm_create_still_waits_for_local_prerequisites() {
    assert!(!realm_create_available(
        false, true, true, true, false, false
    ));
    assert!(!realm_create_available(
        true, false, true, true, false, false
    ));
    assert!(!realm_create_available(
        true, true, false, true, false, false
    ));
    assert!(!realm_create_available(
        true, true, true, false, false, false
    ));
    assert!(!realm_create_available(true, true, true, true, true, false));
    assert!(!realm_create_available(true, true, true, true, false, true));
}
