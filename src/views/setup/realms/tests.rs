use super::realm_create_available;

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
