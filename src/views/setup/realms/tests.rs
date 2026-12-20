use super::{
    EncryptedRealmRecoveryGateState, encrypted_realm_recovery_gate_state, realm_create_available,
};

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

#[test]
fn encrypted_realm_accepts_server_recovery_policy_without_local_cache() {
    assert_eq!(
        encrypted_realm_recovery_gate_state(Some(true), false, false),
        EncryptedRealmRecoveryGateState::Ready
    );
}

#[test]
fn encrypted_realm_waits_while_server_state_is_unknown() {
    assert_eq!(
        encrypted_realm_recovery_gate_state(None, false, false),
        EncryptedRealmRecoveryGateState::Checking
    );
}

#[test]
fn encrypted_realm_prompts_only_after_server_confirms_recovery_is_missing() {
    assert_eq!(
        encrypted_realm_recovery_gate_state(Some(false), false, false),
        EncryptedRealmRecoveryGateState::Missing
    );
}

#[test]
fn encrypted_realm_keeps_local_recovery_fallbacks() {
    assert_eq!(
        encrypted_realm_recovery_gate_state(None, true, false),
        EncryptedRealmRecoveryGateState::Ready
    );
    assert_eq!(
        encrypted_realm_recovery_gate_state(None, false, true),
        EncryptedRealmRecoveryGateState::Ready
    );
}
