use std::cell::RefCell;

use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
use arkret_signatures::endpoint_auth::sign_endpoint_input;
use arkret_wire::{AccountId, StreamCommitId};
use glory::render::{Event, Props};
use jiff::SignedDuration;

use super::*;
use crate::views::settings::restored_surface_tests::{class, enabled, harness, nodes, type_into};

const SUBMIT: &str = "agent-key-authorize-submit";
const RESPONSE: &str = "agent-key-candidate";

#[test]
fn selecting_permissions_retires_the_old_response_and_only_a_matching_signature_can_confirm() {
    exercise_confirmation(
        |state| {
            let now = crate::clock::now_utc_millis();
            let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                AccountId::new(
                    state.agent_id.clone(),
                    state.controller_account_id.station_id.clone(),
                ),
                state.controller_account_id.clone(),
                state.principal_control_realm_id.clone(),
                None,
                now - SignedDuration::from_secs(10),
                now + SignedDuration::from_secs(300),
            )
            .unwrap();
            serde_json::to_string(&claim).unwrap()
        },
        |pending| {
            let request = pending.request().candidate.clone();
            let signature =
                sign_endpoint_input(&request.signing_input().unwrap(), &[7; 32]).unwrap();
            serde_json::to_string(&request.with_candidate_pop(signature).unwrap()).unwrap()
        },
    );
}

fn exercise_confirmation(
    import: impl FnOnce(&KeyState) -> String,
    respond: impl Fn(&PendingRuntimeKey) -> String + 'static,
) {
    let (app, context, _dir) = harness();
    let scope = app.scope();
    let presets = scope.cage(Vec::new());
    let services = scope.cage(Vec::new());
    let busy = scope.cage(false);
    let (mut content, service) = scope_choices(
        scope,
        "agent-key",
        presets,
        services,
        scope.bond(move || !busy.get()),
    );
    content.extend(service);

    let controller = AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    );
    let state = KeyState {
        agent_id: "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            .parse()
            .unwrap(),
        principal_control_realm_id: "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
            .parse()
            .unwrap(),
        requested_scope: requested_scope_for_presets(
            &controller.principal_id,
            &[AgentGrantPreset::Read],
            &AgentServiceScopePreset::DEFAULTS,
        )
        .unwrap(),
        controller_account_id: controller.clone(),
        active_authorizations: Default::default(),
        current_signer_evidence: None,
        current_key_authorization: None,
        control_commit_id: StreamCommitId::from_digest([3; 32]),
    };
    let raw = import(&state);
    let now = crate::clock::now_utc_millis();
    let selected = scope.bond(move || {
        requested_scope_for_presets(&controller.principal_id, &presets.get(), &services.get())
    });
    let responses = Rc::new(RefCell::new(Vec::new()));
    let submitted = Rc::new(RefCell::new(Vec::new()));
    content.push(reactive(selected, {
        let responses = responses.clone();
        let submitted = submitted.clone();
        move |owner, selection| {
            let Some(selection) = selection else {
                return empty();
            };
            let verified = verify_imported_agent_claim(
                &raw,
                &state,
                &state.controller_account_id,
                selection,
                now,
            )
            .unwrap();
            let proposal = EndpointCapabilityProposal {
                account_id: state.controller_account_id.clone(),
                device_generation: 1,
                delegation_depth: 1,
                issuer_device_id: "ak:device:01964137-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
                endpoint_subject: runtime_subject(&verified, &state, "agent-key-ui").unwrap(),
                candidate_issued_at: now,
                not_before: now,
                expires_at: now + SignedDuration::from_hours(1),
            };
            let pending = verified.candidate(&state, proposal, now).unwrap();
            responses.borrow_mut().push(respond(&pending));
            let reviewed_state = state.clone();
            let submitted = submitted.clone();
            view(
                owner,
                context.clone(),
                pending,
                owner.bond(move || busy.get()),
                move || services.revise(Vec::clear),
                move |approval| {
                    let at = crate::clock::now_utc_millis();
                    approval.proof_for_issuance(&reviewed_state, at).unwrap();
                    let mut stale = reviewed_state.clone();
                    stale.control_commit_id = StreamCommitId::from_digest([4; 32]);
                    assert!(approval.proof_for_issuance(&stale, at).is_err());
                    submitted
                        .borrow_mut()
                        .push(approval.verified().scope().clone())
                },
            )
        }
    }));
    app.mount(stack("test-agent-authorization", content))
        .unwrap();
    app.flush().unwrap();
    let mut checks: Vec<_> = nodes(&app)
        .into_iter()
        .filter(|id| {
            matches!(
                app.tree().node(*id).unwrap().descriptor.view().props,
                Props::Check(_)
            )
        })
        .collect();
    checks.reverse();
    assert_eq!(
        checks.len(),
        AgentGrantPreset::ALL.len() + AgentServiceScopePreset::ALL.len()
    );
    let choose = |index: usize| {
        app.dispatch(checks[index], Event::CheckedChanged(true))
            .unwrap();
        app.flush().unwrap();
    };
    choose(AgentGrantPreset::ALL.len());
    assert_eq!(
        services.get_untracked(),
        vec![AgentServiceScopePreset::SubscribeEvents]
    );
    let original = responses.borrow().last().unwrap().clone();
    type_into(&app, RESPONSE, "{}");
    assert!(!enabled(&app, class(&app, SUBMIT)));
    type_into(&app, RESPONSE, &original);
    let old = class(&app, SUBMIT);
    assert!(enabled(&app, old));
    choose(0);
    assert_eq!(presets.get_untracked(), vec![AgentGrantPreset::Read]);
    assert!(!app.dispatch(old, Event::Activate).unwrap());
    assert!(!enabled(&app, class(&app, SUBMIT)));
    type_into(&app, RESPONSE, &original);
    assert!(!enabled(&app, class(&app, SUBMIT)));
    assert!(submitted.borrow().is_empty());
    let current = responses.borrow().last().unwrap().clone();
    type_into(&app, RESPONSE, &current);
    let submit = class(&app, SUBMIT);
    assert!(enabled(&app, submit));
    app.dispatch(submit, Event::Activate).unwrap();
    app.flush().unwrap();
    assert_eq!(*submitted.borrow(), vec![selected.get().unwrap()]);
    app.dispatch(class(&app, "agent-key-authorize-cancel"), Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert!(!app.dispatch(submit, Event::Activate).unwrap());
    choose(AgentGrantPreset::ALL.len());
    assert!(!enabled(&app, class(&app, SUBMIT)));
}

#[cfg(not(target_arch = "wasm32"))]
mod savfox;
