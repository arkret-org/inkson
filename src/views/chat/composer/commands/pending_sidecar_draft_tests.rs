use std::cell::RefCell;
use std::rc::Rc;

use super::*;

type Signals = (
    Cage<String>,
    Cage<crate::messaging::mentions::MentionPickerState>,
    Cage<String>,
    Cage<bool>,
);
type Control = Rc<RefCell<Option<Signals>>>;

fn harness(scope: &Scope, control: Control) {
    let draft = scope.cage("original private draft".to_owned());
    let picker = scope.cage(crate::messaging::mentions::MentionPickerState::new());
    let strand = scope.cage("source strand".to_owned());
    let background_ready = scope.cage(false);
    *control.borrow_mut() = Some((draft, picker, strand, background_ready));
}

#[test]
fn delayed_private_send_rechecks_full_agent_account_and_private_enrollment() {
    let controller = crate::test_support::authority("ak:did_core:web:alice.example");
    let agent = crate::test_support::authority("ak:did_core:web:agent.example");
    let id = agent.principal_id.as_str();
    let enabled = [agent.principal_id.clone()];
    assert!(matches_private_recipient(&agent, &controller, id, &enabled));
    assert!(!matches_private_recipient(&agent, &controller, id, &[]));
    let foreign = arkret_sdk::AccountId::new(
        agent.principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:foreign.example").unwrap(),
    );
    assert!(!matches_private_recipient(
        &foreign,
        &controller,
        id,
        &enabled
    ));
}

#[test]
fn delayed_sidecar_send_requires_unchanged_draft_binding_and_source_revision() {
    let control = Rc::new(RefCell::new(None));
    let app = glory::ui::App::memory();
    harness(app.scope(), control.clone());
    let (draft, picker, strand, background) = control.borrow().unwrap();
    {
        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        background.revise(|value| *value = true);
        assert!(
            fence.finish(),
            "background readiness must not cancel the frozen draft"
        );

        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        {
            let next_value = "ordinary edited message".into();
            draft.revise(|value| *value = next_value);
        };
        {
            let next_value = "original private draft".into();
            draft.revise(|value| *value = next_value);
        };
        assert!(
            !fence.finish(),
            "restoring the same text cannot restore the old Send authorization"
        );

        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        picker.revise(|value| value.clear());
        assert!(
            !fence.finish(),
            "mention binding writes invalidate delayed Send"
        );

        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        {
            let next_value = "different source".into();
            strand.revise(|value| *value = next_value);
        };
        {
            let next_value = "source strand".into();
            strand.revise(|value| *value = next_value);
        };
        assert!(
            !fence.finish(),
            "returning to the same Strand cannot resume an old Send"
        );

        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        assert!(fence.finish());
    };
}

#[tokio::test]
async fn pending_access_resumes_only_the_unchanged_private_send() {
    for edit_during_wait in [false, true] {
        let control = Rc::new(RefCell::new(None));
        let app = glory::ui::App::memory();
        harness(app.scope(), control.clone());
        let (draft, picker, strand, background) = control.borrow().unwrap();
        let fence = PendingSidecarDraftFence::capture(draft, picker, strand);
        let reads = std::cell::Cell::new(0);
        let result = wait_for_sidecar_access(
            || {
                let call = reads.get() + 1;
                reads.set(call);
                {
                    background.revise(|value| *value = true);
                    if call == 2 && edit_during_wait {
                        {
                            let next_value = "edited ordinary draft".into();
                            draft.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = "original private draft".into();
                            draft.revise(|value| *value = next_value);
                        };
                    }
                };
                std::future::ready(Ok((call == 2).then_some(true)))
            },
            || {
                anyhow::ensure!(fence.is_current(), "draft intent changed");
                Ok(())
            },
            2,
        )
        .await;
        assert_eq!(reads.get(), 2);
        if edit_during_wait {
            assert!(
                result.is_err(),
                "readiness must not revive a revoked Send intent"
            );
            assert!(!fence.finish());
        } else {
            assert!(result.unwrap());
            assert!(
                fence.finish(),
                "background access preparation preserves intent"
            );
        }
    }
    let reads = std::cell::Cell::new(0);
    let timeout = wait_for_sidecar_access(
        || {
            reads.set(reads.get() + 1);
            std::future::ready(Ok::<Option<bool>, anyhow::Error>(None))
        },
        || Ok(()),
        1,
    )
    .await;
    assert!(timeout.is_err());
    assert_eq!(reads.get(), 1, "access waits have a finite read budget");
}
