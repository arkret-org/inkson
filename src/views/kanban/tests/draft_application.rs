use super::*;

#[test]
fn changing_cards_replaces_every_editor_field_without_normalizing_markdown() {
    let app = glory::App::memory();
    let c = new_kanban_controller(app.scope(), &Route::Kanban, Vec::new(), None);
    let mut first = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    first.title = "First".into();
    first.description = "Summary".into();
    first.description_body = "    code\n\nUnicode e\u{301} 🙂  \n".into();
    first.synthesis = "  synthesis\n\n".into();
    first.labels = vec!["one".into(), "two".into()];
    first.assignee = "alice".into();
    first.due = "2026-12-13".into();
    c.apply_card_detail_draft(card_detail_draft_from_card(&first));
    assert_eq!(c.card_edit_title.get_untracked(), first.title);
    assert_eq!(c.card_edit_description.get_untracked(), first.description);
    assert_eq!(c.card_edit_body.get_untracked(), first.description_body);
    assert_eq!(c.card_edit_synthesis.get_untracked(), first.synthesis);
    assert_eq!(c.card_edit_labels.get_untracked(), "one, two");
    assert_eq!(c.card_edit_assignee.get_untracked(), first.assignee);
    assert_eq!(c.card_edit_due.get_untracked(), first.due);
    assert_eq!(c.card_edit_calendar.get_untracked(), first.calendar);
    c.card_edit_synthesis_target_id
        .revise(|value| *value = Some("old-entry".into()));
    let second = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "V");
    c.apply_card_detail_draft(card_detail_draft_from_card(&second));
    assert_eq!(c.card_edit_title.get_untracked(), second.title);
    assert!(c.card_edit_description.get_untracked().is_empty());
    assert!(c.card_edit_body.get_untracked().is_empty());
    assert!(c.card_edit_synthesis.get_untracked().is_empty());
    assert!(c.card_edit_labels.get_untracked().is_empty());
    assert!(c.card_edit_assignee.get_untracked().is_empty());
    assert!(c.card_edit_due.get_untracked().is_empty());
    assert!(c.card_edit_synthesis_target_id.get_untracked().is_none());
}

#[test]
fn cancel_restores_the_selected_card_and_clears_edit_only_state() {
    let app = glory::App::memory();
    let c = new_kanban_controller(app.scope(), &Route::Kanban, Vec::new(), None);
    let mut accepted = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    accepted.description_body = "  accepted body\n".into();
    c.card_edit_body.revise(|value| *value = "unsaved".into());
    c.card_edit_synthesis_target_id
        .revise(|value| *value = Some("entry".into()));
    c.editing_card_detail.revise(|value| *value = true);
    c.card_detail_actions_open.revise(|value| *value = true);
    c.card_detail_edit_status
        .revise(|value| *value = "failed".into());
    reset_card_detail_edit(&accepted, c);
    assert_eq!(c.card_edit_body.get_untracked(), accepted.description_body);
    assert_eq!(c.card_edit_calendar.get_untracked(), accepted.calendar);
    assert!(c.card_edit_synthesis_target_id.get_untracked().is_none());
    assert!(!c.editing_card_detail.get_untracked());
    assert!(!c.card_detail_actions_open.get_untracked());
    assert!(c.card_detail_edit_status.get_untracked().is_empty());
}
