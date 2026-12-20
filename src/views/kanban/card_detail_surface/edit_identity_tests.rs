use super::*;

#[test]
fn owned_agents_use_complete_joined_current_independently_of_display_roster() {
    let local = arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let remote = arkret_sdk::DidCoreId::new("ak:did_core:web:remote.example").unwrap();
    let inventory = BTreeMap::from([
        (
            "ak:did_core:web:joined.example".to_owned(),
            "alpha".to_owned(),
        ),
        (
            "ak:did_core:web:absent.example".to_owned(),
            "beta".to_owned(),
        ),
        (
            "ak:did_core:web:knocking.example".to_owned(),
            "gamma".to_owned(),
        ),
        ("invalid".to_owned(), "invalid".to_owned()),
    ]);
    let actor = |principal: &str, station: &arkret_sdk::DidCoreId| {
        arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(principal).unwrap(),
            station.clone(),
        ))
    };
    let joined = BTreeSet::from([
        actor("ak:did_core:web:joined.example", &local),
        actor("ak:did_core:web:absent.example", &remote),
        actor("ak:did_core:web:unowned.example", &local),
    ]);
    let rows = card_owned_agent_rows(Some(&joined), &inventory, &local);
    assert_eq!(
        rows,
        vec![(
            actor("ak:did_core:web:joined.example", &local).to_string(),
            "alpha".to_owned(),
        )]
    );
    assert!(card_owned_agent_rows(None, &inventory, &local).is_empty());
    assert!(card_owned_agent_rows(Some(&BTreeSet::new()), &inventory, &local).is_empty());
}

#[test]
fn card_identity_reconciliation_preserves_the_draft_only_for_its_resolved_target() {
    let aliases = BTreeMap::from([
        ("pending-card".to_owned(), "submitted-card".to_owned()),
        ("submitted-card".to_owned(), "accepted-strand".to_owned()),
    ]);
    assert!(canonicalized_edit_target(
        "pending-card",
        "accepted-strand",
        &aliases
    ));
    assert!(!canonicalized_edit_target(
        "pending-card",
        "other-strand",
        &aliases
    ));
    assert!(!canonicalized_edit_target("", "accepted-strand", &aliases));
    assert!(!canonicalized_edit_target(
        "unknown-card",
        "accepted-strand",
        &aliases
    ));
}
