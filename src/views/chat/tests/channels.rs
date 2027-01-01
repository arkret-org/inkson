//! Discussion channels read the Station's deterministic current Strand value.
use super::*;
use crate::current_projection::RealmCurrentView;

const CHANNEL_REALM: &str = "ak:realm:AUkVX3O4YS1KHnF-rBBp6xN650srYAO3w11NkWM23fXI";

fn current_strand(realm: &str, title: &str, alternate_revision: bool) -> arkret_wire::CurrentState {
    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x41; 32]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&event_id);
    let mut strand = arkret_sdk::Strand::discussion(
        strand_id.clone(),
        arkret_sdk::RealmId::new(realm).unwrap(),
        title,
        crate::mls_api_helpers::local_account_actor_id("did:web:alice.example").unwrap(),
    );
    let metadata = strand.metadata.as_mut().unwrap();
    metadata.summary = Some("Operations support".to_owned());
    metadata
        .fields
        .insert("category".to_owned(), json!("support"));

    let revision_seed = if alternate_revision { 2 } else { 1 };
    arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Strand { strand_id },
        revision: arkret_wire::CurrentRevision {
            commit_id: arkret_sdk::StreamCommitId::from_digest([revision_seed; 32]),
            stream_position: 7,
        },
        value: serde_json::to_value(strand).unwrap(),
    }
}

fn view(realm: &str, entries: Vec<arkret_wire::CurrentState>) -> RealmCurrentView {
    RealmCurrentView::new(realm, entries, true).unwrap()
}

fn channel_from_current(current: arkret_wire::CurrentState) -> ChannelEntity {
    channels_from_current_view(Some(&view(CHANNEL_REALM, vec![current])), CHANNEL_REALM)
        .into_iter()
        .next()
        .unwrap()
}

#[test]
fn channel_reads_complete_current_metadata() {
    let channel = channel_from_current(current_strand(CHANNEL_REALM, "Ops discussion", false));
    assert_eq!(channel.name, "Ops discussion");
    assert_eq!(channel.category, "support");
    assert_eq!(channel.topic.as_deref(), Some("Operations support"));
    assert!(!channel.is_private_sidecar);
}

#[test]
fn deterministic_current_value_is_displayable() {
    let channel = channel_from_current(current_strand(CHANNEL_REALM, "Converged", true));
    assert_eq!(channel.name, "Converged");
}

#[test]
fn default_chat_title_follows_realm_settings_and_preserves_authored_names() {
    use crate::i18n::{UiLocale, with_test_locale};
    use crate::views::metadata::chat_title;

    let directory = tempfile::tempdir().unwrap();
    let mut store = LocalStateStore::with_path(directory.path().join("state.json"));
    store
        .switch_active_account(&fixture::AccountFixture::new("did:web:reader.example").build())
        .unwrap();
    let strand = |seed| {
        arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [seed; 32],
        ))
    };
    let (first, second) = (strand(1), strand(2));
    store.save_realm_tree_projection(CHANNEL_REALM, json!({"default_strand_id": first}));
    let default = store.realm_default_strand_id(CHANNEL_REALM);
    assert_eq!(default.as_ref(), Some(&first));
    for (locale, label, generic) in [
        (UiLocale::En, "Default chat", "Chat"),
        (UiLocale::Zh, "默认聊天", "聊天"),
    ] {
        with_test_locale(locale, || {
            assert_eq!(chat_title(" ", first.as_str(), default.as_ref()), label);
            assert_eq!(chat_title("", second.as_str(), default.as_ref()), generic);
            assert_eq!(chat_title("", first.as_str(), None), generic);
            assert_eq!(
                chat_title("Planning", first.as_str(), default.as_ref()),
                "Planning"
            );
        });
    }

    for (position, target) in [(8, Some(&second)), (9, None)] {
        let mut settings = fixture::realm_settings();
        settings["default_strand_id"] = json!(target);
        let row = arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmSettings,
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_sdk::StreamCommitId::from_digest([position as u8; 32]),
                stream_position: position,
            },
            value: settings,
        };
        store
            .install_current_product_view(view(CHANNEL_REALM, vec![row]))
            .unwrap();
        assert_eq!(
            store.realm_default_strand_id(CHANNEL_REALM).as_ref(),
            target
        );
    }
}

#[test]
fn channel_restore_is_isolated_to_selected_realm() {
    let other = "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI";
    for (realm, title) in [(CHANNEL_REALM, "Selected"), (other, "Other")] {
        let installed = view(realm, vec![current_strand(realm, title, false)]);
        let channels = channels_from_current_view(Some(&installed), realm);
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, title);
        // The view of one Realm never answers for another.
        let foreign = if realm == other { CHANNEL_REALM } else { other };
        assert!(channels_from_current_view(Some(&installed), foreign).is_empty());
    }
    assert!(channels_from_current_view(None, CHANNEL_REALM).is_empty());
}

#[test]
fn chat_discovery_resolves_primary_instead_of_exposing_card_discussion() {
    let mut current = current_strand(CHANNEL_REALM, "Card with a discussion", false);
    let arkret_wire::CurrentState::Value { value, .. } = &mut current;
    value["tracks"] = json!({
        "synthesis": {"primary": true, "profile": "kanban_card"},
        "discussion": {"profile": "discussion"}
    });
    assert!(
        channels_from_current_view(
            Some(&view(CHANNEL_REALM, vec![current.clone()])),
            CHANNEL_REALM
        )
        .is_empty()
    );

    // A default synthesis track still wins when no explicit primary is given.
    let arkret_wire::CurrentState::Value { value, .. } = &mut current;
    value["tracks"]["synthesis"]
        .as_object_mut()
        .unwrap()
        .remove("primary");
    assert!(
        channels_from_current_view(
            Some(&view(CHANNEL_REALM, vec![current.clone()])),
            CHANNEL_REALM
        )
        .is_empty()
    );

    // An explicit conversion preserves both surfaces while changing discovery.
    let arkret_wire::CurrentState::Value { value, .. } = &mut current;
    value["tracks"]["discussion"]["primary"] = json!(true);
    assert_eq!(
        channels_from_current_view(
            Some(&view(CHANNEL_REALM, vec![current.clone()])),
            CHANNEL_REALM
        )
        .len(),
        1
    );
    let arkret_wire::CurrentState::Value { value, .. } = &mut current;
    value["state"] = json!("archived");
    assert!(
        channels_from_current_view(Some(&view(CHANNEL_REALM, vec![current])), CHANNEL_REALM)
            .is_empty()
    );
}

#[test]
fn disabled_or_ambiguous_primary_never_discovers_a_chat() {
    for tracks in [
        json!({"discussion": {"primary":true,"enabled":false}}),
        json!({"discussion": {"primary":true},"synthesis":{"primary":true}}),
    ] {
        let mut current = current_strand(CHANNEL_REALM, "Not a Chat", false);
        let arkret_wire::CurrentState::Value { value, .. } = &mut current;
        value["tracks"] = tracks;
        assert!(
            channels_from_current_view(Some(&view(CHANNEL_REALM, vec![current])), CHANNEL_REALM)
                .is_empty()
        );
    }
}
