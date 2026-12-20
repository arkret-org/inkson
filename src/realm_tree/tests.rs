use serde_json::json;

use super::*;

/// One Realm projection carrying exactly the installed current
/// `ak.component.realm.genesis.v1` value. That single published result is
/// the whole create-locked identity/security core a client may read.
fn installed_genesis_projection(_realm_id: &str, mut genesis: Value) -> Value {
    genesis["schema"] = json!(arkret_wire::SchemaId::REALM_GENESIS_V1);
    json!({ "genesis": genesis })
}

fn preview(id: &str, name: &str, parent: Option<&str>) -> RealmTreeNode {
    let kind = if id.starts_with("ak:space:") {
        RealmTreeNodeKind::Space
    } else {
        RealmTreeNodeKind::Realm
    };
    RealmTreeNode {
        id: id.to_owned(),
        title: name.to_owned(),
        description: None,
        tags: Default::default(),
        public: true,
        category: None,
        direct_conversation: false,
        parent_space_id: parent.map(ToOwned::to_owned),
        child_space_ids: Vec::new(),
        kind,
        realm_id: if kind == RealmTreeNodeKind::Realm {
            id.to_owned()
        } else {
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned()
        },
    }
}

#[test]
fn sync_projection_title_accepts_invite_title_aliases() {
    let nodes = realm_tree_nodes_from_sync_realms(&BTreeMap::from([(
        "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1".to_owned(),
        json!({
            "realm_title": "Launch Planning",
            "summary": {}
        }),
    )]));

    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].title, "Launch Planning");
}

#[test]
fn sync_projection_reads_canonical_window_start_realm_metadata() {
    let id = "ak:realm:AVWVGlDqGwJJ7DILnxJ4oq7JGdtoXGIQaK4PoiEf2yBZ";
    let nodes = realm_tree_nodes_from_sync_realms(&BTreeMap::from([(
        id.to_owned(),
        json!({
            "summary": {"joined_member_count": 1},
            "state_at_window_start": {
                "actor_profiles": [],
                "realm_metadata": {
                    "title": "Architecture",
                    "summary": "System design"
                },
                "e2ee_epoch": null
            }
        }),
    )]));

    assert_eq!(nodes[0].title, "Architecture");
    assert_eq!(nodes[0].description.as_deref(), Some("System design"));
}

#[test]
fn sync_projection_reads_the_title_the_current_profile_value_installed() {
    // `apply_profile_summary` writes `summary.title` / `summary.summary`
    // from the current `ak.component.realm.profile.v1` value. The retired
    // `state` / `state_after` Event containers are gone from the wire, so
    // there is no second place a title could come from.
    let id = "ak:realm:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3";
    let nodes = realm_tree_nodes_from_sync_realms(&BTreeMap::from([(
        id.to_owned(),
        json!({
            "summary": {
                "joined_member_count": 1,
                "title": "Installed title",
                "summary": "Installed summary"
            }
        }),
    )]));

    assert_eq!(nodes[0].title, "Installed title");
    assert_eq!(nodes[0].description.as_deref(), Some("Installed summary"));
}

#[test]
fn optimistic_realm_projection_omits_retired_creation_security_axes() {
    let body = OptimisticRealmTreeProjection::realm(RealmProjectionInput {
        owner: "did:web:alice.example".to_owned(),
        admins: vec!["did:web:alice.example".to_owned()],
        members: vec![
            "did:web:alice.example".to_owned(),
            "did:web:bob.example".to_owned(),
        ],
        title: "Launch".to_owned(),
        summary: "Launch planning".to_owned(),
        discoverability: "restricted".to_owned(),
        history_access: "all_history_for_current_members".to_owned(),
        plaintext_visible_services: vec!["directory".to_owned()],
        collaboration_role: None,
    })
    .into_value();

    assert_eq!(body["__kind"], "realm");
    for container in [&body, &body["summary"]] {
        for key in [
            "encryption_profile",
            "content_scheme",
            "content_encryption_floor",
            "metadata_encryption_floor",
        ] {
            assert!(container.get(key).is_none(), "retired creation axis {key}");
        }
    }
    assert_eq!(body["history_access"], "all_history_for_current_members");
    assert_eq!(
        body["summary"]["history_access"],
        "all_history_for_current_members"
    );
    assert_eq!(body["timeline"]["events"], json!([]));
}

#[test]
fn optimistic_space_projection_serializes_optional_parent_links() {
    let body = OptimisticRealmTreeProjection::space(SpaceProjectionInput {
        realm_id: "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned(),
        kind: "collection".to_owned(),
        title: "Specs".to_owned(),
        summary: "Spec work".to_owned(),
        parent_space_id: Some("ak:space:parent".to_owned()),
    })
    .into_value();

    assert_eq!(body["__kind"], "space");
    assert_eq!(
        body["realm_id"],
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY"
    );
    assert_eq!(body["kind"], "collection");
    assert_eq!(body["parent_space_id"], "ak:space:parent");
    assert!(body.get("default_realm_id").is_none());
    assert_eq!(body["summary"]["kind"], "collection");
    assert_eq!(body["timeline"]["events"], json!([]));
}

#[test]
fn realm_tree_uses_parent_links_for_nested_spaces() {
    let spaces = vec![
        preview(
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "Root",
            None,
        ),
        preview("ak:space:child", "Child", None),
        preview("ak:space:deep", "Deep", Some("ak:space:child")),
    ];

    let items = realm_tree_items(&spaces);

    assert_eq!(items.len(), 3);
    assert_eq!(
        items[0].node.id,
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY"
    );
    assert_eq!(items[0].depth, 0);
    assert_eq!(items[0].descendant_count, 2);
    assert_eq!(items[1].node.id, "ak:space:child");
    assert_eq!(items[1].depth, 1);
    assert_eq!(items[2].node.id, "ak:space:deep");
    assert_eq!(items[2].depth, 2);
}

#[test]
fn pinned_realms_sort_before_unpinned_roots_without_splitting_subtrees() {
    let mut a_child = preview("ak:space:a-child", "A child", None);
    a_child.realm_id = "ak:realm:ASN5uMi28AEbWgFm2GmchqhztuhBSoOzWPAht4VgFoXk".to_owned();
    let mut b_child = preview("ak:space:b-child", "B child", None);
    b_child.realm_id = "ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo".to_owned();
    let nodes = vec![
        preview(
            "ak:realm:ASN5uMi28AEbWgFm2GmchqhztuhBSoOzWPAht4VgFoXk",
            "A",
            None,
        ),
        a_child,
        preview(
            "ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo",
            "B",
            None,
        ),
        b_child,
    ];
    let pinned =
        BTreeSet::from(["ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo".to_owned()]);

    let items = realm_tree_items_with_pinned_realms(&nodes, &pinned);
    let ids: Vec<_> = items
        .iter()
        .map(|item| (item.node.id.as_str(), item.depth))
        .collect();

    assert_eq!(
        ids,
        vec![
            ("ak:realm:AF-jk6ju8IdjVa7Gf0eeCnOu9EHYKDaY47I98_7lPyfo", 0),
            ("ak:space:b-child", 1),
            ("ak:realm:ASN5uMi28AEbWgFm2GmchqhztuhBSoOzWPAht4VgFoXk", 0),
            ("ak:space:a-child", 1),
        ]
    );
}

#[test]
fn ordinary_navigation_omits_direct_conversation_realms_even_when_pinned() {
    let mut dm = preview(
        "ak:realm:AXXj-3yEyHv7Kyo7niHWuUuucolddHsvAd2DXS2jtgDA",
        "DM",
        None,
    );
    dm.direct_conversation = true;
    let nodes = vec![
        dm,
        preview(
            "ak:realm:AWG6UBspWdU4JTNRCHibEMTsPmT7o6cbDYSeoEcQkMQw",
            "Work",
            None,
        ),
        preview(
            "ak:realm:Ai5i4v2IpgBcXOnqXG0qYJ4y_Zz5Xs359i6Ubynu-D1s",
            "Later",
            None,
        ),
    ];
    let pinned = BTreeSet::from([
        "ak:realm:AXXj-3yEyHv7Kyo7niHWuUuucolddHsvAd2DXS2jtgDA".to_owned(),
        "ak:realm:Ai5i4v2IpgBcXOnqXG0qYJ4y_Zz5Xs359i6Ubynu-D1s".to_owned(),
    ]);

    let items = realm_tree_items_with_pinned_realms(&nodes, &pinned);
    let ids: Vec<_> = items.iter().map(|item| item.node.id.as_str()).collect();

    assert_eq!(
        ids,
        vec![
            "ak:realm:Ai5i4v2IpgBcXOnqXG0qYJ4y_Zz5Xs359i6Ubynu-D1s",
            "ak:realm:AWG6UBspWdU4JTNRCHibEMTsPmT7o6cbDYSeoEcQkMQw"
        ]
    );
}

#[test]
fn direct_conversation_role_uses_typed_sync_projection_not_category_or_tags() {
    let realm_id = "ak:realm:AXqScWrSVbMRHSSnD37HwS-fgoTGt3HbHkvBV3SttpCU";
    let strong = realm_tree_nodes_from_sync_realms_with_roles(
        &BTreeMap::from([(
            realm_id.to_owned(),
            json!({"summary": {"title": "Conversation"}}),
        )]),
        &BTreeMap::from([(
            realm_id.to_owned(),
            arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation,
        )]),
    );
    assert!(
        strong.is_empty(),
        "typed direct-conversation Realms must stay out of ordinary navigation"
    );

    let genesis_only = realm_tree_nodes_from_sync_realms(&BTreeMap::from([(
        realm_id.to_owned(),
        installed_genesis_projection(
            realm_id,
            json!({"collaboration_role": "direct_conversation"}),
        ),
    )]));
    assert!(
        !realm_tree_node_is_direct_conversation(&genesis_only[0]),
        "an untyped genesis field probe must not drive MLS classification"
    );

    let heuristic_only = realm_tree_nodes_from_sync_realms(&BTreeMap::from([(
        realm_id.to_owned(),
        json!({"summary": {"category": "direct_conversation", "tags": ["dm"]}}),
    )]));
    assert!(!realm_tree_node_is_direct_conversation(&heuristic_only[0]));
}

#[test]
fn principal_control_realms_are_excluded_from_product_navigation() {
    let pcr_id = "ak:realm:Ac9iLS6pVSDjqFeDeJjvUhbtREpxQ8IWem2mi64wrqDq";
    let collaboration_id = "ak:realm:AXqScWrSVbMRHSSnD37HwS-fgoTGt3HbHkvBV3SttpCU";
    let nodes = realm_tree_nodes_from_sync_realms(&BTreeMap::from([
        (
            pcr_id.to_owned(),
            installed_genesis_projection(
                pcr_id,
                json!({
                    "purpose": "principal_control",
                    "schema_refs": ["ak.profile.principal_control_realm.v1"]
                }),
            ),
        ),
        (
            collaboration_id.to_owned(),
            json!({"summary": {"title": "Product Realm"}}),
        ),
    ]));

    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id, collaboration_id);
}

#[test]
fn principal_control_classification_requires_purpose_and_profile() {
    let realm_id = "ak:realm:Ac9iLS6pVSDjqFeDeJjvUhbtREpxQ8IWem2mi64wrqDq";
    let purpose_only =
        installed_genesis_projection(realm_id, json!({"purpose": "principal_control"}));
    let profile_only = installed_genesis_projection(
        realm_id,
        json!({
            "purpose": "collaboration",
            "schema_refs": ["ak.profile.principal_control_realm.v1"]
        }),
    );

    assert!(!realm_projection_is_principal_control(&purpose_only));
    assert!(!realm_projection_is_principal_control(&profile_only));
}

#[test]
fn descendant_node_ids_walks_full_subtree_and_ignores_unknown_root() {
    let spaces = vec![
        preview(
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "Root",
            None,
        ),
        preview("ak:space:child", "Child", None),
        preview("ak:space:deep", "Deep", Some("ak:space:child")),
        RealmTreeNode {
            realm_id: "ak:realm:ALxDZio2znRUoLNW5_OmFXNttc8yHs8Jw8_b6vk0QYXo".to_owned(),
            ..preview(
                "ak:realm:ALxDZio2znRUoLNW5_OmFXNttc8yHs8Jw8_b6vk0QYXo",
                "Other",
                None,
            )
        },
    ];

    assert_eq!(
        descendant_node_ids(
            &spaces,
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY"
        ),
        vec![
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned(),
            "ak:space:child".to_owned(),
            "ak:space:deep".to_owned(),
        ]
    );
    // An unknown (but non-blank) root has no descendants, so the walk
    // is just the root id itself.
    assert_eq!(
        descendant_node_ids(&spaces, "ak:space:missing"),
        vec!["ak:space:missing".to_owned()]
    );
    // A blank root short-circuits to an empty walk.
    assert!(descendant_node_ids(&spaces, "   ").is_empty());
}

#[test]
fn normalize_realm_tree_hierarchy_rebuilds_children_from_parent_links() {
    let mut spaces = vec![
        preview(
            "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "Root",
            None,
        ),
        preview("ak:space:child", "Child", None),
        preview("ak:space:deep", "Deep", Some("ak:space:child")),
        // Parent points at an unknown id — must be dropped, not panic.
        preview("ak:space:orphan", "Orphan", Some("ak:space:ghost")),
    ];

    normalize_realm_tree_hierarchy(&mut spaces);

    let root = spaces
        .iter()
        .find(|s| s.id == "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY")
        .expect("root");
    let child = spaces
        .iter()
        .find(|s| s.id == "ak:space:child")
        .expect("child");
    let orphan = spaces
        .iter()
        .find(|s| s.id == "ak:space:orphan")
        .expect("orphan");

    assert_eq!(root.child_space_ids, vec!["ak:space:child".to_owned()]);
    assert_eq!(child.child_space_ids, vec!["ak:space:deep".to_owned()]);
    assert!(orphan.child_space_ids.is_empty());
}

#[test]
fn extract_parent_space_id_reads_only_projected_hierarchy_fields() {
    // Summary-level parent link.
    assert_eq!(
        extract_parent_space_id(
            "ak:space:child",
            &json!({"summary": {"parent_space_id": "ak:space:root"}})
        ),
        Some("ak:space:root".to_owned())
    );
    // The retired `state` Event container is not a parent-edge source.
    assert_eq!(
        extract_parent_space_id(
            "ak:space:child",
            &json!({
                "state": [{
                    "kind": "ak.space.parent",
                    "payload": {"parent_space_id": "ak:space:root"}
                }]
            })
        ),
        None
    );
    // Self-reference and non-Space ids are rejected.
    assert_eq!(
        extract_parent_space_id(
            "ak:space:child",
            &json!({"summary": {"parent_space_id": "ak:space:child"}})
        ),
        None
    );
    assert_eq!(
        extract_parent_space_id(
            "ak:space:child",
            &json!({"summary": {"parent_space_id": "ak:strand:AfgHwnXHiCs7a-wo4z0oefee77xm8izLuvRq5QV231-4"}})
        ),
        None
    );
}

// The former `realm_projection_encryption_state_uses_profile_and_visibility`
// test asserted the create-locked `encryption_profile`, the
// `plaintext_visibility` default and the `state_at_window_start.e2ee_epoch`
// window — three wire members that no longer exist. The successor judgement
// ("the scope has an accepted `ak.mls.genesis`") is
// `LocalStateStore::realm_projection_is_mls_encrypted`, covered positively
// and negatively in `src/state/tests/projections.rs`.

#[test]
fn is_realm_or_space_projection_id_matches_realm_and_space_prefixes() {
    assert!(is_realm_or_space_projection_id(
        "ak:realm:AQ_DYndfRLGXFTmGil1KY2oQW2AKjYbSN9mi4f-HASKg"
    ));
    assert!(is_realm_or_space_projection_id("ak:space:abc"));
    assert!(!is_realm_or_space_projection_id(
        "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
    ));
    assert!(!is_realm_or_space_projection_id("realm:abc"));
}

#[test]
fn sync_projection_parses_realm_and_space_hierarchy_fields() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned(),
        json!({
            "schema": "ak.schema.realm.v1",
            "summary": {
                "title": "Root",
                "summary": "Root Realm"
            }
        }),
    );
    spaces.insert(
        "ak:space:child".to_owned(),
        json!({
            "schema": "ak.schema.space.v1",
            "realm_id": "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "summary": {
                "title": "Child",
                "summary": "Child Space"
            }
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);
    let root = previews
        .iter()
        .find(|node| node.id == "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY")
        .expect("root preview");
    let child = previews
        .iter()
        .find(|node| node.id == "ak:space:child")
        .expect("child preview");

    assert_eq!(root.child_space_ids, vec!["ak:space:child".to_owned()]);
    assert_eq!(child.parent_space_id, None);
    assert_eq!(root.kind, RealmTreeNodeKind::Realm);
    assert_eq!(child.kind, RealmTreeNodeKind::Space);
}

#[test]
fn terminal_or_unavailable_parent_never_creates_a_root_navigation_entry() {
    let realm = "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY";
    let id = |seed| {
        arkret_sdk::SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [seed; 32],
        ))
        .to_string()
    };
    let parent = id(11);
    let child = id(12);
    let missing_parent = id(13);
    let descendant = id(14);
    let mut projections = BTreeMap::from([
        (
            realm.to_owned(),
            json!({"schema": "ak.schema.realm.v1", "summary": {"title": "Home"}}),
        ),
        (
            parent.clone(),
            json!({"schema": "ak.schema.space.v1", "realm_id": realm, "state": "active", "summary": {"title": "Parent"}}),
        ),
        (
            child.clone(),
            json!({"schema": "ak.schema.space.v1", "realm_id": realm, "state": "active", "parent_space_id": parent, "summary": {"title": "Child"}}),
        ),
    ]);
    projections.insert(descendant.clone(), json!({"schema": "ak.schema.space.v1", "realm_id": realm, "state": "active", "parent_space_id": child, "summary": {"title": "Descendant"}}));
    let active = realm_tree_nodes_from_sync_realms(&projections);
    assert_eq!(active.len(), 4);
    assert!(
        realm_tree_items(&active)
            .iter()
            .any(|item| item.node.id == child && item.depth == 2)
    );
    projections.get_mut(&parent).unwrap()["state"] = json!("archived");
    assert_eq!(realm_tree_nodes_from_sync_realms(&projections).len(), 4);
    projections.get_mut(&parent).unwrap()["state"] = json!("tombstoned");
    let canonical = projections.clone();
    let navigation = realm_tree_nodes_from_sync_realms(&projections);
    assert!(
        !navigation
            .iter()
            .any(|node| node.id == parent || node.id == child || node.id == descendant),
        "confirmed terminal parent must suppress its structural navigation rather than promote children to root"
    );
    assert_eq!(
        projections, canonical,
        "navigation must not erase canonical current facts"
    );
    assert_eq!(projections[&child]["parent_space_id"], parent);
    projections.get_mut(&parent).unwrap()["state"] = json!("active");
    projections.get_mut(&child).unwrap()["parent_space_id"] = json!(missing_parent);
    let navigation = realm_tree_nodes_from_sync_realms(&projections);
    assert!(
        !navigation
            .iter()
            .any(|node| node.id == child || node.id == descendant),
        "missing parent is unavailable, never root placement"
    );
}

#[test]
fn sync_projection_marks_schema_space_with_home_realm() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned(),
        json!({
            "schema": "ak.schema.realm.v1",
            "summary": {"title": "Root"}
        }),
    );
    spaces.insert(
        "ak:space:child".to_owned(),
        json!({
            "schema": "ak.schema.space.v1",
            "realm_id": "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "summary": {"title": "Child"}
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);
    let child = previews
        .iter()
        .find(|node| node.id == "ak:space:child")
        .expect("child preview");

    assert_eq!(child.kind, RealmTreeNodeKind::Space);
    assert_eq!(
        child.realm_id,
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY"
    );
    assert_eq!(child.parent_space_id, None);

    let items = realm_tree_items(&previews);
    let child_item = items
        .iter()
        .find(|item| item.node.id == "ak:space:child")
        .expect("child tree item");
    assert_eq!(child_item.depth, 1);
}

#[test]
fn sync_projection_filters_strand_entries_out_of_realm_tree() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY".to_owned(),
        json!({
            "schema": "ak.schema.realm.v1",
            "summary": {
                "title": "Root",
                "summary": "Root Realm"
            }
        }),
    );
    spaces.insert(
        "ak:strand:AsLgUd73PSI9_dWVG49ZfkmPc0yCUf4zdrfGlSidlNnU".to_owned(),
        json!({
            "strand_id": "ak:strand:AsLgUd73PSI9_dWVG49ZfkmPc0yCUf4zdrfGlSidlNnU",
            "summary": {
                "title": "Should not be a node"
            }
        }),
    );
    spaces.insert(
        "ak:space:strand-projection".to_owned(),
        json!({
            "strand_id": "ak:strand:AHJT0IVSFPGYRqWgOGcbtadQgIfN5QfHj6vRKazew2F8",
            "summary": {
                "title": "Strand projection",
                "category": "discussion"
            }
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);

    assert_eq!(previews.len(), 1);
    assert_eq!(
        previews[0].id,
        "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY"
    );
}

/// Regression: coland inlines the primary strand under `summary.strand`
/// for legitimate Spaces (so the client can render the room title
/// without joining a separate fanout). A previous filter treated
/// any `summary.strand` as a strand-as-tree-node projection and dropped the
/// Space from the sidebar entirely. Only top-level `strand*`/`tracks`
/// or a strand-shaped `summary.category` should reject a `ak:space:`.
#[test]
fn sync_projection_keeps_real_space_with_inlined_primary_strand() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:space:AcbFC8Nil95DfV11kMMMvRtzRdEC3g-tFtBE8_VQQ74j".to_owned(),
        json!({
            "ephemeral": [],
            "realm_id": "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
            "strands": [{
                "strand_id": "ak:strand:AcbFC8Nil95DfV11kMMMvRtzRdEC3g-tFtBE8_VQQ74j",
                "title": "Arkret Demo Realm",
            }],
            "summary": {
                "category": "collaboration",
                "title": "Arkret Demo Realm",
                "summary": "Shared demo Space served by coland",
                "tags": ["demo"],
                "strand": {
                    "strand_id": "ak:strand:AcbFC8Nil95DfV11kMMMvRtzRdEC3g-tFtBE8_VQQ74j",
                    "title": "Arkret Demo Realm",
                    "tracks": { "discussion": { "enabled": true } },
                },
            },
            "timeline": { "events": [], "limited": false },
            "unread": { "highlight_count": 0, "notification_count": 0 },
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);

    assert_eq!(previews.len(), 1);
    assert_eq!(
        previews[0].id,
        "ak:space:AcbFC8Nil95DfV11kMMMvRtzRdEC3g-tFtBE8_VQQ74j"
    );
    assert_eq!(previews[0].title, "Arkret Demo Realm");
    assert_eq!(previews[0].category.as_deref(), Some("collaboration"));
}

#[test]
fn sync_projection_keeps_realm_ids_from_account_subscribe() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:realm:ARDR2oN-Bh8J55KxFHM6s_izSsUg0-1gh3XfOjfjJ9HE".to_owned(),
        json!({
            "ephemeral": [],
            "strands": [{
                "strand_id": "ak:strand:ARDR2oN-Bh8J55KxFHM6s_izSsUg0-1gh3XfOjfjJ9HE",
                "kind": "discussion",
                "title": "Test"
            }],
            "summary": {
                "category": null,
                "strand": {
                    "strand_id": "ak:strand:ARDR2oN-Bh8J55KxFHM6s_izSsUg0-1gh3XfOjfjJ9HE",
                    "kind": "discussion",
                    "title": "Test"
                },
                "summary": null,
                "tags": [],
                "title": "Test"
            },
            "timeline": {"events": [], "limited": false},
            "unread": {"highlight_count": 0, "notification_count": 0}
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);

    assert_eq!(previews.len(), 1);
    assert_eq!(
        previews[0].id,
        "ak:realm:ARDR2oN-Bh8J55KxFHM6s_izSsUg0-1gh3XfOjfjJ9HE"
    );
    assert_eq!(previews[0].title, "Test");
    assert_eq!(previews[0].kind, RealmTreeNodeKind::Realm);
}

#[test]
fn realm_tree_nodes_from_sync_realms_filters_strand_like_projections() {
    // The sync engine relies on `realm_tree_nodes_from_sync_realms`
    // (rather than the retired client-side merge filter) to keep
    // strand-like projections out of the sidebar — verify that here.
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "ak:strand:AsLgUd73PSI9_dWVG49ZfkmPc0yCUf4zdrfGlSidlNnU".to_owned(),
        json!({
            "strand_id": "ak:strand:AsLgUd73PSI9_dWVG49ZfkmPc0yCUf4zdrfGlSidlNnU",
            "summary": {"title": "Discussion", "category": "discussion"}
        }),
    );
    spaces.insert(
        "ak:space:real".to_owned(),
        json!({
            "schema": "ak.schema.space.v1",
            "realm_id": "ak:realm:AF1tN8pT6JU9QaRZjiH8Ax0gutpLcVCArGxc-0fzdavY",
            "summary": {"title": "Real Space"}
        }),
    );

    let previews = realm_tree_nodes_from_sync_realms(&spaces);

    assert_eq!(previews.len(), 1);
    assert_eq!(previews[0].id, "ak:space:real");
}
