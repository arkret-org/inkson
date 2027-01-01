//! Restricted native fixtures for the ordinary own-Station read contract.
//! Every protocol carrier is an SDK type. These fixtures are not live admission.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail, ensure};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    NotificationData, NotificationDelta, NotificationDeltaAction,
};
use arkret_sdk::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ServiceIdentityFixture, mock_service_authority};
use crate::watch_observation::{StrandWatchObservation, StrandWatchTarget};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInput {
    salt: u8,
    title: String,
    #[serde(default = "default_seed")]
    seed_b64url: String,
    #[serde(default = "default_device")]
    device_id: String,
    #[serde(default)]
    board: bool,
    #[serde(default)]
    empty_board: bool,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    demo_notification: bool,
    #[serde(default)]
    demo_event_redaction: bool,
    #[serde(default)]
    demo_search_policy: Option<arkret_models_kernel::governance::operation_wire::Policy>,
    #[serde(default)]
    directed_invite: bool,
    #[serde(default)]
    plaintext_visible_services: Option<Vec<PlaintextVisibleService>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    #[serde(with = "fixture_snapshot")]
    snapshot: RealmStateSnapshot,
    committed_events: Vec<CommittedEventFullView>,
    signer_facts: Vec<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
    identity: FixtureIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite_recipient: Option<FixturePrincipalSource>,
    account_entry: arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ids: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    public_blobs: BTreeMap<String, Base64UrlString>,
    managed_agent: ManagedAgentFixture,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    notification_deltas: Vec<NotificationDelta>,
}

// The local fixture round-trips the same signed first response as the
// snapshot routes. Its small, single-stream cut must fit in one complete page.
mod fixture_snapshot {
    use arkret_wire::{SnapshotFirst, SnapshotPage};

    use super::*;

    fn first(snapshot: &RealmStateSnapshot) -> Result<SnapshotFirst> {
        let mut pages = snapshot.compact_pages()?;
        ensure!(
            pages.len() == 1,
            "fixture requires exactly one snapshot page"
        );
        Ok(SnapshotFirst {
            manifest: snapshot.manifest()?,
            page: Some(SnapshotPage {
                snapshot_id: snapshot.snapshot_id.clone(),
                page_index: 0,
                entries: pages.remove(0),
                next_cursor: None,
            }),
            next_cursor: None,
        })
    }

    pub(super) fn serialize<S: serde::Serializer>(
        snapshot: &RealmStateSnapshot,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let response = first(snapshot).map_err(serde::ser::Error::custom)?;
        response
            .clone()
            .start()
            .and_then(|a| a.finish())
            .map_err(serde::ser::Error::custom)?;
        response.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<RealmStateSnapshot, D::Error> {
        SnapshotFirst::deserialize(deserializer)?
            .start()
            .and_then(|a| a.finish())
            .map_err(serde::de::Error::custom)
    }
}

const DEMO_NOTIFICATION_BODY: &str = "Alice sent a message in Demo Realm";

fn notification_deltas(
    events: &[CommittedEventFullView],
    recipient: &AccountId,
) -> Result<Vec<NotificationDelta>> {
    let mut deltas = Vec::new();
    for full in events {
        if full.event.kind != EventKind::MessageCreate {
            continue;
        }
        let message = full.event.typed_payload::<event_spec::MessageCreate>()?;
        if message.content.is_none() || message.plain_body()? != DEMO_NOTIFICATION_BODY {
            continue;
        }
        ensure!(
            !events
                .iter()
                .any(|source| source.event.kind == EventKind::MlsGenesis),
            "plaintext demo notification is unavailable in an encrypted fixture"
        );
        let content = OrdinaryProjectionContent {
            scope_ref: full.event.scope_ref.clone(),
            source_event_id: full.event.event_id.clone(),
            source_ref: Some(NotificationSourceRef::Message(MessageId::from_event_id(
                &full.event.event_id,
            ))),
            strand_id: Some(message.strand_id),
            track_name: Some(message.track_name),
            notification_kind: OrdinaryNotificationKind::Message,
            priority: NotificationPriority::Normal,
            preview: Some(BTreeMap::from([
                ("title".to_owned(), Value::String("New message".to_owned())),
                (
                    "body".to_owned(),
                    Value::String(DEMO_NOTIFICATION_BODY.to_owned()),
                ),
                (
                    "event_kind".to_owned(),
                    Value::String(event_spec::MessageCreate::KIND_STR.to_owned()),
                ),
            ])),
            created_at: full.event.created_at,
            updated_at: None,
        };
        let id = content.derive_id(recipient)?;
        content.verify_id(recipient, &id)?;
        deltas.push(NotificationDelta::try_new(
            NotificationIdentity::Projection(id),
            NotificationDeltaAction::Upsert,
            Some(NotificationData::OrdinaryProjection(Box::new(content))),
        )?);
    }
    Ok(deltas)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedAgentFixture {
    did: Did,
    account_id: AccountId,
    principal_control_realm_id: RealmId,
    provision: CommittedEventFullView,
    genesis: CommittedEventFullView,
    runtime_authorization: CommittedEventFullView,
    runtime_claim: arkret_wire::AgentRuntimeKeyClaim,
    requested_scope: AgentKeyScope,
}

fn default_seed() -> String {
    base64url_encode([1; 32])
}
fn default_device() -> String {
    "ak:device:01964137-0000-7000-8000-0000000000a1".to_owned()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureIdentity {
    endpoint_auth_bundle: arkret_wire::EndpointAuthBundleEntry,
    did: Did,
    account_id: AccountId,
    principal_control_realm_id: RealmId,
    document: Value,
    inception_log_entry: Value,
    resolution: PrincipalResolutionProjection,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixturePrincipalSource {
    identity: FixtureIdentity,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
}

struct Builder {
    authority: ServiceIdentityFixture,
    actor: ActorId,
    signer: Ed25519PayloadSigner,
    key: arkret_models_identity::signer_key_operations::ResolvedSignerKey,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
    identity: FixtureIdentity,
    events: Vec<CommittedEventFullView>,
    facts: Vec<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact>,
    rows: Vec<CurrentState>,
    ids: BTreeMap<String, String>,
    public_blobs: BTreeMap<String, Base64UrlString>,
    managed_agent: Option<ManagedAgentFixture>,
    invite_recipient: Option<Box<Builder>>,
    directed_invite: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("cas_conflict: watch revision changed")]
struct FixtureWatchConflict;

// WebVH records whole seconds. Keep identity versions and Realm commits on one ordered clock.
fn at(position: usize) -> arkret_canonical::Timestamp {
    "2026-09-19T00:00:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixed fixture timestamp")
        + jiff::SignedDuration::from_secs(position as i64)
}

fn unsigned<T: Serialize>(value: &T, excluded: &[&str]) -> Result<Value> {
    let mut value = serde_json::to_value(value)?;
    for key in excluded {
        value.as_object_mut().expect("closed object").remove(*key);
    }
    Ok(value)
}

use arkret_test_kit::authority_objects::signed_commit as commit;

mod author;
mod provisioning;
mod validate_mls_genesis;

pub(super) fn realm_list(input: Value) -> Result<Value> {
    use arkret_models_collaboration::sync_frames::demand_sync::{
        AccountRealmView, RealmListMembership, RealmListPage,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        fixtures: Vec<Fixture>,
    }
    let input: Input = serde_json::from_value(input)?;
    let mut items = Vec::new();
    for (index, fixture) in input.fixtures.into_iter().enumerate() {
        let title = fixture
            .snapshot
            .current_state_entries
            .iter()
            .find_map(|row| {
                let CurrentState::Value {
                    selector, value, ..
                } = row;
                matches!(selector, CurrentSelector::RealmProfile)
                    .then(|| serde_json::from_value::<RealmProfile>(value.clone()))
            })
            .transpose()?
            .map(|profile| profile.title);
        items.push(AccountRealmView {
            realm_id: fixture.snapshot.realm_id.clone(),
            revision: fixture.committed_events.len() as u64,
            activity_position: index as u64,
            membership: RealmListMembership::Join,
            title,
            default_strand_id: None,
        });
    }
    let snapshot_cursor = format!(
        "ak:cursor:{}",
        base64url_encode(arkret_sdk::canonical::sha256_bytes(
            &arkret_sdk::canonical::canonical_json_bytes(&items)?
        ))
    );
    let page = RealmListPage {
        snapshot_cursor,
        snapshot_revision: items.iter().map(|row| row.revision).sum(),
        has_more: false,
        items,
        next_cursor: None,
    };
    page.validate()?;
    Ok(serde_json::to_value(page)?)
}

pub(super) fn build(input: Value) -> Result<Value> {
    let mut input: BuildInput = serde_json::from_value(input)?;
    ensure!(
        !input.demo_event_redaction || input.demo_notification,
        "Event crop requires its demo Message"
    );
    ensure!(
        input.demo_search_policy.is_none()
            || (input.demo_notification && !input.demo_event_redaction),
        "Search Policy requires its independent demo Message fixture"
    );
    ensure!(
        [9, 10, 11, 12, 13].contains(&input.salt),
        "fixture salt is not registered"
    );
    ensure!(
        !input.demo_notification || (input.salt == 9 && !input.encrypted),
        "demo notification requires the registered unencrypted Demo Realm"
    );
    if input.directed_invite {
        ensure!(
            input.salt == 10 && !input.board && !input.encrypted && !input.demo_notification,
            "directed Invite requires the registered plaintext invited Realm"
        );
        input.seed_b64url = base64url_encode([2; 32]);
        input.device_id = "ak:device:01964137-0000-7000-8000-0000000000b1".to_owned();
    }
    let mut builder = Builder::new(&input)?;
    inkson::operation::set_authoring_station_id(Some(builder.authority.service_id.clone()));
    let did = builder.identity.did.to_string();
    let create = inkson::event_builders::build_realm_create_event(
        GenesisSalt::new(base64url_encode([input.salt; 32]))?,
        &did,
        "listed",
        "invite",
        if input.encrypted {
            "since_join"
        } else {
            "all_history_for_current_members"
        },
        "standard",
        "ak:trust_domain:server.local",
    )?
    .into_intent()
    .with_created_at(at(10))
    .author_with_digest_suite(DigestSuite::Sha256)?;
    let genesis = builder.append(create)?;
    let realm = genesis.require_realm_id()?;
    let facets = inkson::event_builders::RealmBootstrapFacets {
        station_id: builder.authority.service_id.clone(),
        actor_id: did,
        notary_did: String::new(),
        notary_service_origin: "https://server.local".to_owned(),
        title: input.title,
        summary: Some(
            match input.salt {
                9 => "Shared demo Realm served by mocked server",
                11 => "Board and discussion scope",
                12 => "Related scope fixture",
                13 => "Mocks the live first-account PCR floor advisory condition",
                _ => "SDK typed fixture Realm",
            }
            .to_owned(),
        ),
        discoverability: "listed".to_owned(),
        join_rule: "invite".to_owned(),
        history_access: if input.encrypted {
            "since_join"
        } else {
            "all_history_for_current_members"
        }
        .to_owned(),
        federation_policy: "open".to_owned(),
        alias: None,
        plaintext_visible_services: input.plaintext_visible_services.clone().unwrap_or_default(),
    };
    for intent in inkson::event_builders::build_realm_bootstrap_facet_intents(
        &facets,
        realm.as_str(),
        DigestSuite::Sha256,
    )? {
        builder.append(
            intent
                .with_created_at(at(builder.events.len() + 10))
                .author_with_digest_suite(DigestSuite::Sha256)?,
        )?;
    }

    let member =
        inkson::event_builders::build_realm_bootstrap_membership_intent(&facets, realm.as_str())?;
    builder.append(
        member
            .with_created_at(at(builder.events.len() + 10))
            .author_with_digest_suite(DigestSuite::Sha256)?,
    )?;
    // The creator's join and position zero belong to this registered atomic
    // unit, so since_join uses the stream-start floor (history-visibility 3.1).
    arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: serde_json::from_value::<UuidV7>(json!("01904100-0000-7000-8000-000000000009"))?,
        events: builder.events.iter().map(|full| EventAdmissionSubmission::new(full.event.clone())).collect(),
    }.validate()?;
    if input.board && !input.empty_board {
        let mut spaces: Vec<SpaceId> = Vec::new();
        for (key, title, kind, parent, rank) in [
            ("board", "Persisted demo board", "board", None, "U"),
            (
                "second_board",
                "Secondary planning board",
                "board",
                None,
                "V",
            ),
            ("todo", "To Do", "list", Some(0), "U"),
            ("progress", "In Progress", "list", Some(0), "f"),
            ("done", "Done", "list", Some(0), "p"),
            ("second_list", "Selected Backlog", "list", Some(1), "U"),
        ] {
            let mut space = Space::create_object(realm.clone(), kind, title, builder.actor.clone());
            space.created_at = Some(at(builder.events.len() + 10));
            space.state = Some(SpaceState::Active);
            space.rank = Some(rank.to_owned());
            space.parent_space_id = parent.map(|index| spaces[index].clone());
            let event = builder
                .author::<event_spec::SpaceCreate>(&realm, SpaceCreatePayload::new(space))?;
            let id = SpaceId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            spaces.push(id);
        }
        for (index, key, title, board, list, rank) in [
            (0, "review", "Legal review for public beta", 0, 2, "U"),
            (1, "scope", "Onboarding copy", 0, 3, "U"),
            (2, "security", "Security sign-off", 0, 4, "U"),
            (3, "secondary", "Secondary board card", 1, 5, "U"),
        ] {
            let mut strand = Strand::new_create(realm.clone(), title, builder.actor.clone());
            strand.created_at = Some(at(builder.events.len() + 10));
            strand.state = Some(ObjectState::Active);
            strand.tracks = serde_json::from_value(json!({
                "synthesis": {"primary": true, "profile": "kanban_card"},
                "discussion": {"profile": "discussion"}
            }))?;
            if let Some(metadata) = strand.metadata.as_mut() {
                metadata
                    .fields
                    .insert("strand_kind".to_owned(), json!("card"));
                metadata.summary = Some(
                    [
                        "Finalize external processor wording before launch checklist can move.",
                        "Waiting on discussion-scoped feedback from support and docs reviewers.",
                        "Projection detected a stale column head after an offline move.",
                        "Only visible after the Board selector switches projection scope.",
                    ][index]
                        .to_owned(),
                );
                metadata.fields.insert(
                    "labels".to_owned(),
                    [
                        json!(["legal", "beta"]),
                        json!(["copy", "support"]),
                        json!(["security", "reviewed"]),
                        json!(["planning"]),
                    ][index]
                        .clone(),
                );
                metadata.fields.insert(
                    "due_at".to_owned(),
                    json!(["May 08", "May 10", "May 01", "May 12"][index]),
                );
                if index == 0 {
                    metadata
                        .fields
                        .insert("discussion_visibility".to_owned(), json!("locked"));
                    metadata.fields.insert("locked_reason".to_owned(), json!("You can see that a restricted discussion is linked, but not its name or members."));
                }
            }
            let event = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    initial_placement: None,
                    object: strand,
                },
            )?;
            let id = StrandId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            builder.author::<event_spec::StrandMove>(
                &realm,
                StrandMovePayload::new(
                    spaces[board].clone(),
                    id.clone(),
                    spaces[list].clone(),
                    rank,
                )
                .with_expected_absence(),
            )?;
        }
        // Navigation tests need actual standalone Chats, separately from Cards'
        // embedded discussion tracks. All rows still come from native admission.
        for (index, key, title) in [
            (0, "chat_general", "Team discussion"),
            (1, "chat_operations", "Operations"),
            (2, "chat_planning", "Planning"),
        ] {
            let mut strand = Strand::new_create(realm.clone(), title, builder.actor.clone());
            strand.chat_rank = Some(["H", "O", "U"][index].into());
            strand.created_at = Some(at(builder.events.len() + 10));
            strand.tracks = serde_json::from_value(
                json!({"discussion":{"primary":true,"profile":"discussion"}}),
            )?;
            let event = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    initial_placement: None,
                    object: strand,
                },
            )?;
            let id = StrandId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            if index == 0 {
                let prior = builder
                    .events
                    .iter()
                    .rev()
                    .find(|e| e.event.kind == EventKind::RealmSettingsUpdate)
                    .ok_or_else(|| anyhow::anyhow!("missing Realm settings"))?;
                let mut body = prior
                    .event
                    .typed_payload::<event_spec::RealmSettingsUpdate>()?;
                body.expected_commit_id = Some(prior.commit.commit_id.clone());
                body.settings.default_strand_id = Some(id);
                builder.author::<event_spec::RealmSettingsUpdate>(&realm, body)?;
            }
        }
    }
    let agent = builder
        .managed_agent
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("managed Agent source missing"))?
        .clone();
    let controller_join = builder
        .events
        .iter()
        .find(|full| full.event.kind == EventKind::MemberState)
        .ok_or_else(|| anyhow::anyhow!("creator membership missing"))?
        .event
        .event_id
        .clone();
    let mut agent_join =
        arkret_models_kernel::governance::membership_invite::MembershipPayload::join(
            realm.clone(),
            ActorId::account(agent.account_id.clone()),
            "Controller joins its provisioned Assistant",
        );
    agent_join.agent_controller_binding = Some(arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding {
        controller_account_id: builder.identity.account_id.clone(), controller_membership_generation_ref: controller_join,
        controller_terminal_event_ref: None,
    });
    let joined = TypedEventDraft::<event_spec::MemberState>::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        builder.actor.clone(),
        agent_join,
    )?
    .author_with_digest_suite(at(builder.events.len() + 10), DigestSuite::Sha256)?;
    builder.append(joined)?;
    if input.encrypted {
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
        let seed: [u8; 32] = base64url_decode(&input.seed_b64url)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("MLS signer seed must contain 32 bytes"))?;
        let device: DeviceId = input.device_id.parse()?;
        let identity = ArkretMlsIdentity::new_human_device(
            builder.actor.clone(),
            device.clone(),
            ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(&seed)),
        )?;
        let mut group = identity
            .with_endpoint_auth_bundle(builder.identity.endpoint_auth_bundle.clone())?
            .create_group_with_governance_binding(&scope, &binding)?;
        group.install_local_creator_binding(
            builder.actor.clone(),
            Some(builder.source_authorization.event.event_id.clone()),
        )?;
        let leaves = group.verified_leaf_bindings()?;
        ensure!(
            leaves.len() == 1 && leaves[0].leaf_index == 0 && leaves[0].actor_id == builder.actor,
            "MLS fixture must have one actual creator leaf"
        );
        let (info, tree) = group.public_group_state_bytes()?;
        let mut save_blob = |bytes: Vec<u8>| -> Result<BlobRef> {
            let reference = BlobRef::from_bytes(&bytes);
            builder.public_blobs.insert(
                reference.to_string(),
                Base64UrlString::new(base64url_encode(bytes)).map_err(anyhow::Error::msg)?,
            );
            Ok(reference)
        };
        let info_ref = save_blob(info)?;
        let tree_ref = save_blob(tree)?;
        let created_at = at(builder.events.len() + 10);
        let payload = MlsGenesisPayload {
            cipher_suite: NonEmptyString::new("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
                .map_err(anyhow::Error::msg)?,
            group_info_ref: info_ref,
            ratchet_tree_ref: tree_ref,
            creator_leaf_authority: MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: leaves[0].signature_key.clone(),
                endpoint: EndpointId::Device { device_id: device },
                authorization_event_ref: builder.source_authorization.event.event_id.clone(),
            },
            governance_binding: binding,
        };
        let event =
            TypedEventDraft::<event_spec::MlsGenesis>::new(scope, builder.actor.clone(), payload)?
                .author_with_digest_suite(created_at, DigestSuite::Sha256)?;
        builder.append(event)?;
    }
    if input.demo_notification {
        let strand_id = match builder.ids.get("review") {
            Some(id) => StrandId::new(id.clone())?,
            None => {
                let mut strand = Strand::new_create(
                    realm.clone(),
                    "Notification discussion",
                    builder.actor.clone(),
                );
                strand.created_at = Some(at(builder.events.len() + 10));
                strand.state = Some(ObjectState::Active);
                strand.tracks = serde_json::from_value(json!({"discussion":{}}))?;
                let source = builder.author::<event_spec::StrandCreate>(
                    &realm,
                    StrandCreatePayload {
                        initial_placement: None,
                        object: strand,
                    },
                )?;
                StrandId::from_event_id(&source.event_id)
            }
        };
        let message = builder.author::<event_spec::MessageCreate>(
            &realm,
            MessageCreatePayload::with_content(
                strand_id,
                "discussion",
                ContentBlock::text(DEMO_NOTIFICATION_BODY),
            ),
        )?;
        if input.demo_event_redaction {
            builder.author::<event_spec::Redaction>(
                &realm,
                arkret_models_collaboration::events_payloads::redaction::CrossObjectRedactionPayload {
                    target_ref: message.event_id.to_string().parse()?, reason: None,
                    preserve: Some(vec!["kind".into(), "actor_id".into(), "created_at".into()]),
                },
            )?;
            let payload = message.typed_payload::<event_spec::MessageCreate>()?;
            // This new source proves the consumer installed the newer cut and
            // stayed authorized, rather than hiding everything after an error.
            builder.author::<event_spec::MessageCreate>(
                &realm,
                MessageCreatePayload::with_content(
                    payload.strand_id,
                    "discussion",
                    ContentBlock::text("Independent current control needle"),
                ),
            )?;
        }
        if let Some(policy) = input.demo_search_policy.as_ref() {
            policy.validate()?;
            ensure!(
                policy.realm_id.as_ref() == Some(&realm) && policy.created_by == builder.actor,
                "search Policy differs from its accepted Realm/creator"
            );
            builder.author::<event_spec::PolicySet>(
                &realm,
                arkret_sdk::PolicySetStatePayload {
                    recovery_policy_certificate: None,
                    policy_id: policy.id.clone(),
                    expected_commit_id: None,
                    value: arkret_sdk::PolicySetValue::Governance(Box::new(policy.clone())),
                },
            )?;
            let mut strand =
                Strand::new_create(realm.clone(), "Policy control", builder.actor.clone());
            strand.created_at = Some(at(builder.events.len() + 10));
            strand.state = Some(ObjectState::Active);
            strand.tracks = serde_json::from_value(json!({"discussion":{}}))?;
            let source = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    initial_placement: None,
                    object: strand,
                },
            )?;
            builder.author::<event_spec::MessageCreate>(
                &realm,
                MessageCreatePayload::with_content(
                    StrandId::from_event_id(&source.event_id),
                    "discussion",
                    ContentBlock::text("Independent policy control needle"),
                ),
            )?;
        }
    }
    if let Some(recipient) = builder.invite_recipient.as_deref() {
        let account = recipient.identity.account_id.clone();
        let actor = recipient.actor.clone();
        let digest = Hash::new(canonical::sha256_digest(&canonical::canonical_json_bytes(
            &serde_json::to_value(arkret_models_kernel::governance::invite_addressing::IntroductionEvidence::ExplicitAddress)?,
        )?))?;
        builder.author::<event_spec::MemberState>(
            &realm,
            arkret_models_kernel::governance::membership_invite::MembershipPayload::transition(
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Leave,
                actor,
                "Directed Invite recipient is not a member",
            )
            .with_realm_id(realm.clone()),
        )?;
        let create = builder.author::<event_spec::InviteCreate>(
            &realm,
            arkret_models_kernel::governance::membership_invite::InviteCreatePayload::new(
                account,
                digest,
                "2099-09-27T00:00:00.000Z".parse::<arkret_canonical::Timestamp>()?,
            ),
        )?;
        builder.ids.insert(
            "invite".to_owned(),
            InviteId::from_event_id(&create.event_id).to_string(),
        );
    }
    let fixture = builder.finish()?;
    super::validate_mock_response(json!({
        "schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
        "value": fixture.source_create,
    }))?;
    serde_json::to_value(fixture).map_err(Into::into)
}

fn validate_fixture(fixture: &Fixture) -> Result<Fixture> {
    super::validate_mock_response(json!({
        "schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
        "value": fixture.source_create,
    }))?;

    let mut expected_blobs = BTreeSet::new();
    for full in &fixture.committed_events {
        if full.event.kind == EventKind::MlsGenesis {
            let payload: MlsGenesisPayload =
                serde_json::from_value(serde_json::to_value(&full.event.payload)?)?;
            expected_blobs.insert(payload.group_info_ref.to_string());
            expected_blobs.insert(payload.ratchet_tree_ref.to_string());
        }
    }
    ensure!(
        fixture.public_blobs.keys().eq(expected_blobs.iter()),
        "fixture public material is missing or unreferenced"
    );
    let device_id = fixture.source_authorization.event.payload["device_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("fixture source Device authorization is absent"))?
        .to_owned();
    let configuration = BuildInput {
        salt: 9,
        title: String::new(),
        seed_b64url: if fixture.invite_recipient.is_some() {
            base64url_encode([2; 32])
        } else {
            default_seed()
        },
        device_id,
        board: false,
        empty_board: true,
        encrypted: false,
        demo_notification: false,
        demo_event_redaction: false,
        demo_search_policy: None,
        directed_invite: fixture.invite_recipient.is_some(),
        plaintext_visible_services: None,
    };
    let mut builder = Builder::new(&configuration)?;
    builder.public_blobs = fixture.public_blobs.clone();
    ensure!(
        serde_json::to_value(&fixture.identity)? == serde_json::to_value(&builder.identity)?,
        "fixture principal inception or Account binding changed"
    );
    ensure!(
        fixture.source_create == builder.source_create,
        "fixture source Realm creation changed"
    );
    ensure!(
        fixture.source_authorization == builder.source_authorization,
        "fixture source authorization changed"
    );
    for full in &fixture.committed_events {
        builder.append_signed(full.event.clone())?;
        ensure!(
            builder.events.last().unwrap() == full,
            "fixture original Commit changed"
        );
    }
    builder.ids = fixture.ids.clone();
    let verified = builder.finish()?;
    ensure!(
        serde_json::to_value(fixture)? == serde_json::to_value(&verified)?,
        "fixture snapshot, historical facts, or current cut changed"
    );
    Ok(verified)
}

pub(super) fn verify(input: Value) -> Result<Value> {
    let fixture: Fixture = serde_json::from_value(input)?;
    validate_fixture(&fixture)?;
    Ok(json!({ "verified": true }))
}

fn require_fixture_readable(fixture: &Fixture) -> Result<()> {
    if let Some(recipient) = &fixture.invite_recipient {
        let member = CurrentSelector::MemberState {
            actor_id: ActorId::account(recipient.identity.account_id.clone()),
        };
        ensure!(fixture.snapshot.current_state_entries.iter().any(|row| matches!(row,
            CurrentState::Value { selector, value, .. }
                if selector == &member && value.get("membership").and_then(Value::as_str) == Some("join"))),
            "directed Invite fixture is not ordinarily readable before accepted join");
    }
    Ok(())
}

pub(super) fn authority_bundle(input: Value) -> Result<Value> {
    authority_bundle_with_nonce(
        input,
        Base64UrlString::new(base64url_encode([1; 32])).map_err(anyhow::Error::msg)?,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityBundleInput {
    fixture: Fixture,
    request: arkret_wire::RealmAuthorityBundleRequestBody,
}

pub(super) fn authority_bundle_for_request(input: Value) -> Result<Value> {
    let input: AuthorityBundleInput = serde_json::from_value(input)?;
    input.request.validate()?;
    ensure!(
        input.fixture.snapshot.realm_id.clone() == input.request.realm_id,
        "authority bundle Realm mismatch"
    );
    ensure!(
        input
            .fixture
            .committed_events
            .first()
            .ok_or_else(|| anyhow::anyhow!("fixture has no genesis"))?
            .event
            .typed_payload::<event_spec::RealmCreate>()?
            .object
            .purpose
            != arkret_sdk::RealmPurpose::PrincipalControl,
        "fixture does not prove public PCR disclosure eligibility"
    );
    authority_bundle_with_nonce(serde_json::to_value(input.fixture)?, input.request.nonce)
}

fn authority_bundle_with_nonce(input: Value, nonce: Base64UrlString) -> Result<Value> {
    let fixture: Fixture = serde_json::from_value(input)?;
    let fixture = validate_fixture(&fixture)?;
    let authority = mock_service_authority()?;
    let genesis = fixture
        .committed_events
        .first()
        .ok_or_else(|| anyhow::anyhow!("authority fixture has no accepted Genesis"))?;
    let head = fixture
        .snapshot
        .visible_stream_heads
        .first()
        .ok_or_else(|| anyhow::anyhow!("authority fixture has no accepted Head"))?
        .clone();
    let issued_at = arkret_canonical::Timestamp::now();
    let mut assertion = arkret_wire::RealmAuthorityCurrentAssertion {
        realm_id: fixture.snapshot.realm_id.clone(),
        current_generation: 0,
        current_service_id: authority.service_id.clone(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce,
        expires_at: issued_at + jiff::SignedDuration::from_secs(60),
        // Replaced below after freezing all assertion fields.
        signature: genesis.commit.signature.clone(),
    };
    assertion.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned(&assertion, &["signature"])?,
        arkret_wire::DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        authority.verification_method.clone(),
        issued_at,
        &authority.signing_key,
    )?;
    let bundle = arkret_wire::RealmAuthorityBundle {
        genesis_event: genesis.event.clone(),
        genesis_commit: genesis.commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: authority.resolution.clone(),
        current_assertion: assertion,
    };
    bundle.validate_shape()?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &bundle.current_assertion.signature,
        &unsigned(&bundle.current_assertion, &["signature"])?,
        arkret_wire::DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: authority.signing_key.verifying_key().to_bytes().to_vec(),
        },
    )?;
    serde_json::to_value(bundle).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamsInput {
    fixture: Fixture,
    limit: u16,
}

pub(super) fn streams(input: Value) -> Result<Value> {
    use arkret_test_kit::commit_log::AuthorityCommitStore as _;
    let input: StreamsInput = serde_json::from_value(input)?;
    ensure!(
        (1..=500).contains(&input.limit),
        "invalid stream enumeration limit"
    );
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
    for full in &fixture.committed_events {
        store.append(&full.event, full.commit.clone())?;
    }
    let mut rows = Vec::new();
    for head in &fixture.snapshot.visible_stream_heads {
        let scan = store.scan(&StreamScanRequestBody {
            stream_ref: head.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(None),
            limit: 1,
        })?;
        let row = arkret_wire::RealmStreamView {
            stream_kind: match &head.stream_ref {
                arkret_wire::StreamRef::Realm { .. } => arkret_wire::RealmStreamKind::Realm,
                arkret_wire::StreamRef::RealmControl { .. } => {
                    arkret_wire::RealmStreamKind::RealmControl
                }
                _ => anyhow::bail!("fixture encountered unregistered stream"),
            },
            head_commit_ref: head.commit_id.clone(),
            next_position: head
                .stream_position
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("fixture stream position exhausted"))?,
            readable_floor: scan.readable_floor,
        };
        rows.push((
            arkret_sdk::canonical::canonical_json_bytes(&head.stream_ref)?,
            row,
        ));
    }
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    ensure!(
        rows.len() <= usize::from(input.limit),
        "fixture requires paginated stream enumeration"
    );
    let page = arkret_wire::RealmStreamPage {
        streams: rows.into_iter().map(|(_, row)| row).collect(),
        next_cursor: None,
        has_more: false,
    };
    page.validate(&fixture.snapshot.realm_id)?;
    serde_json::to_value(page).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanInput {
    fixture: Fixture,
    request: StreamScanRequestBody,
}

pub(super) fn scan(input: Value) -> Result<Value> {
    let input: ScanInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let request = input.request;
    request.validate()?;
    ensure!(
        request.stream_ref.realm_id() == Some(&fixture.snapshot.realm_id),
        "scan fixture Realm mismatch"
    );
    use arkret_test_kit::commit_log::AuthorityCommitStore as _;
    let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
    for row in fixture.committed_events {
        store.append(&row.event, row.commit)?;
    }
    let outcome = store.scan(&request)?;
    outcome.validate_for_request(&request)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerInput {
    fixture: Fixture,
    request: arkret_models_identity::signer_key_operations::SignerKeysQueryRequestBody,
}

pub(super) fn signer_keys(input: Value) -> Result<Value> {
    use arkret_models_identity::signer_key_operations::*;
    let mut input: SignerInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    let realm_readable = require_fixture_readable(&fixture).is_ok();
    input.request.recipient_account_id = Some(
        fixture
            .invite_recipient
            .as_ref()
            .map_or(&fixture.identity.account_id, |source| {
                &source.identity.account_id
            })
            .clone(),
    );
    input.request.validate()?;
    ensure!(
        input.request.stream_ref.realm_id() == Some(&fixture.snapshot.realm_id),
        "signer query fixture Realm mismatch"
    );
    ensure!(
        input.request.recipient_account_id.as_ref()
            == Some(
                fixture
                    .invite_recipient
                    .as_ref()
                    .map_or(&fixture.identity.account_id, |source| &source
                        .identity
                        .account_id)
            ),
        "signer query fixture recipient Account mismatch"
    );
    let mut results = Vec::new();
    for selector in &input.request.queries {
        let fact = input
            .fixture
            .signer_facts
            .iter()
            .find(|fact| match selector {
                SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        HistoricalSignerKeyQuerySender::AccountDevice {
                            actor,
                            device_id,
                            verification_method,
                            committed_event_ref,
                        },
                } => {
                    fact.actor == *actor
                        && fact.device_id == *device_id
                        && fact.verification_method == *verification_method
                        && fact.event_id == committed_event_ref.event_id
                        && fixture.committed_events.iter().any(|full| {
                            let own_decline = full.event.kind == EventKind::InviteCancel
                                && fixture.invite_recipient.as_ref().is_some_and(|recipient| {
                                    full.event.actor_id
                                        == ActorId::account(recipient.identity.account_id.clone())
                                        && &full.event.actor_id == actor
                                });
                            (realm_readable || own_decline)
                                && full.commit.commit_id == committed_event_ref.commit_id
                                && full.commit.stream_position
                                    == committed_event_ref.stream_position
                                && full.commit.stream_ref == input.request.stream_ref
                                && full.event.event_id == committed_event_ref.event_id
                                && full.commit.event_ref == full.event.event_id
                        })
                }
                _ => false,
            });
        ensure!(
            realm_readable || fact.is_some(),
            "signer query is outside the submitted Invite decline receipt"
        );
        results.push(match fact {
            Some(fact) => SignerKeyResolution::HistoricalResolved {
                endpoint_bundle_ref: fact.endpoint_bundle_ref.clone(),
                selector: selector.clone(),
                key: fact.key.clone(),
                accepted_at: fact.accepted_at,
            },
            None => SignerKeyResolution::Unavailable {
                selector: selector.clone(),
            },
        });
    }
    let required = results
        .iter()
        .filter_map(SignerKeyResolution::endpoint_bundle_ref)
        .filter(|id| !input.request.known_endpoint_bundle_refs.contains(id))
        .collect::<std::collections::BTreeSet<_>>();
    let endpoint_auth_bundles = required
        .into_iter()
        .map(|id| {
            std::iter::once(&fixture.identity)
                .chain(fixture.invite_recipient.iter().map(|p| &p.identity))
                .map(|i| &i.endpoint_auth_bundle)
                .find(|e| &e.endpoint_bundle_ref == id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("fixture endpoint authorization missing"))
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = SignerKeyQueryResponseBody {
        endpoint_auth_bundles,
        recipient_actor_id: input.request.recipient_actor_id.clone(),
        request_id: input.request.request_id.clone(),
        stream_ref: input.request.stream_ref.clone(),
        recipient_account_id: input.request.recipient_account_id.clone(),
        resolutions: results,
    };
    outcome.validate_for_request(&input.request)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactCurrentInput {
    fixture: Fixture,
    request: arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrandWatchCurrentInput {
    fixture: Fixture,
    request: StrandWatchTarget,
}

pub(super) fn strand_watch_current(input: Value) -> Result<Value> {
    let input: StrandWatchCurrentInput = serde_json::from_value(input)?;
    input.request.watcher_actor_id.validate()?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let account = fixture
        .invite_recipient
        .as_ref()
        .map_or(&fixture.identity.account_id, |recipient| {
            &recipient.identity.account_id
        });
    ensure!(
        input.request.realm_id == fixture.snapshot.realm_id.clone()
            && input.request.watcher_actor_id == ActorId::account(account.clone()),
        "watch-current request does not name its complete authenticated Account and Realm"
    );
    ensure!(
        fixture
            .snapshot
            .current_state_entries
            .iter()
            .any(|row| matches!(row,
        CurrentState::Value { selector: CurrentSelector::Strand { strand_id }, value, .. }
            if strand_id == &input.request.strand_id
                && value.get("state").and_then(Value::as_str) == Some("active")
                && value.get("scope_circle_id").is_none_or(Value::is_null))),
        "watch-current requires an active Realm-default Strand"
    );
    let selector = StrandWatchCurrentSelector {
        kind: StrandWatchSelectorKind::StrandWatch,
        strand_id: input.request.strand_id.clone(),
        watcher_actor_id: input.request.watcher_actor_id.clone(),
    };
    let stream = StreamRef::Realm {
        realm_id: input.request.realm_id.clone(),
    };
    let head = fixture
        .snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| anyhow::anyhow!("watch-current requires its complete Realm stream head"))?
        .clone();
    let current = fixture
        .snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector:
                    CurrentSelector::StrandWatch {
                        strand_id,
                        watcher_actor_id,
                    },
                revision,
                value,
            } if strand_id == &input.request.strand_id
                && watcher_actor_id == &input.request.watcher_actor_id =>
            {
                Some((revision, value))
            }
            _ => None,
        });
    let outcome = match current {
        Some((revision, value)) => StrandWatchObservation::Current {
            realm_id: input.request.realm_id.clone(),
            governance_generation: fixture.snapshot.governance_generation,
            stream_head: head,
            current_state: CurrentStrandWatch {
                selector,
                revision: revision.clone(),
                value: serde_json::from_value(value.clone())?,
            },
        },
        None => {
            // The entire signed accepted history has been replayed above;
            // absence in an arbitrary snapshot alone cannot prove this branch.
            ensure!(
                !fixture.committed_events.iter().any(|full| full.event.kind
                    == EventKind::StrandWatchSet
                    && full.event.payload.get("strand_id")
                        == Some(&json!(input.request.strand_id))
                    && full.event.actor_id == input.request.watcher_actor_id),
                "accepted watch history cannot become never_written"
            );
            StrandWatchObservation::NeverWritten {
                realm_id: input.request.realm_id.clone(),
                governance_generation: fixture.snapshot.governance_generation,
                stream_head: head,
                selector,
            }
        }
    };
    outcome
        .validate_for_request(&input.request)
        .map_err(anyhow::Error::msg)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

pub(super) fn exact_current(input: Value) -> Result<Value> {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadResponseBody, ExactCurrentStateSelector,
        NeverWrittenExactCurrentSelector,
    };
    let input: ExactCurrentInput = serde_json::from_value(input)?;
    input.request.validate()?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    ensure!(
        input.request.stream_ref.realm_id() == Some(&fixture.snapshot.realm_id),
        "exact current request belongs to another Realm"
    );
    if let ExactCurrentStateSelector::StrandWatch(selector) = &input.request.selector {
        use arkret_models_applet::exact_current_state::ExactCurrentState;
        let observation: StrandWatchObservation =
            serde_json::from_value(strand_watch_current(json!({
                "fixture": input.fixture,
                "request": StrandWatchTarget {
                    realm_id: input.request.stream_ref.require_realm_id()?.clone(),
                    strand_id: selector.strand_id.clone(),
                    watcher_actor_id: selector.watcher_actor_id.clone(),
                },
            }))?)?;
        let response = match observation {
            StrandWatchObservation::Current {
                governance_generation,
                stream_head,
                current_state,
                ..
            } => ExactCurrentStateReadResponseBody::Present {
                governance_generation,
                effective_stream_head: stream_head,
                attribution: None,
                carrier_event_ref: None,
                current_state: ExactCurrentState::StrandWatch(current_state),
            },
            StrandWatchObservation::NeverWritten {
                governance_generation,
                stream_head,
                selector,
                ..
            } => ExactCurrentStateReadResponseBody::NeverWritten {
                governance_generation,
                effective_stream_head: stream_head,
                selector: NeverWrittenExactCurrentSelector::StrandWatch(selector),
            },
        };
        response.validate_for_request(&input.request, fixture.snapshot.governance_generation)?;
        return Ok(serde_json::to_value(response)?);
    }
    let ExactCurrentStateSelector::AgentInteraction(selector) = &input.request.selector else {
        bail!("restricted fixture only reads its managed Agent interaction selector");
    };
    ensure!(
        selector.agent_account_id == fixture.managed_agent.account_id,
        "exact current request belongs to another Agent Account"
    );
    ensure!(
        !fixture
            .committed_events
            .iter()
            .any(|full| full.event.kind == EventKind::AgentInteractionSet),
        "fixture has an Agent interaction write; never_written is forbidden"
    );
    let stream = input.request.stream_ref.clone();

    let head = fixture
        .snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| anyhow::anyhow!("fixture lacks the complete Realm stream head"))?
        .clone();
    let outcome = ExactCurrentStateReadResponseBody::NeverWritten {
        governance_generation: fixture.snapshot.governance_generation,
        effective_stream_head: head,
        selector: NeverWrittenExactCurrentSelector::AgentInteraction(selector.clone()),
    };
    outcome.validate_for_request(&input.request, fixture.snapshot.governance_generation)?;
    // This read consumes the same immutable, fully verified cut. It cannot
    // manufacture a mode value, append Events, or advance a snapshot/current.
    ensure!(
        fixture.snapshot.snapshot_id == input.fixture.snapshot.snapshot_id,
        "exact current read changed the verified snapshot"
    );
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitInput {
    #[serde(default)]
    agent_previous: Option<StreamCommit>,
    fixture: Option<Fixture>,
    request: arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody,
    idempotency_key: Option<UuidV7>,
    #[serde(default = "default_seed")]
    seed_b64url: String,
    #[serde(default = "default_device")]
    device_id: String,
}

pub(super) fn submit(input: Value) -> Result<Value> {
    use arkret_models_kernel::authority_commit::*;
    let input: SubmitInput = serde_json::from_value(input)?;
    let request = input.request.into_submission(input.idempotency_key)?;
    let configuration = BuildInput {
        salt: 9,
        title: String::new(),
        seed_b64url: input.seed_b64url,
        device_id: input.device_id,
        board: false,
        empty_board: true,
        encrypted: false,
        demo_notification: false,
        demo_event_redaction: false,
        demo_search_policy: None,
        directed_invite: false,
        plaintext_visible_services: None,
    };
    let mut builder = Builder::new(&configuration)?;
    if let Some(previous) = input.agent_previous {
        let SelfAuthoritySubmitRequestBody::Event(submission) = request else {
            bail!("Agent lifecycle requires one signed Event");
        };
        let event = submission.event;
        let agent = builder
            .managed_agent
            .as_ref()
            .expect("managed Agent fixture");
        ensure!(
            matches!(
                event.kind,
                EventKind::AgentPause | EventKind::AgentResume | EventKind::AgentDeactivate
            ) && event.actor_id == ActorId::account(agent.account_id.clone())
                && event.require_realm_id().unwrap() == agent.principal_control_realm_id
                && previous.stream_ref == event.stream_ref()?
                && event.authorization_ref.as_deref()
                    == Some(agent.principal_control_realm_id.event_id().as_str()),
            "Agent lifecycle fixture scope or delegation mismatch"
        );
        let full = builder.source_commit(
            event,
            previous.stream_position + 1,
            Some(previous.commit_id),
            agent.genesis.event.event_id.clone(),
        )?;
        return Ok(json!({"status":"committed","commit":full.commit}));
    }
    if let Some(fixture) = input.fixture {
        let fixture = validate_fixture(&fixture)?;
        if let Some(recipient) = &fixture.invite_recipient {
            ensure!(
                recipient.identity.account_id == builder.identity.account_id,
                "submit directed Invite recipient Account mismatch"
            );
            let inviter = BuildInput {
                salt: 10,
                title: String::new(),
                seed_b64url: base64url_encode([2; 32]),
                device_id: "ak:device:01964137-0000-7000-8000-0000000000b1".to_owned(),
                board: false,
                empty_board: true,
                encrypted: false,
                demo_notification: false,
                demo_event_redaction: false,
                demo_search_policy: None,
                directed_invite: true,
                plaintext_visible_services: None,
            };
            builder = Builder::new(&inviter)?;
        }
        builder.public_blobs = fixture.public_blobs.clone();
        ensure!(
            fixture.identity.account_id == builder.identity.account_id,
            "submit fixture Account mismatch"
        );
        for full in fixture.committed_events {
            builder.append_signed(full.event)?;
            ensure!(
                builder.events.last().unwrap().commit == full.commit,
                "fixture original Commit changed"
            );
        }
        builder.ids = fixture.ids;
    }
    let submissions = match &request {
        SelfAuthoritySubmitRequestBody::Event(submission) => vec![submission.clone()],
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => unit.events.clone(),
        _ => bail!("fixture does not implement this registered atomic unit"),
    };
    let mut commits = Vec::new();
    let mut duplicate = true;
    for submission in submissions {
        if let Some(full) = builder
            .events
            .iter()
            .find(|full| full.event.event_id == submission.event.event_id)
        {
            ensure!(
                full.event == submission.event,
                "fixture Event replay changes signed bytes"
            );
            commits.push(full.commit.clone());
            continue;
        }
        duplicate = false;
        if let Err(error) = builder.append_signed(submission.event) {
            if error.is::<FixtureWatchConflict>() {
                let problem = Problem::from_code("failed_precondition", error.to_string());
                return Ok(json!({ "fixture": builder.finish()?, "problem": problem }));
            }
            return Err(error);
        }
        commits.push(builder.events.last().unwrap().commit.clone());
    }
    let outcome = match &request {
        SelfAuthoritySubmitRequestBody::Event(_) => {
            SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Accepted {
                status: if duplicate {
                    AuthorityCommitStatus::Duplicate
                } else {
                    AuthorityCommitStatus::Committed
                },
                commit: commits.remove(0),
            })
        }
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(_) => {
            SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                OrdinaryRealmBootstrapAcceptanceOutcome {
                    unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
                    status: if duplicate {
                        AggregateAcceptanceStatus::Duplicate
                    } else {
                        AggregateAcceptanceStatus::Committed
                    },
                    commits,
                },
            )
        }
        _ => unreachable!(),
    };
    outcome.validate_for_request(&request)?;
    Ok(json!({ "fixture": builder.finish()?, "outcome": outcome }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentPrincipalInput {
    fixture: Fixture,
}

pub(super) fn current_principal(input: Value) -> Result<Value> {
    let input: CurrentPrincipalInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    let account = fixture.identity.account_id.clone();
    let outcome = CurrentPrincipalResponseBody {
        principal_control_realm_id: fixture.identity.principal_control_realm_id,
        resolution_projection: fixture.identity.resolution,
    };
    outcome.validate_for_request(&account)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

/// Produce a new target's signed request for the browser contract probe.
/// Actual issuance, consent and code replay are checked by the native gate.
pub(super) fn verify_agent_provision(input: Value) -> Result<Value> {
    let request: AgentProvisionRequestBody = serde_json::from_value(input)?;
    let fixture = Builder::new(&serde_json::from_value(
        json!({"salt":9,"title":"Arkret Demo Realm"}),
    )?)?;
    let principal_control_realm_id = request.principal_control_realm_id();
    fixture.verify_provision(request, &[1; 32], &default_device())?;
    Ok(json!({
        "controller_account_id": fixture.identity.account_id,
        "principal_control_realm_id": principal_control_realm_id
    }))
}

pub(super) fn pairing_create(input: Value) -> Result<Value> {
    use arkret_sdk::{
        DevicePairingNonce, NonEmptyString, PairingProofContext, UnsignedDevicePairingTargetProof,
    };
    use ed25519_dalek::Signer as _;
    let account: arkret_sdk::AccountId = serde_json::from_value(input)?;
    let device: arkret_wire::DeviceId = "ak:device:01964137-0000-7000-8000-0000000000b2".parse()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x84; 32]);
    let public = key.verifying_key().to_bytes();
    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x85; 32]));
    let mut hpke = vec![0xec, 1];
    hpke.extend_from_slice(x.as_bytes());
    let nonce = DevicePairingNonce::new(arkret_sdk::base64url_encode([0x86; 32]))
        .map_err(anyhow::Error::msg)?;
    let mut raw_algorithms = vec![
        arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned(),
        arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned(),
    ];
    raw_algorithms.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    raw_algorithms.dedup();
    let algorithms = raw_algorithms
        .iter()
        .map(|alg| NonEmptyString::new(alg.clone()).map_err(anyhow::Error::msg))
        .collect::<Result<Vec<_>>>()?;
    let issued_at =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let unsigned = UnsignedDevicePairingTargetProof::new(
        account.clone(),
        device.clone(),
        arkret_sdk::DidKey::new(format!(
            "did:key:{}",
            arkret_sdk::ed25519_pubkey_to_did_key_multibase(&public)
        ))
        .map_err(anyhow::Error::msg)?,
        NonEmptyString::new(arkret_sdk::canonical::encode_multibase_base58btc(hpke))
            .map_err(anyhow::Error::msg)?,
        algorithms,
        PairingProofContext {
            gate_audience_uri: "https://local.host".to_owned(),
            client_nonce: nonce.clone(),
            issued_at,
        },
    )?;
    let signature = key.sign(&unsigned.signing_input()?);
    let proof = unsigned.attach_signature(arkret_sdk::Ed25519Signature::new(
        arkret_sdk::base64url_encode(signature.to_bytes()),
    )?);
    arkret_signatures::device_pairing::verify_device_pairing_target_proof(&proof)?;
    let signing_key_b64 = arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(public))
        .map_err(anyhow::Error::msg)?;
    let hpke_key_b64 = arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(x.as_bytes()))
        .map_err(anyhow::Error::msg)?;
    let candidate_pop = arkret_signatures::device_pairing::sign_device_pairing_candidate_pop(
        account,
        1,
        arkret_wire::EndpointSubject::HumanDevice {
            device_id: device.clone(),
            signing_key: signing_key_b64,
            hpke_key: hpke_key_b64,
            algorithms: raw_algorithms,
        },
        issued_at,
        &key,
    )?;
    Ok(serde_json::to_value(
        arkret_sdk::DevicePairingCreateRequestBody {
            target_proof: proof,
            candidate_pop,
            display_name: None,
            device_metadata: None,
        },
    )?)
}

/// Release probes reuse the same stable gateway route as registration.
pub(super) fn push_command(unregister: bool) -> Result<Value> {
    use arkret_push::models_push::{PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
    let config: BuildInput = serde_json::from_value(json!({"salt":9,"title":"Arkret Demo Realm"}))?;
    let owner = Builder::new(&config)?;
    let registration: PushRegisterDeviceIntent = serde_json::from_value(json!({
        "request_id":"ak:request:01964137-0000-7000-8000-000000000001",
        "push_gateway_url":"https://push.example",
        "push_key":"provider-token"
    }))?;
    let revoke: PushUnregisterDeviceIntent =
        serde_json::from_value(json!({"push_registration_handle":"push_e2e_registration_0001"}))?;
    let push_gateway_id = DidCoreId::new("ak:did_core:web:push.example".to_owned())?;
    let push_route = registration.push_route(&push_gateway_id)?;
    let account_id = owner.identity.account_id;
    let device_id = arkret_wire::DeviceId::new(config.device_id.clone())?;
    let route = if unregister {
        DevicePushRoutePayload::Revoked(DevicePushRouteRevokedPayload {
            account_id,
            device_id,
            push_route,
            expected_server_revision: 1,
            registration_intent_digest: revoke.registration_intent_digest()?,
            revoked: PushRouteRevokedMarker,
            updated_at: None,
        })
    } else {
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x89; 32]));
        DevicePushRoutePayload::Active(DevicePushRouteActivePayload {
            account_id,
            device_id,
            push_route,
            expected_server_revision: 0,
            registration_intent_digest: registration.registration_intent_digest()?,
            push_gateway_id,
            encryption_key: encode_multibase_base58btc(
                [vec![0xec, 1], public.as_bytes().to_vec()].concat(),
            ),
            capabilities: vec!["blind_wakeup".to_owned()],
            expires_at: None,
            updated_at: None,
        })
    };
    let timestamp = at(if unregister { 3 } else { 2 });
    let mut event = TypedEventDraft::<event_spec::DevicePushRoute>::new(
        ScopeRef::Realm {
            realm_id: owner.identity.principal_control_realm_id,
        },
        owner.actor,
        route,
    )?
    .author_with_digest_suite(timestamp, DigestSuite::Sha256)?;
    arkret_sdk::signatures::sign_event(
        &mut event,
        &owner.signer,
        arkret_sdk::signatures::SignEventOptions::new().with_created_at(timestamp),
    )?;
    if unregister {
        let body = revoke.with_event(event.into_event());
        body.validate()?;
        Ok(serde_json::to_value(body)?)
    } else {
        let body = registration.with_event(event.into_event());
        ensure!(
            body.expected_response_revision()? == 1,
            "registration revision"
        );
        Ok(serde_json::to_value(body)?)
    }
}

#[cfg(test)]
mod tests;
