use arkret_models_kernel::governance::membership_invite::{
    InviteAcceptPayload, InviteExpectedState,
};

use super::*;

fn watch_builder(fixture: &Fixture) -> Result<Builder> {
    let configuration: BuildInput = serde_json::from_value(json!({
        "salt": 9, "title": "", "device_id": default_device(),
    }))?;
    let mut builder = Builder::new(&configuration)?;
    for full in &fixture.committed_events {
        builder.append_signed(full.event.clone())?;
        assert_eq!(builder.events.last(), Some(full));
    }
    builder.ids = fixture.ids.clone();
    Ok(builder)
}

#[test]
fn watch_current_keeps_original_cas_null_and_exact_retry_without_new_commits() -> Result<()> {
    let initial: Fixture = serde_json::from_value(build(json!({
        "salt": 9, "title": "Watch Realm", "board": true,
    }))?)?;
    let request = StrandWatchTarget {
        realm_id: initial.snapshot.realm_id.clone(),
        strand_id: initial.ids["review"].parse()?,
        watcher_actor_id: ActorId::account(initial.identity.account_id.clone()),
    };
    let read = |fixture: &Fixture| -> Result<StrandWatchObservation> {
        Ok(serde_json::from_value(strand_watch_current(
            json!({"fixture":fixture,"request":request}),
        )?)?)
    };
    assert!(matches!(
        read(&initial)?,
        StrandWatchObservation::NeverWritten { .. }
    ));
    let mut builder = watch_builder(&initial)?;
    let first = builder.author::<event_spec::StrandWatchSet>(
        &request.realm_id,
        StrandWatchSetPayload::set(request.strand_id.clone(), StrandWatchLevel::All, Some(true)),
    )?;
    let first_fixture = builder.finish()?;
    validate_fixture(&first_fixture)?;
    let StrandWatchObservation::Current {
        current_state: result,
        ..
    } = read(&first_fixture)?
    else {
        bail!("accepted watch is not current");
    };
    assert_eq!(
        result.revision.commit_id,
        first_fixture
            .committed_events
            .last()
            .unwrap()
            .commit
            .commit_id
    );
    assert_eq!(
        result.value,
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: StrandWatchLevel::All,
            level_public: Some(true)
        })
    );
    let mut builder = watch_builder(&first_fixture)?;
    let before = serde_json::to_value((&builder.events, &builder.rows, &builder.facts))?;
    let conflict = builder.author::<event_spec::StrandWatchSet>(
        &request.realm_id,
        StrandWatchSetPayload::clear(request.strand_id.clone()),
    );
    assert!(conflict.unwrap_err().is::<FixtureWatchConflict>());
    assert_eq!(
        serde_json::to_value((&builder.events, &builder.rows, &builder.facts))?,
        before
    );
    builder.author::<event_spec::StrandWatchSet>(
        &request.realm_id,
        StrandWatchSetPayload::clear(request.strand_id.clone())
            .with_expected_commit_id(result.revision.commit_id.clone()),
    )?;
    let cleared = builder.finish()?;
    validate_fixture(&cleared)?;
    let StrandWatchObservation::Current {
        current_state: result,
        ..
    } = read(&cleared)?
    else {
        bail!("cleared watch became never_written");
    };
    assert_eq!(result.value, StrandWatchValue::Cleared(()));
    let mut builder = watch_builder(&cleared)?;
    let second = builder.author::<event_spec::StrandWatchSet>(
        &request.realm_id,
        StrandWatchSetPayload::set(request.strand_id.clone(), StrandWatchLevel::Muted, None)
            .with_expected_commit_id(result.revision.commit_id.clone()),
    )?;
    let finished = builder.finish()?;
    validate_fixture(&finished)?;
    let replay = submit(json!({"fixture":finished,"request":{"event":first}}))?;
    assert_eq!(replay["outcome"]["status"], "duplicate");
    assert_eq!(replay["fixture"], serde_json::to_value(&finished)?);
    let current = read(&finished)?;
    let StrandWatchObservation::Current {
        current_state: result,
        ..
    } = &current
    else {
        bail!("watch disappeared");
    };
    assert_eq!(
        result.value,
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: StrandWatchLevel::Muted,
            level_public: None
        })
    );
    assert_eq!(finished.committed_events.last().unwrap().event, second);
    let mut forged = finished.clone();
    let row = forged
        .snapshot
        .current_state_entries
        .iter_mut()
        .find(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: CurrentSelector::StrandWatch { .. },
                    ..
                }
            )
        })
        .unwrap();
    let CurrentState::Value { value, .. } = row;
    *value = json!({"level":"all"});
    assert!(validate_fixture(&forged).is_err());
    let mut foreign = request.clone();
    let mut other = initial.identity.account_id.clone();
    other.station_id = "ak:did_core:web:other.example".parse()?;
    foreign.watcher_actor_id = ActorId::account(other);
    assert!(strand_watch_current(json!({"fixture":finished,"request":foreign})).is_err());
    Ok(())
}

#[test]
fn discovery_uses_the_accepted_head_and_the_same_floor_as_scan() -> Result<()> {
    let fixture: Fixture = serde_json::from_value(build(json!({
        "salt": 9, "title": "Discovery Realm", "board": true,
    }))?)?;
    let page: arkret_wire::RealmStreamPage = serde_json::from_value(streams(json!({
        "fixture": fixture, "limit": 1,
    }))?)?;
    let realm = &fixture.snapshot.realm_id;
    page.validate(realm)?;
    assert_eq!(page.streams.len(), 1);
    let row = &page.streams[0];
    let head = &fixture.snapshot.visible_stream_heads[0];
    assert_eq!(row.stream_ref(realm), head.stream_ref);
    assert_eq!(row.head_commit_ref, head.commit_id);
    assert_eq!(row.next_position, head.stream_position + 1);
    let floor = row
        .readable_floor
        .as_ref()
        .expect("the fixture admits its readable prefix");
    assert_eq!(floor.oldest_position, 0);
    assert_eq!(
        floor.floor_commit_id,
        fixture.committed_events[0].commit.commit_id
    );
    assert_eq!(
        floor.floor_reason,
        arkret_wire::ReadableFloorReason::StreamStart
    );
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    Ok(())
}

#[test]
fn discovery_does_not_disclose_a_directed_realm_before_join() -> Result<()> {
    let fixture = build(json!({
        "salt": 10, "title": "Invited Realm", "directed_invite": true,
    }))?;
    assert!(streams(json!({ "fixture": fixture, "limit": 500 })).is_err());
    Ok(())
}

#[test]
fn message_fixture_delivers_exact_current_revision_carrier() -> Result<()> {
    let fixture: Fixture = serde_json::from_value(build(json!({
        "salt": 9, "title": "Demo Realm", "demo_notification": true,
    }))?)?;
    validate_fixture(&fixture)?;
    let original = fixture
        .committed_events
        .iter()
        .find(|full| full.event.kind == EventKind::MessageCreate)
        .expect("message original");
    let message_id = MessageId::from_event_id(&original.event.event_id);
    let current = fixture.snapshot.current_state_entries.iter().find(|row| matches!(row,
        CurrentState::Value { selector: CurrentSelector::MessageRevision { message_id: key }, .. } if key == &message_id
    )).expect("message current");
    let CurrentState::Value {
        revision, value, ..
    } = current;
    assert_eq!(revision.commit_id, original.commit.commit_id);
    assert_eq!(revision.stream_position, original.commit.stream_position);
    assert_eq!(value, &serde_json::to_value(&original.event.payload)?);
    Ok(())
}

fn invited_builder() -> Result<Builder> {
    let fixture: Fixture = serde_json::from_value(build(json!({
        "salt": 10, "title": "Invited Realm", "directed_invite": true,
    }))?)?;
    validate_fixture(&fixture)?;
    assert!(require_fixture_readable(&fixture).is_err());
    let configuration: BuildInput = serde_json::from_value(json!({
        "salt": 10, "title": "", "directed_invite": true,
        "seed_b64url": base64url_encode([2; 32]),
        "device_id": "ak:device:01964137-0000-7000-8000-0000000000b1",
    }))?;
    let mut builder = Builder::new(&configuration)?;
    for full in fixture.committed_events {
        builder.append_signed(full.event)?;
        assert_eq!(
            builder.events.last().map(|row| &row.commit),
            Some(&full.commit)
        );
    }
    builder.ids = fixture.ids;
    Ok(builder)
}

fn accept_event(
    builder: &Builder,
    invite: InviteId,
    previous: InviteExpectedState,
    ordinal: usize,
) -> Result<Event> {
    let recipient = builder
        .invite_recipient
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("recipient source missing"))?;
    let mut authored = TypedEventDraft::<event_spec::InviteAccept>::new(
        ScopeRef::Realm {
            realm_id: builder.events[0].event.require_realm_id().unwrap().clone(),
        },
        recipient.actor.clone(),
        InviteAcceptPayload::directed(invite, previous),
    )?
    .author_with_digest_suite(at(ordinal), DigestSuite::Sha256)?;
    arkret_sdk::signatures::sign_event(
        &mut authored,
        &recipient.signer,
        arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(ordinal)),
    )?;
    Ok(authored.into_event())
}

#[test]
fn directed_invite_accept_installs_one_atomic_cut_and_replays_exactly() -> Result<()> {
    let mut builder = invited_builder()?;
    let invite: InviteId = builder.ids["invite"].parse()?;
    let event = accept_event(&builder, invite.clone(), InviteExpectedState::Pending, 1000)?;
    let original_len = builder.events.len();
    builder.append_signed(event.clone())?;
    let accepted = builder
        .events
        .last()
        .ok_or_else(|| anyhow::anyhow!("accept missing"))?;
    let recipient = builder
        .invite_recipient
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("recipient missing"))?;
    let expected = [
        (
            CurrentSelector::InviteLifecycle { invite_id: invite },
            json!("accepted"),
        ),
        (
            CurrentSelector::MemberState {
                actor_id: recipient.actor.clone(),
            },
            json!({"membership":"join"}),
        ),
        (
            CurrentSelector::InviteLiveTarget {
                invitee_account_id: recipient.identity.account_id.clone(),
            },
            Value::Null,
        ),
    ];
    for (selector, expected_value) in expected {
        let row = builder
            .rows
            .iter()
            .find(|row| {
                matches!(row,
            CurrentState::Value { selector: actual, .. } if actual == &selector)
            })
            .ok_or_else(|| anyhow::anyhow!("atomic result missing"))?;
        let CurrentState::Value {
            revision, value, ..
        } = row;
        assert_eq!(revision.commit_id, accepted.commit.commit_id);
        assert_eq!(revision.stream_position, accepted.commit.stream_position);
        assert_eq!(value, &expected_value);
    }
    assert_eq!(builder.events.len(), original_len + 1);
    let fixture = builder.finish()?;
    require_fixture_readable(&fixture)?;
    validate_fixture(&fixture)?;
    let replay = submit(json!({"fixture":fixture,"request":{"event":event}}))?;
    assert_eq!(replay["outcome"]["status"], "duplicate");
    assert_eq!(replay["fixture"], serde_json::to_value(&fixture)?);
    Ok(())
}

#[test]
fn directed_invite_accept_rejects_missing_wrong_and_terminal_prestate_without_writes() -> Result<()>
{
    let mut builder = invited_builder()?;
    let invite: InviteId = builder.ids["invite"].parse()?;
    let missing = InviteId::from_event_id(&builder.source_create.event.event_id);
    let rows = builder.rows.clone();
    let events = builder.events.clone();
    let foreign_actor = TypedEventDraft::<event_spec::InviteAccept>::new(
        ScopeRef::Realm {
            realm_id: builder.events[0].event.require_realm_id().unwrap().clone(),
        },
        builder.actor.clone(),
        InviteAcceptPayload::directed(invite.clone(), InviteExpectedState::Pending),
    )?
    .author_with_digest_suite(at(1000), DigestSuite::Sha256)?;
    assert!(builder.append(foreign_actor).is_err());
    assert_eq!(builder.rows, rows);
    assert_eq!(builder.events, events);
    {
        let (id, previous) = (missing, InviteExpectedState::Pending);
        let rows = builder.rows.clone();
        let events = builder.events.clone();
        assert!(
            builder
                .append_signed(accept_event(&builder, id, previous, 1000)?)
                .is_err()
        );
        assert_eq!(builder.rows, rows);
        assert_eq!(builder.events, events);
    }
    builder.append_signed(accept_event(
        &builder,
        invite.clone(),
        InviteExpectedState::Pending,
        1000,
    )?)?;
    let rows = builder.rows.clone();
    let events = builder.events.clone();
    assert!(
        builder
            .append_signed(accept_event(
                &builder,
                invite,
                InviteExpectedState::Pending,
                1001
            )?)
            .is_err()
    );
    assert_eq!(builder.rows, rows);
    assert_eq!(builder.events, events);
    Ok(())
}
