//! Self watch writes use the Station's exact current value as their CAS preimage.

use arkret_sdk::{StrandWatchLevel, StrandWatchSetPayload, StrandWatchValue};

use crate::watch_observation::{StrandWatchObservation, StrandWatchTarget};

pub(crate) fn payload_from_current(
    request: &StrandWatchTarget,
    current: &StrandWatchObservation,
    level: Option<StrandWatchLevel>,
) -> anyhow::Result<StrandWatchSetPayload> {
    anyhow::ensure!(
        request.watcher_actor_id.as_account_id().is_some(),
        "self watch requires a complete Account Actor"
    );
    current
        .validate_for_request(request)
        .map_err(anyhow::Error::msg)?;
    let head = match current {
        StrandWatchObservation::NeverWritten { stream_head, .. }
        | StrandWatchObservation::Current { stream_head, .. } => stream_head,
    };
    anyhow::ensure!(
        matches!(&head.stream_ref,
        arkret_sdk::StreamRef::Realm { realm_id } if realm_id == &request.realm_id),
        "self watch requires a current Realm-stream cut"
    );
    let publication = match current {
        StrandWatchObservation::Current {
            current_state: result,
            ..
        } => match result.value {
            StrandWatchValue::Set(value) => value.level_public,
            StrandWatchValue::Cleared(()) => None,
        },
        StrandWatchObservation::NeverWritten { .. } => None,
    };
    let mut payload = match level {
        Some(level) => StrandWatchSetPayload::set(request.strand_id.clone(), level, publication),
        None => StrandWatchSetPayload::clear(request.strand_id.clone()),
    };
    // A cleared preference retains the revision of the clear.
    if let StrandWatchObservation::Current {
        current_state: result,
        ..
    } = current
    {
        payload = payload.with_expected_commit_id(result.revision.commit_id.clone());
    }
    Ok(payload)
}

pub(crate) fn current_level(current: &StrandWatchObservation) -> StrandWatchLevel {
    match current {
        StrandWatchObservation::Current {
            current_state: result,
            ..
        } => match result.value {
            StrandWatchValue::Set(value) => value.level,
            StrandWatchValue::Cleared(()) => StrandWatchLevel::MentionsOnly,
        },
        StrandWatchObservation::NeverWritten { .. } => StrandWatchLevel::MentionsOnly,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("watch current observation crossed its exact own Station cut")]
struct WatchCutChanging;

fn validate_own_observation(
    current: &StrandWatchObservation,
    before: &arkret_sdk::RealmStateSnapshot,
    after: &arkret_sdk::RealmStateSnapshot,
) -> anyhow::Result<()> {
    let (realm, generation, head) = match current {
        StrandWatchObservation::NeverWritten {
            realm_id,
            governance_generation,
            stream_head,
            ..
        }
        | StrandWatchObservation::Current {
            realm_id,
            governance_generation,
            stream_head,
            ..
        } => (realm_id, *governance_generation, stream_head),
    };
    let before_head = before
        .visible_stream_heads
        .iter()
        .find(|candidate| candidate.stream_ref == head.stream_ref)
        .ok_or_else(|| anyhow::anyhow!("watch current has no original Realm head"))?;
    let after_head = after
        .visible_stream_heads
        .iter()
        .find(|candidate| candidate.stream_ref == head.stream_ref)
        .ok_or_else(|| anyhow::anyhow!("watch current has no original Realm head"))?;
    anyhow::ensure!(
        &before.realm_id == realm
            && &after.realm_id == realm
            && before.governance_generation == after.governance_generation
            && generation == after.governance_generation,
        "watch current observation crossed a Realm or governance generation"
    );
    if before_head != after_head || head != after_head {
        return Err(WatchCutChanging.into());
    }
    if let StrandWatchObservation::Current {
        current_state: result,
        ..
    } = current
    {
        let original = serde_json::to_value(result)?;
        anyhow::ensure!(
            after
                .current_state_entries
                .iter()
                .any(|row| serde_json::to_value(row).ok().as_ref() == Some(&original)),
            "watch current differs from the original same-cut row"
        );
    }
    Ok(())
}

pub(crate) async fn read(
    http: &arkret_sdk::http_client::Client,
    request: &StrandWatchTarget,
) -> anyhow::Result<StrandWatchObservation> {
    // Only reobserve a changing read cut. No Event has been authored here;
    // submission refusal, unknown outcome and whole-value CAS are never retried.
    for attempt in 0..3 {
        match read_once(http, request).await {
            Err(error) if error.is::<WatchCutChanging>() && attempt < 2 => {
                crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(
                    100 * (attempt + 1),
                ))
                .await;
            }
            result => return result,
        }
    }
    unreachable!("the final read attempt always returns")
}

async fn read_once(
    http: &arkret_sdk::http_client::Client,
    request: &StrandWatchTarget,
) -> anyhow::Result<StrandWatchObservation> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    anyhow::ensure!(
        request.watcher_actor_id.as_account_id() == Some(client.session()?.account_id()),
        "watch cell is not the current complete account"
    );
    crate::event_submit::ensure_strand_watch_settled(client.session()?.account_id(), request)
        .await?;
    client.check_session()?;
    let before = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: request.realm_id.clone(),
        })
        .await?;
    garth::own_station_results::consume_bound_snapshot(&before, before.request())?;
    client.check_session()?;
    use arkret_models_collaboration::strand_watch_operations::{
        StrandWatchCurrentSelector, StrandWatchSelectorKind,
    };
    use arkret_sdk::exact_current_state::{
        ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector, NeverWrittenExactCurrentSelector,
    };
    let exact = ExactCurrentStateReadRequestBody {
        stream_ref: before.request().clone(),
        selector: ExactCurrentStateSelector::StrandWatch(StrandWatchCurrentSelector {
            kind: StrandWatchSelectorKind::StrandWatch,
            strand_id: request.strand_id.clone(),
            watcher_actor_id: request.watcher_actor_id.clone(),
        }),
    };
    let read = client
        .exact_current_state(&exact, before.value()?.governance_generation)
        .await?;
    let current = match read.into_value()? {
        ExactCurrentStateReadResponseBody::Present {
            carrier_event_ref: None,
            governance_generation,
            effective_stream_head,
            current_state: ExactCurrentState::StrandWatch(current_state),
            attribution: None,
        } => StrandWatchObservation::Current {
            realm_id: request.realm_id.clone(),
            governance_generation,
            stream_head: effective_stream_head,
            current_state,
        },
        ExactCurrentStateReadResponseBody::NeverWritten {
            governance_generation,
            effective_stream_head,
            selector: NeverWrittenExactCurrentSelector::StrandWatch(selector),
        } => StrandWatchObservation::NeverWritten {
            realm_id: request.realm_id.clone(),
            governance_generation,
            stream_head: effective_stream_head,
            selector,
        },
        _ => anyhow::bail!("exact current result did not identify the requested watch cell"),
    };
    client.check_session()?;
    payload_from_current(request, &current, None)?;
    let after = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: request.realm_id.clone(),
        })
        .await?;
    garth::own_station_results::consume_bound_snapshot(&after, after.request())?;
    let before = before.value()?;
    let after = after.value()?;
    validate_own_observation(&current, before, after)?;
    client.check_session()?;
    Ok(current)
}

fn confirmed_watch_payload(
    request: &StrandWatchTarget,
    confirmed: &StrandWatchObservation,
    current: &StrandWatchObservation,
    level: Option<StrandWatchLevel>,
) -> anyhow::Result<StrandWatchSetPayload> {
    use StrandWatchObservation::{Current, NeverWritten};
    confirmed
        .validate_for_request(request)
        .map_err(anyhow::Error::msg)?;
    // The stream can advance for unrelated writes. Only the watched row and
    // its governing generation are the user's confirmation basis.
    let unchanged = match (confirmed, current) {
        (
            NeverWritten {
                governance_generation: a,
                ..
            },
            NeverWritten {
                governance_generation: b,
                ..
            },
        ) => a == b,
        (
            Current {
                governance_generation: a,
                current_state: left,
                ..
            },
            Current {
                governance_generation: b,
                current_state: right,
                ..
            },
        ) => a == b && left == right,
        _ => false,
    };
    anyhow::ensure!(
        unchanged,
        "watch revision or authority changed; refresh and confirm again"
    );
    payload_from_current(request, current, level)
}

pub(crate) async fn write(
    http: &arkret_sdk::http_client::Client,
    request: &StrandWatchTarget,
    confirmed: &StrandWatchObservation,
    level: Option<StrandWatchLevel>,
) -> anyhow::Result<StrandWatchObservation> {
    let before = read(http, request).await?;
    let payload = confirmed_watch_payload(request, confirmed, &before, level)?;
    let operation =
        crate::operation::TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandWatchSet>(
            request.realm_id.as_str(),
            request
                .watcher_actor_id
                .require_signing_principal_id()?
                .as_str(),
            payload,
        )
        .target_ref(request.strand_id.as_str())
        .build_sdk_event("inkson")?;
    anyhow::ensure!(
        operation.actor_id() == &request.watcher_actor_id
            && operation.intent().scope_ref()
                == &arkret_sdk::ScopeRef::Realm {
                    realm_id: request.realm_id.clone()
                },
        "watch producer Actor or effective scope differs from the observed self cell"
    );
    let accepted = crate::app::runtime_adapter::event_submitter(http.clone())
        .submit_sdk_event(&operation)
        .await?;
    anyhow::ensure!(accepted.is_committed(), "watch submission is not committed");
    let commit = accepted
        .commit
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("watch submission omits Commit"))?;
    let after = read(http, request).await?;
    let StrandWatchObservation::Current {
        governance_generation,
        stream_head,
        current_state: result,
        ..
    } = &after
    else {
        anyhow::bail!("accepted watch write has no durable current result");
    };
    let before_generation = match before {
        StrandWatchObservation::NeverWritten {
            governance_generation,
            ..
        }
        | StrandWatchObservation::Current {
            governance_generation,
            ..
        } => governance_generation,
    };
    anyhow::ensure!(
        *governance_generation == before_generation
            && commit.governance_generation == before_generation,
        "watch write crossed a governance generation"
    );
    anyhow::ensure!(
        stream_head.stream_ref == commit.stream_ref
            && result.revision.stream_position >= commit.stream_position
            && (result.revision.stream_position != commit.stream_position
                || result.revision.commit_id == commit.commit_id),
        "watch readback does not cover the accepted Commit"
    );
    Ok(after)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn observation(
        value: Option<serde_json::Value>,
    ) -> (
        StrandWatchTarget,
        StrandWatchObservation,
        arkret_sdk::RealmAuthorityBundle,
    ) {
        let realm =
            arkret_sdk::RealmId::new("ak:realm:ATwcYH9whQqNBoigPl_CUBVI-Uq5clybecpwS8awgc1Q")
                .unwrap();
        let strand =
            arkret_sdk::StrandId::new("ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c")
                .unwrap();
        let (bundle, _, rows) = crate::test_support::committed_event::verified_realm_fixture_as(
            realm.clone(),
            vec![(
                "ak.message.create".to_owned(),
                json!({"strand_id":strand,"track_name":"discussion","content":{"kind":"ak.content.text","body":"fixture"}}),
            )],
            "alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000001",
        );
        let realm = bundle.current_assertion.realm_id.clone();
        let request = StrandWatchTarget {
            realm_id: realm.clone(),
            strand_id: strand.clone(),
            watcher_actor_id: rows[0].event.actor_id.clone(),
        };
        let selector = json!({"kind":"strand_watch","strand_id":strand,"watcher_actor_id":request.watcher_actor_id});
        let current = match value {
            None => {
                json!({"status":"never_written","realm_id":realm,"governance_generation":bundle.current_assertion.current_generation.to_string(),"effective_stream_head":bundle.current_assertion.realm_stream_head,"selector":selector})
            }
            Some(value) => {
                json!({"status":"present","realm_id":realm,"governance_generation":bundle.current_assertion.current_generation.to_string(),"effective_stream_head":bundle.current_assertion.realm_stream_head,"current_state":{
                "selector":selector,
                "revision":{"commit_id":rows[0].commit.commit_id,"stream_position":rows[0].commit.stream_position},"value":value}})
            }
        };
        (request, serde_json::from_value(current).unwrap(), bundle)
    }

    #[test]
    fn watch_write_requires_reconfirmation_on_handoff_clear_or_public_flag_change() {
        let (request, confirmed, _) = observation(Some(json!({"level":"all","level_public":true})));
        let prepare = |current: &StrandWatchObservation| {
            confirmed_watch_payload(&request, &confirmed, current, Some(StrandWatchLevel::Muted))
        };
        assert!(prepare(&confirmed).is_ok());
        let mut changed = confirmed.clone();
        if let StrandWatchObservation::Current {
            governance_generation,
            ..
        } = &mut changed
        {
            *governance_generation += 1;
        }
        assert!(prepare(&changed).is_err());
        let mut advanced = confirmed.clone();
        if let StrandWatchObservation::Current { stream_head, .. } = &mut advanced {
            stream_head.stream_position += 1;
            stream_head.commit_id = arkret_sdk::StreamCommitId::from_digest([9; 32]);
        }
        assert!(prepare(&advanced).is_ok());
        if let StrandWatchObservation::Current {
            current_state,
            stream_head,
            ..
        } = &mut advanced
        {
            current_state.revision.commit_id = stream_head.commit_id.clone();
            current_state.revision.stream_position = stream_head.stream_position;
        }
        assert!(prepare(&advanced).is_err());
        for value in [
            serde_json::Value::Null,
            json!({"level":"all","level_public":false}),
        ] {
            let mut changed = serde_json::to_value(&confirmed).unwrap();
            changed["current_state"]["value"] = value;
            let current = serde_json::from_value(changed).unwrap();
            assert!(prepare(&current).is_err());
        }
    }

    #[test]
    fn exact_current_preimages_keep_never_written_cleared_and_public_flag_distinct() {
        let (request, never, _) = observation(None);
        let first = payload_from_current(&request, &never, Some(StrandWatchLevel::All)).unwrap();
        assert_eq!(
            serde_json::to_value(first).unwrap()["expected_commit_id"],
            serde_json::Value::Null
        );
        let (request, cleared, _) = observation(Some(serde_json::Value::Null));
        let reset = serde_json::to_value(
            payload_from_current(&request, &cleared, Some(StrandWatchLevel::All)).unwrap(),
        )
        .unwrap();
        assert!(reset["expected_commit_id"].is_string());
        let (request, set, _) = observation(Some(json!({"level":"all","level_public":true})));
        let update = payload_from_current(&request, &set, Some(StrandWatchLevel::Muted)).unwrap();
        assert_eq!(update.level_public, Some(true));
        let (request_private, private, _) =
            observation(Some(json!({"level":"all","level_public":false})));
        assert_eq!(
            payload_from_current(&request_private, &private, Some(StrandWatchLevel::All))
                .unwrap()
                .level_public,
            Some(false)
        );
        assert!(
            payload_from_current(&request, &cleared, Some(StrandWatchLevel::All))
                .unwrap()
                .level_public
                .is_none()
        );
        let clear =
            serde_json::to_value(payload_from_current(&request, &set, None).unwrap()).unwrap();
        assert_eq!(clear["expected_commit_id"], reset["expected_commit_id"]);
        assert_eq!(clear["level"], serde_json::Value::Null);
        assert!(clear.get("level_public").is_none());
        assert_eq!(current_level(&never), StrandWatchLevel::MentionsOnly);
        assert_eq!(current_level(&cleared), StrandWatchLevel::MentionsOnly);
    }

    #[test]
    fn self_watch_rejects_other_station_actor_and_foreign_realm_cut() {
        let (mut request, current, _) = observation(None);
        let mut account = request.watcher_actor_id.as_account_id().unwrap().clone();
        account.station_id = arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        request.watcher_actor_id = arkret_sdk::ActorId::account(account);
        assert!(payload_from_current(&request, &current, None).is_err());
        let (request, current, _) = observation(None);
        let mut wire = serde_json::to_value(current).unwrap();
        wire["effective_stream_head"]["stream_ref"] = json!({"kind":"realm","realm_id":"ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD"});
        let foreign: StrandWatchObservation = serde_json::from_value(wire).unwrap();
        assert!(payload_from_current(&request, &foreign, None).is_err());
    }

    fn cut(bundle: &arkret_sdk::RealmAuthorityBundle) -> arkret_sdk::RealmStateSnapshot {
        let signature = bundle.current_assertion.signature.clone();
        // Shape fixture for observation checks, not authenticated origin proof.
        arkret_sdk::RealmStateSnapshot {
            snapshot_id: arkret_sdk::RealmSnapshotId::from_digest([3; 32]),
            realm_id: bundle.current_assertion.realm_id.clone(),
            governance_generation: bundle.current_assertion.current_generation,
            visible_stream_heads: vec![bundle.current_assertion.realm_stream_head.clone()],
            current_state_entries: vec![],
            retention_and_history_floor: arkret_sdk::RetentionAndHistoryFloor {
                history_access: arkret_sdk::HistoryAccess::SinceJoin,
                stream_floors: vec![arkret_sdk::StreamHistoryFloor {
                    stream_ref: bundle
                        .current_assertion
                        .realm_stream_head
                        .stream_ref
                        .clone(),
                    oldest_position: 0,
                }],
            },
            created_at: bundle.current_assertion.signature.created_at,
            signature,
        }
    }

    #[test]
    fn current_observation_keeps_original_generation_and_head_without_governing_endpoint_discovery()
    {
        let (_, current, bundle) = observation(None);
        let original = cut(&bundle);
        assert!(validate_own_observation(&current, &original, &original).is_ok());
        let mut changed = original.clone();
        changed.governance_generation += 1;
        let error = validate_own_observation(&current, &original, &changed).unwrap_err();
        assert!(!error.is::<WatchCutChanging>());
        changed = original.clone();
        changed.visible_stream_heads[0].commit_id =
            arkret_sdk::StreamCommitId::from_digest([4; 32]);
        assert!(
            validate_own_observation(&current, &original, &changed)
                .unwrap_err()
                .is::<WatchCutChanging>()
        );
        changed = original.clone();
        changed.visible_stream_heads[0].stream_position = 0;
        assert!(validate_own_observation(&current, &original, &changed).is_err());
    }

    #[test]
    fn same_cut_watch_value_requires_the_original_signed_row() {
        let (_, current, bundle) = observation(Some(json!({"level":"all","level_public":false})));
        let mut original = cut(&bundle);
        let StrandWatchObservation::Current {
            current_state: result,
            ..
        } = &current
        else {
            unreachable!();
        };
        original
            .current_state_entries
            .push(serde_json::from_value(serde_json::to_value(result).unwrap()).unwrap());
        assert!(validate_own_observation(&current, &original, &original).is_ok());
        let mut missing = original.clone();
        missing.current_state_entries.clear();
        let error = validate_own_observation(&current, &original, &missing).unwrap_err();
        assert!(!error.is::<WatchCutChanging>());
        let mut wrong = original.clone();
        let arkret_sdk::CurrentState::Value { value, .. } = &mut wrong.current_state_entries[0];
        *value = json!({"level":"muted","level_public":false});
        assert!(validate_own_observation(&current, &original, &wrong).is_err());
    }
}
