//! Device playback of Agent-produced private captures. A restored segment key
//! does not grant Blob access or make a pending result playable.
use std::rc::Rc;

use anyhow::{Context as _, ensure};
use arkret_event_draft::EventPayloadExt as _;
use arkret_sdk::{
    ActorId, CallRecordingState, CallTranscriptState, CommittedEventView, CurrentSelector,
    CurrentState, EndpointId, EventKind, ScopeRef, StreamRef,
};
use garth::mls::content_roots::{AcceptedCaptureHistory, ContentRootVault};
use garth::own_station_results::{OwnStationReplica, consume_bound_snapshot};
use glory::prelude::*;

use crate::presentation::{InksonContext, View, widgets};
use crate::transport::media::call_scope;

#[derive(Clone)]
enum Output {
    List(Vec<CurrentState>),
    Locked(arkret_models_crypto::CallCaptureSegmentCoordinates),
    Transcript(Rc<String>),
    Media(Rc<String>, bool),
}

fn ready(row: &CurrentState, stream: &StreamRef) -> bool {
    let CurrentState::Value {
        selector,
        source_stream_ref,
        value,
        ..
    } = row;
    matches!(
        selector,
        CurrentSelector::CallRecordingArtifact { .. }
            | CurrentSelector::CallTranscriptArtifact { .. }
    ) && source_stream_ref == stream
        && value["status"] == "ready"
        && value["details"]["artifact"].is_object()
        && value["details"]["artifact"].get("deletion_audit").is_none()
}

async fn load(
    context: Rc<InksonContext>,
    parent: ScopeRef,
    selected: Option<CurrentState>,
) -> anyhow::Result<Output> {
    let generation = context.session_generation.get();
    let active = context.active_account.get();
    let account = active.as_ref().context("no active Device")?;
    let api =
        crate::transport::auth::authed_api_ready(&context.base_url.get(), context.token.get())
            .await?;
    let own = crate::transport::own_station_results::client_for_http(api.http()).await?;
    ensure!(
        matches!(parent, ScopeRef::Realm { .. })
            && own.session()?.account_id() == &account.authority
            && context.session_matches(generation, &active)
    );
    call_scope::require_call_realm(&own, &parent).await?;
    let stream = StreamRef::from_scope(&parent, None)?;
    let snapshot = own.snapshot_head(&stream).await?;
    consume_bound_snapshot(&snapshot, &stream)?;
    snapshot.value()?.sidecar_history_definition()?;
    let entries = &snapshot.value()?.current_state_entries;
    ensure!(context.session_matches(generation, &active));
    let Some(row) = selected else {
        let mut list: Vec<_> = entries
            .iter()
            .filter(|v| ready(v, &stream))
            .cloned()
            .collect();
        list.sort_by_key(|CurrentState::Value { revision, .. }| {
            std::cmp::Reverse(revision.stream_position)
        });
        return Ok(Output::List(list));
    };
    ensure!(entries.contains(&row) && ready(&row, &stream));
    let CurrentState::Value {
        revision,
        value,
        selector,
        ..
    } = &row;
    let (_, pages) = OwnStationReplica::for_stream(stream.clone())
        .replay_sidecar_history(&own, &snapshot, &stream, false)
        .await?;
    let mut rows = Vec::new();
    for page in &pages {
        for item in page.rows()? {
            if let CommittedEventView::Full(full) = item {
                rows.push(full);
            }
        }
    }
    let published = rows
        .iter()
        .copied()
        .find(|item| {
            item.commit.commit_id == revision.commit_id
                && item.commit.stream_position == revision.stream_position
        })
        .context("undisclosed ready result")?;
    let publication = published.event.as_call_state()?;
    let (transcript, start_id, blob, bytes, mime) = match selector {
        CurrentSelector::CallRecordingArtifact {
            call_id,
            recording_id,
        } => {
            let artifact = publication
                .recording_transition
                .as_ref()
                .and_then(|v| v.capture_metadata.as_ref())
                .and_then(|v| v.artifact.as_ref())
                .context("missing recording")?;
            ensure!(
                &artifact.call_id == call_id
                    && &artifact.recording_id == recording_id
                    && serde_json::to_value(artifact)? == value["details"]["artifact"]
            );
            (
                false,
                &artifact.recording_start_event_id,
                &artifact.blob_ref,
                artifact.size_bytes,
                &artifact.media_type,
            )
        }
        CurrentSelector::CallTranscriptArtifact {
            call_id,
            recording_id,
        } => {
            let artifact = publication
                .transcript_transition
                .as_ref()
                .and_then(|v| v.capture_metadata.as_ref())
                .and_then(|v| v.artifact.as_ref())
                .context("missing transcript")?;
            ensure!(
                &artifact.call_id == call_id
                    && &artifact.recording_id == recording_id
                    && serde_json::to_value(artifact)? == value["details"]["artifact"]
            );
            (
                true,
                &artifact.transcript_start_event_id,
                &artifact.blob_ref,
                artifact.size_bytes,
                &artifact.media_type,
            )
        }
        _ => anyhow::bail!("unknown capture"),
    };
    let start = rows
        .iter()
        .copied()
        .find(|r| &r.event.event_id == start_id)
        .context("undisclosed start")?;
    let opening = start.event.as_call_recording_start()?;
    let scope = ScopeRef::call(parent.clone(), opening.call_id.clone())?;
    let group_id = opening
        .capture_metadata
        .key_ref
        .as_ref()
        .context("missing key reference")?
        .group_state_ref
        .event_id()?;
    let group = rows
        .iter()
        .copied()
        .find(|r| {
            r.event.event_id == group_id
                && r.event.scope_ref == scope
                && r.commit.stream_position < start.commit.stream_position
        })
        .context("undisclosed historical Call group")?;
    let binding = match group.event.kind {
        EventKind::MlsGenesis => {
            serde_json::from_value::<arkret_sdk::MlsGenesisPayload>(serde_json::to_value(
                &group.event.payload,
            )?)?
            .governance_binding
        }
        EventKind::MlsCommit => group.event.as_mls_commit()?.governance_binding().clone(),
        _ => anyhow::bail!("invalid group source"),
    };
    ensure!(binding.effective_scope() == &scope);
    let mut stop = None;
    for r in rows {
        if r.commit.stream_position <= start.commit.stream_position
            || r.commit.stream_position >= revision.stream_position
            || r.event.kind != EventKind::CallState
        {
            continue;
        }
        let state = r.event.as_call_state()?;
        if state.call_id == opening.call_id
            && if transcript {
                state.transcript_transition.is_some_and(|t| {
                    t.recording_id == opening.recording_id && t.to == CallTranscriptState::Stopped
                })
            } else {
                state.recording_transition.is_some_and(|t| {
                    t.recording_id == opening.recording_id && t.to == CallRecordingState::Stopped
                })
            }
        {
            ensure!(stop.replace(&r.event).is_none());
        }
    }
    let history = AcceptedCaptureHistory {
        start: &start.event,
        stop: stop.context("undisclosed stop")?,
        ready: &published.event,
        effective_scope: &scope,
        group_state_event_ref: &group_id,
        epoch: binding.next_epoch(),
    };
    let endpoint = EndpointId::Device {
        device_id: account.device_id.clone(),
    };
    let actor = ActorId::account(account.authority.clone());
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let vault = ContentRootVault::new(secure.as_ref(), &actor, &endpoint);
    let ScopeRef::Realm {
        realm_id: sidecar_id,
    } = parent
    else {
        anyhow::bail!("private parent required");
    };
    let coords = arkret_models_crypto::CallCaptureSegmentCoordinates {
        realm_id: sidecar_id.clone(),
        call_id: opening.call_id.clone(),
        recording_id: opening.recording_id.clone(),
        capture_kind: opening.capture_kind,
        start_event_ref: start.event.event_id.clone(),
        call_group_state_ref: opening
            .capture_metadata
            .key_ref
            .as_ref()
            .context("missing capture key")?
            .group_state_ref
            .clone(),
    };
    if vault.capture_segment(&coords).await?.is_none() {
        own.check_session()?;
        ensure!(context.session_matches(generation, &active));
        return Ok(Output::Locked(coords));
    }
    // Bound the in-memory player before the authenticated fetch.
    ensure!((1..=64 * 1024 * 1024).contains(&bytes));
    own.check_session()?;
    let ciphertext = api
        .http()
        .blob_download_bytes_with_options(
            blob,
            &arkret_sdk::http_client::BlobDownloadOptions::new().max_bytes(usize::try_from(bytes)?),
            &api.context().request_options(),
        )
        .await?;
    let clear = vault
        .open_recovered_capture(history, &ciphertext, crate::clock::now_utc(), |event| {
            for page in &pages {
                if let Some(key) = page.capture_signer(&event.event_id)? {
                    return Ok(key.clone());
                }
            }
            Err(garth::Error::Protocol("missing capture signer".into()))
        })
        .await?;
    let after = own.snapshot_head(&stream).await?;
    consume_bound_snapshot(&after, &stream)?;
    ensure!(
        after.value()?.current_state_entries.contains(&row)
            && context.session_matches(generation, &active)
    );
    presentation(transcript, mime, &clear)
}

fn presentation(transcript: bool, mime: &str, clear: &[u8]) -> anyhow::Result<Output> {
    if transcript {
        return Ok(Output::Transcript(Rc::new(
            std::str::from_utf8(clear)?.to_owned(),
        )));
    }
    use base64::Engine as _;
    let mime = mime.split(';').next().unwrap_or_default();
    ensure!(
        (mime.starts_with("audio/") || mime.starts_with("video/"))
            && mime
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b))
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(clear);
    Ok(Output::Media(
        Rc::new(format!("data:{mime};base64,{encoded}")),
        mime.starts_with("video/"),
    ))
}

#[derive(Clone)]
enum Selection {
    Closed,
    Index,
    Open(CurrentState),
}

fn button(label: String, press: impl FnMut() + 'static) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class("btn secondary btn-secondary")
            .label(label)
            .on_press(press),
    )
}

pub(crate) fn panel(scope: &Scope, context: Rc<InksonContext>, parent: ScopeRef) -> View {
    use crate::i18n::tr;
    let selection = scope.cage(Selection::Closed);
    let generation = context.session_generation;
    let locale = context.locale;
    let key = scope.bond(move || (generation.get(), locale.get(), selection.get()));
    widgets::reactive(key, move |scope, (_, _, choice)| {
        let selected = match choice {
            Selection::Closed => {
                return button(tr("call.history_title"), move || {
                    selection.revise(|next| *next = Selection::Index)
                });
            }
            Selection::Index => None,
            Selection::Open(row) => Some(row),
        };
        let back = selected.is_some();
        let context = context.clone();
        let parent = parent.clone();
        let request = widgets::resource(scope, {
            let context = context.clone();
            move || {
                let task = load(context.clone(), parent.clone(), selected.clone());
                async move { task.await.map_err(|_| tr("call.history_unavailable")) }
            }
        });
        let body = widgets::resource_content(
            context.clone(),
            "call-capture-history",
            request,
            "recovery.panel.loading",
            move |scope, result| match result {
                Output::Locked(coords) => unlock(scope, context.clone(), selection, coords),
                Output::Transcript(text) => {
                    widgets::paragraph("call-transcript", text.as_ref().clone())
                }
                Output::Media(source, video) => {
                    crate::content::media_url(scope, source.as_ref().clone(), video)
                }
                Output::List(rows) if rows.is_empty() => {
                    widgets::paragraph("muted", tr("call.history_empty"))
                }
                Output::List(rows) => widgets::stack(
                    "call-history",
                    rows.into_iter()
                        .map(|row| {
                            let CurrentState::Value {
                                selector, value, ..
                            } = &row;
                            let action = if matches!(
                                selector,
                                CurrentSelector::CallRecordingArtifact { .. }
                            ) {
                                tr("call.history_play")
                            } else {
                                tr("call.history_transcript")
                            };
                            let artifact = &value["details"]["artifact"];
                            let created = artifact["created_at"].as_str().unwrap_or_default();
                            let segment = artifact["recording_id"].as_str().unwrap_or_default();
                            button(format!("{action} · {created} · {segment}"), move || {
                                selection.revise(|next| *next = Selection::Open(row.clone()))
                            })
                        })
                        .collect(),
                ),
            },
        );
        widgets::stack(
            "call-history-panel",
            vec![
                button(
                    tr(if back {
                        "workspace.back"
                    } else {
                        "common.close"
                    }),
                    move || {
                        selection.revise(|next| {
                            *next = if back {
                                Selection::Index
                            } else {
                                Selection::Closed
                            }
                        })
                    },
                ),
                body,
            ],
        )
    })
}

/// This action requests only a historical segment. It does not import the
/// account checkpoint, authorize a new Device, or admit the reader to a call.
fn unlock(
    scope: &Scope,
    context: Rc<InksonContext>,
    selection: Cage<Selection>,
    coords: arkret_models_crypto::CallCaptureSegmentCoordinates,
) -> View {
    use zeroize::{Zeroize as _, Zeroizing};
    let words = scope.cage(String::new());
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let enabled = scope.bond(move || !busy.get());
    let input = Box::new(
        sapid::field("capture-unlock-passphrase")
            .unstyled()
            .label(context.translated(scope, "mls_unlock.placeholder"))
            .control(move |field| {
                sapid::password_input()
                    .unstyled()
                    .class("input")
                    .field(field)
                    .value(words)
                    .enabled(enabled)
                    .on_value_change(move |v| {
                        words.revise(|prev| {
                            prev.zeroize();
                            *prev = v;
                        })
                    })
            }),
    ) as View;
    let weak = scope.downgrade();
    let _ = scope.on_cleanup(move || {
        if words.is_alive() {
            words.revise(|value| value.zeroize());
        }
    });
    let action = Box::new(
        sapid::button()
            .unstyled()
            .class("btn primary")
            .enabled(enabled)
            .label(context.translated(scope, "mls_unlock.button_idle"))
            .on_press(move || {
                if busy.get_untracked() {
                    return;
                }
                let Some(owner) = weak.upgrade() else { return };
                let generation = context.session_generation.get_untracked();
                let active = context.active_account.get_untracked();
                let Some(current) = active.clone() else {
                    return;
                };
                let raw = Zeroizing::new(words.get_untracked());
                words.revise(|value| value.zeroize());
                let Some((private, _)) = crate::recovery_crypto::normalize_recovery_key_input(&raw)
                    .map(Zeroizing::new)
                    .and_then(|pass| {
                        crate::hpke_backup::derive_recovery_keypair_from_recovery_key(&pass).ok()
                    })
                else {
                    status
                        .revise(|s| *s = crate::i18n::tr("mls_unlock.status.invalid_recovery_key"));
                    return;
                };
                busy.revise(|v| *v = true);
                status.revise(|s| *s = crate::i18n::tr("mls_unlock.button_busy"));
                let context = context.clone();
                let coords = coords.clone();
                let weak = owner.downgrade();
                let _ = owner.spawn(async move {
                    let result = async {
                        let api = crate::transport::auth::authed_api_ready(
                            &context.base_url.get_untracked(),
                            context.token.get_untracked(),
                        )
                        .await?;
                        ensure!(context.session_matches(generation, &active));
                        crate::mls::account_recovery::restore_capture_segment(
                            &api,
                            &current.authority,
                            &current.device_id,
                            &coords,
                            &private,
                        )
                        .await
                    }
                    .await;
                    if weak.upgrade().is_none() || !context.session_matches(generation, &active) {
                        return;
                    }
                    busy.revise(|v| *v = false);
                    if result.is_err() {
                        status.revise(|s| *s = crate::i18n::tr("call.history_unavailable"));
                    } else {
                        // Re-read the latest authorized result and all original proofs.
                        let selected = selection.get_untracked();
                        selection.revise(|item| *item = selected);
                    }
                });
            }),
    ) as View;
    widgets::stack(
        "call-capture-unlock",
        vec![input, action, widgets::paragraph("muted", status)],
    )
}

#[test]
fn ready_history_presents_the_two_formal_segment_kinds() {
    use base64::Engine as _;
    let data =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let samples = data["sidecar_capture_deposits"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    for sample in samples {
        let event: arkret_sdk::Event = serde_json::from_value(sample["ready"].clone()).unwrap();
        let stream = StreamRef::from_scope(&event.scope_ref, None).unwrap();
        let result = event.as_call_state().unwrap();
        let (selector, details, transcript) = if let Some(t) = result.transcript_transition {
            (
                CurrentSelector::CallTranscriptArtifact {
                    call_id: result.call_id,
                    recording_id: t.recording_id,
                },
                serde_json::to_value(t.capture_metadata.unwrap()).unwrap(),
                true,
            )
        } else {
            let t = result.recording_transition.unwrap();
            (
                CurrentSelector::CallRecordingArtifact {
                    call_id: result.call_id,
                    recording_id: t.recording_id,
                },
                serde_json::to_value(t.capture_metadata.unwrap()).unwrap(),
                false,
            )
        };
        let row = CurrentState::Value {
            selector,
            source_stream_ref: stream.clone(),
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::from_digest([42; 32]),
                stream_position: 8,
            },
            value: serde_json::json!({"status":"ready","details":details}),
        };
        assert!(ready(&row, &stream));
        let decoded = arkret_sdk::base64url_decode(sample["plaintext"].as_str().unwrap()).unwrap();
        let input = decoded.as_slice();
        let mime = details["artifact"]["media_type"].as_str().unwrap();
        match presentation(transcript, mime, input).unwrap() {
            Output::Media(source, false) => assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(source.strip_prefix("data:audio/ogg;base64,").unwrap())
                    .unwrap(),
                input
            ),
            Output::Transcript(text) => assert_eq!(text.as_bytes(), input),
            _ => panic!("unexpected media presentation"),
        }
    }
}
