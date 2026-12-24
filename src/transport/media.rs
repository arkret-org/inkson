use arkret_sdk::{
    ActorId, CallId, CallRecordingId, CurrentState, GrantId, RecordingCaptureKind, ScopeRef,
};
#[cfg(test)]
use arkret_wire::{CurrentSelector, RealmId};

pub(crate) mod call_scope;

use garth::call_capture::{
    active_capture_segments, call_capture_source, call_scope, capture_key,
    capture_segment_is_stopped,
};

use crate::event_submit::EventSubmitter;
use crate::models::{
    EventSubmissionProgress, MediaIceConfigurationRequestBody, MediaIceConfigurationResponseBody,
};

fn capture_action(kind: RecordingCaptureKind) -> arkret_sdk::CapabilityActionId {
    match kind {
        RecordingCaptureKind::Recording => arkret_sdk::CapabilityActionId::CallRecord,
        RecordingCaptureKind::Transcript => arkret_sdk::CapabilityActionId::CallTranscribe,
    }
}

fn select_capture_grant(
    rows: &arkret_sdk::EffectiveGrantSnapshot,
    actor: &ActorId,
    scope: &ScopeRef,
    kind: RecordingCaptureKind,
) -> anyhow::Result<GrantId> {
    let target = match scope {
        ScopeRef::Realm { realm_id } => arkret_sdk::WireResourceSelector::realm(realm_id.clone()),
        _ => anyhow::bail!("Capture requires its Call's Realm scope"),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut candidates = Vec::new();
    for row in &rows.grants {
        let grant = &row.grant;
        grant.validate_authority_shape()?;
        anyhow::ensure!(
            seen.insert(grant.id.clone()),
            "Current grant response repeats a GrantId"
        );
        if grant.realm_id.as_ref() == scope.realm_id()
            && grant.status == arkret_sdk::CapabilityGrantStatus::Active
            && matches!(&grant.subject, arkret_sdk::CapabilitySubject::Actor(subject) if subject == actor)
            && grant
                .actions
                .iter()
                .any(|action| action == capture_action(kind).as_str())
            && grant.resources.iter().any(|resource| {
                arkret_policy::grant_evaluation::resource_selector_covers(resource, &target)
            })
        {
            candidates.push(grant.id.clone());
        }
    }
    candidates.sort();
    candidates.into_iter().next().ok_or_else(|| {
        anyhow::anyhow!("No current Grant names this complete actor, capture action and Call scope")
    })
}

pub(crate) enum CallCaptureStopOutcome {
    ObservedStopped,
    Submitted(Box<EventSubmissionProgress>),
}

pub(crate) fn capture_progress_is_committed(progress: &EventSubmissionProgress) -> bool {
    progress.is_committed()
        && progress
            .commit
            .as_ref()
            .is_some_and(|commit| commit.event_ref.as_str() == progress.event_id.as_str())
}

impl CallCaptureStopOutcome {
    pub(crate) fn is_stopped(&self) -> bool {
        matches!(self, Self::ObservedStopped)
            || matches!(self, Self::Submitted(progress) if capture_progress_is_committed(progress))
    }
}

pub struct MediaEndpoints<'a> {
    transport: &'a super::TransportClient,
}

impl<'a> MediaEndpoints<'a> {
    pub(crate) fn new(transport: &'a super::TransportClient) -> Self {
        Self { transport }
    }

    pub async fn ice_config(
        &self,
        request: &MediaIceConfigurationRequestBody,
    ) -> anyhow::Result<MediaIceConfigurationResponseBody> {
        self.transport
            .http()
            .media_ice_config(request)
            .await
            .map_err(anyhow::Error::from)
    }

    pub async fn token_exchange(
        &self,
        request: &arkret_sdk::CallMediaTokenExchangeRequestBody,
    ) -> anyhow::Result<arkret_sdk::CallMediaTokenExchangeResponseBody> {
        let scope = request.scope_ref.clone();
        let own = super::own_station_results::client_for_http(self.transport.http()).await?;
        let account = own.session()?.account_id().clone();
        anyhow::ensure!(
            request.actor_id.as_account_id() == Some(&account),
            "Call media request belongs to another Account"
        );
        call_scope::require_call_origin(&own, &scope, &request.call_id, &account).await?;
        self.transport
            .http()
            .media_token_exchange(request)
            .await
            .map_err(anyhow::Error::from)
    }
}

pub async fn submit_call_recording_start(
    submitter: &EventSubmitter,
    store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    actor_id: &ActorId,
    call_id: &str,
    recording_id: &CallRecordingId,
    mode: arkret_sdk::RecordingMode,
    visible_notice: bool,
    consent_confirmed: bool,
) -> anyhow::Result<EventSubmissionProgress> {
    submit_call_capture_start(
        submitter,
        store,
        realm_id,
        actor_id,
        call_id,
        recording_id,
        arkret_sdk::RecordingCaptureKind::Recording,
        mode,
        visible_notice,
        consent_confirmed,
    )
    .await
}

pub async fn submit_call_transcription_start(
    submitter: &EventSubmitter,
    store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    actor_id: &ActorId,
    call_id: &str,
    transcript_id: &CallRecordingId,
    mode: arkret_sdk::RecordingMode,
    visible_notice: bool,
    consent_confirmed: bool,
) -> anyhow::Result<EventSubmissionProgress> {
    submit_call_capture_start(
        submitter,
        store,
        realm_id,
        actor_id,
        call_id,
        transcript_id,
        arkret_sdk::RecordingCaptureKind::Transcript,
        mode,
        visible_notice,
        consent_confirmed,
    )
    .await
}

async fn submit_call_capture_start(
    submitter: &EventSubmitter,
    store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    actor_id: &ActorId,
    call_id: &str,
    recording_id: &CallRecordingId,
    capture_kind: arkret_sdk::RecordingCaptureKind,
    mode: arkret_sdk::RecordingMode,
    visible_notice: bool,
    consent_confirmed: bool,
) -> anyhow::Result<EventSubmissionProgress> {
    let scope = call_scope::parent_scope(realm_id)?;
    let stream = arkret_sdk::StreamRef::from_scope(&scope, None)?;
    let call = CallId::new(call_id.to_owned())?;
    let own = super::own_station_results::client_for_http(submitter.http()).await?;
    anyhow::ensure!(
        actor_id.as_account_id() == Some(submitter.authority()?)
            && actor_id.as_account_id() == Some(own.session()?.account_id()),
        "Capture author differs from the captured complete Account"
    );
    call_scope::require_call_origin(&own, &scope, &call, submitter.authority()?).await?;
    let ordinary = if let ScopeRef::Realm { realm_id } = &scope {
        let genesis =
            garth::own_station_results::read_collaboration_realm_genesis(&own, realm_id).await?;
        let arkret_sdk::CommittedEventView::Full(original) = genesis.value()? else {
            anyhow::bail!("Call capture needs the signed founding Event")
        };
        match arkret_sdk::GenesisGovernance::from_genesis(&original.event)? {
            arkret_sdk::GenesisGovernance::Collaboration => Some(realm_id),
            arkret_sdk::GenesisGovernance::DirectConversation(_) => None,
            _ => anyhow::bail!("Unsupported Call parent"),
        }
    } else {
        call_scope::require_call_realm(&own, &scope).await?;
        None
    };
    let before = own.snapshot_head(&stream).await?;
    garth::own_station_results::consume_bound_snapshot(&before, &stream)?;
    let snapshot = before.value()?;
    let entries = &snapshot.current_state_entries;
    let (initial_key, ..) = capture_key(&scope, &call, entries)?;
    anyhow::ensure!(
        active_capture_segments(&scope, &call, entries, capture_kind)?.is_empty(),
        "A native capture segment is already active"
    );
    let grant = if let Some(realm) = ordinary {
        let grants = super::realm_read::effective_grants(submitter.http(), realm, actor_id).await?;
        Some(select_capture_grant(
            &grants,
            actor_id,
            &scope,
            capture_kind,
        )?)
    } else {
        None
    };
    let after = own.snapshot_head(&stream).await?;
    garth::own_station_results::consume_bound_snapshot(&after, &stream)?;
    let current = &after.value()?.current_state_entries;
    let (key, ..) = capture_key(&scope, &call, current)?;
    anyhow::ensure!(
        initial_key == key
            && active_capture_segments(&scope, &call, current, capture_kind)?.is_empty(),
        "Call group or capture state changed before Start"
    );
    let service = ordinary
        .filter(|_| service_decryption_allowed(entries) && service_decryption_allowed(current))
        .and_then(|realm| {
            call_capture_source(realm, &call, entries, capture_kind)
                .ok()
                .map(|source| (realm, source))
        });
    let builder = if let Some((realm, source)) = service {
        let next = call_capture_source(realm, &call, current, capture_kind)?;
        source.require_unchanged(&next)?;
        crate::webrtc::build_call_recording_start(
            &scope,
            actor_id,
            &call,
            recording_id,
            grant
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Missing capture Grant"))?,
            &source.recorder,
            Some(&key),
            capture_kind,
            mode,
            visible_notice,
            consent_confirmed,
        )?
    } else {
        let device_id = store.read(|local| -> anyhow::Result<_> {
            let device = local
                .load()
                .device_authoring_authority
                .ok_or_else(|| anyhow::anyhow!("No authorized capture device"))?;
            anyhow::ensure!(
                actor_id.as_account_id() == Some(&device.account_id)
                    && crate::call_media_lease::current(local, realm_id, call_id).is_some(),
                "Capture needs this device's active Call lease"
            );
            let view = local
                .call_product_view(realm_id)
                .ok_or_else(|| anyhow::anyhow!("Missing local Call group"))?;
            anyhow::ensure!(
                capture_key(&scope, &call, &view.entries)?.0 == key,
                "Capture group is not installed"
            );
            Ok(device.device_id)
        })?;
        crate::webrtc::build_capture_start(&scope,actor_id,&call,recording_id,grant.as_ref(),
            arkret_models_collaboration::events_payloads::call::CaptureProducer::ParticipantEndpoint {
                actor_id:actor_id.clone(), endpoint:arkret_sdk::EndpointId::Device{device_id}
            },Some(&key),capture_kind,mode,visible_notice,consent_confirmed)?
    };
    let event = builder.build_sdk_event("inkson")?;
    before.value()?;
    after.value()?;
    own.check_session()?;
    submitter.submit_sdk_event(&event).await
}

pub(crate) async fn submit_call_capture_stop(
    submitter: &EventSubmitter,
    realm_id: &str,
    actor: &ActorId,
    call_id: &str,
    recording_id: Option<&CallRecordingId>,
    kind: RecordingCaptureKind,
) -> anyhow::Result<CallCaptureStopOutcome> {
    let realm = call_scope::parent_scope(realm_id)?;
    let call = CallId::new(call_id.to_owned())?;
    let own = super::own_station_results::client_for_http(submitter.http()).await?;
    anyhow::ensure!(
        actor.as_account_id() == Some(submitter.authority()?)
            && actor.as_account_id() == Some(own.session()?.account_id()),
        "Capture Stop author differs from the captured complete Account"
    );
    call_scope::require_call_origin(&own, &realm, &call, submitter.authority()?).await?;
    let stream = arkret_sdk::StreamRef::from_scope(&realm, None)?;
    let response = own.snapshot_head(&stream).await?;
    garth::own_station_results::consume_bound_snapshot(&response, &stream)?;
    let snapshot = response.value()?;
    let scope = call_scope(&realm, &call, &snapshot.current_state_entries)?;
    let segment = match recording_id {
        Some(id) => id.clone(),
        None => {
            let active =
                active_capture_segments(&realm, &call, &snapshot.current_state_entries, kind)?;
            let [segment] = active.as_slice() else {
                anyhow::bail!(
                    "Capture Stop requires one proven native segment; select its current source first"
                )
            };
            segment.clone()
        }
    };
    if capture_segment_is_stopped(
        &realm,
        &call,
        &snapshot.current_state_entries,
        &segment,
        kind,
    )? {
        response.value()?;
        return Ok(CallCaptureStopOutcome::ObservedStopped);
    }
    let event = crate::webrtc::build_call_capture_stop(&scope, actor, &call, &segment, kind)?
        .build_sdk_event("inkson")?;
    response.value()?;
    own.check_session()?;
    Ok(CallCaptureStopOutcome::Submitted(Box::new(
        submitter.submit_sdk_event(&event).await?,
    )))
}

#[cfg(test)]
mod tests;

pub(crate) fn service_decryption_allowed(entries: &[CurrentState]) -> bool {
    crate::current_projection::current_realm_policy_bundle_value(entries)
        .as_ref()
        .and_then(|body| {
            body.get("media_service_decryption_allowed")
                .or_else(|| body.pointer("/components/media_service_decryption_allowed"))
                .or_else(|| body.pointer("/media/media_service_decryption_allowed"))
        })
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}
