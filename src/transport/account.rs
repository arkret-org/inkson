//! Typed account/self read and write transport.
//!
//! These are the pure-passthrough account/self operations that used to live as
//! thin inherent methods on [`crate::transport::TransportClient`]. They build a typed SDK
//! request body (and do input validation / small projections) and call the
//! shared SDK `http-client::Client` directly. Call sites reach them through
//! [`crate::transport::auth::with_authed_sdk_client`], which keeps the
//! session-refresh + terminal-session classification identical to the old
//! facade path while dropping the per-domain facade method.
//!
//! Actor-private writes (`set_agent_participation`, `set_account_data`,
//! `update_account_data_with_merge`, `delete_account_data`, plus
//! `submit_read_cursor_advance`) are free functions taking an
//! [`crate::event_submit::EventSubmitter`], reached through
//! [`crate::transport::auth::with_event_submitter`]; the account-data actor-scope
//! lookup they need runs through `submitter.http()`.
//!
//! Only the `request_contact` family remains an inherent `TransportClient` method,
//! because it resolves contact addressing via the struct-cached
//! `describe_cached` (see `contact_request_addressing`).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::event_submit::EventSubmitter;
use crate::models::{ContactPage, CurrentAccount};
use crate::state::LocalStateStore;

/// Presentation-only fields from the authenticated account viewer.
pub(crate) struct ViewerLabels {
    pub display_name: String,
    pub avatar: Option<String>,
    pub primary_handle: String,
    pub is_server_admin: bool,
}

impl ViewerLabels {
    pub(crate) fn from_viewer(
        viewer: &arkret_models_kernel::account_operations::AccountView,
    ) -> Self {
        Self {
            display_name: viewer
                .profile
                .as_ref()
                .map(|profile| profile.display_name.trim().to_owned())
                .unwrap_or_default(),
            avatar: viewer
                .profile
                .as_ref()
                .and_then(|profile| profile.avatar_blob_ref.as_ref())
                .map(ToString::to_string),
            primary_handle: primary_handle_from_viewer(viewer),
            is_server_admin: viewer.is_server_admin.unwrap_or_default(),
        }
    }
}

pub async fn account_viewer(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_models_kernel::account_operations::AccountView> {
    let viewer = http
        .account_viewer()
        .await
        .map_err(|error| anyhow::Error::new(error).context("account viewer"))?;
    Ok(viewer)
}

pub async fn account_me(http: &arkret_sdk::http_client::Client) -> anyhow::Result<CurrentAccount> {
    let viewer = account_viewer(http).await?;
    Ok(current_account_from_viewer(viewer))
}

/// Product-level status for the Direct Conversation entry point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectConversationEntry {
    /// This user is the founder and may create the conversation now.
    ReadyToCreate,
    /// The other participant is the founder. Waiting never grants create authority here, so the UI
    /// shows a waiting state rather than offering a create action.
    AwaitingFounder,
    /// Coordinates exist; the conversation can be opened.
    Openable,
    /// Coordinates exist but sending is currently blocked.
    Suspended,
    /// The resolver could not classify the pair yet.
    Unavailable,
}

/// One authenticated complete editing cut. Display summaries cannot construct it.
#[derive(Clone)]
pub(crate) struct ConsentEdit {
    response: arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::ConsentCurrentReadRequestBody,
        arkret_sdk::SelfConsentCurrentReadResponseBody,
    >,
    fence: crate::transport::auth::AuthoringSessionFence,
    state_store: crate::runtime::input::StateStoreHandle,
}

impl ConsentEdit {
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        self.fence.check()?;
        // SDK construction verifies the independent PCR/authority and the
        // correct branch; every access rechecks its expiry and session lease.
        self.response.value()?;
        Ok(())
    }
    pub(crate) fn peer(&self) -> &arkret_sdk::ConsentPeer {
        &self.response.request().peer
    }
    async fn check_current(&self) -> anyhow::Result<()> {
        self.check()?;
        let holder = &self.response.request().holder_account_id;
        let generation = self.state_store.read(|store| store.current_generation());
        let index = crate::state::CurrentIndex::open_committed(
            holder,
            self.state_store
                .read(|store| store.current_index_location()),
            || Ok(generation),
        )
        .await?;
        index
            .require_consent_edit_cut(generation, &self.response)
            .await?;
        anyhow::ensure!(
            self.state_store.read(|store| {
                store.active_authority().as_ref() == Some(holder)
                    && !store.current_reset_required()
                    && store.current_generation() == generation
            }),
            "Consent edit local account, reset, or cut changed"
        );
        self.check()
    }

    fn present(&self) -> anyhow::Result<Option<&arkret_sdk::CurrentConsent>> {
        self.check()?;
        Ok(match self.response.value()?.current() {
            arkret_sdk::ConsentCurrentReadState::Present { current_state } => Some(current_state),
            arkret_sdk::ConsentCurrentReadState::NeverWritten => None,
        })
    }

    pub(crate) fn permissions(&self) -> anyhow::Result<Option<&[arkret_sdk::ConsentPermission]>> {
        Ok(self
            .present()?
            .map(|current| current.value.permissions.as_slice()))
    }
    pub(crate) fn expected_commit_id(&self) -> anyhow::Result<Option<arkret_sdk::StreamCommitId>> {
        Ok(self
            .present()?
            .map(|current| current.revision.commit_id.clone()))
    }
    pub(crate) fn replacement(
        &self,
        raw: &str,
    ) -> anyhow::Result<arkret_sdk::ConsentReplacePayload> {
        let payload = arkret_sdk::ConsentReplacePayload {
            peer: self.peer().clone(),
            expected_commit_id: self.expected_commit_id()?,
            permissions: serde_json::from_str(raw)?,
        };
        payload.validate()?;
        anyhow::ensure!(
            self.permissions()?
                .is_none_or(|original| payload.permissions.as_slice() != original),
            "Consent replacement has no change"
        );
        Ok(payload)
    }
}

/// `0806` single-recompute CAS cap: 1 initial attempt + at most 1 automatic CAS recompute.
const MAX_ACCOUNT_DATA_CAS_ATTEMPTS: usize = 2;

fn account_data_pending_slot_key(
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    type_key: &str,
) -> anyhow::Result<String> {
    let user = crate::secure_key_store::UserLocalStore::new(authority.clone(), device_id.clone())?;
    let digest = arkret_sdk::canonical::sha256_digest(type_key.as_bytes());
    Ok(user.secret_key(&format!("account_data.cas.{digest}")))
}

async fn load_pending_account_data_write(
    type_key: &str,
) -> Option<(String, Option<Vec<u8>>, consent::PendingAccountDataWrite)> {
    let scope = crate::secure_key_store::active_device_seed_scope()?;
    let key = account_data_pending_slot_key(&scope.authority, &scope.device_id, type_key).ok()?;
    let raw = crate::secure_key_store::default_secure_key_store("inkson")
        .read_secret_bytes_durable(&key)
        .await
        .ok()??;
    if raw.is_empty() {
        return None;
    }
    let parsed: consent::PendingAccountDataWrite = serde_json::from_slice(&raw).ok()?;
    Some((key, Some(raw.to_vec()), parsed))
}

async fn save_pending_account_data_write(
    type_key: &str,
    previous: Option<(&str, Option<&[u8]>)>,
    pending: Option<&consent::PendingAccountDataWrite>,
) -> anyhow::Result<Option<(String, Vec<u8>)>> {
    let Some(scope) = crate::secure_key_store::active_device_seed_scope() else {
        return Ok(None);
    };
    let key = match previous {
        Some((k, _)) => k.to_owned(),
        None => account_data_pending_slot_key(&scope.authority, &scope.device_id, type_key)?,
    };
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    match pending {
        Some(write) => {
            let bytes = serde_json::to_vec(write)?;
            let fresh_prev = if previous.is_none() {
                store.read_secret_bytes_durable(&key).await?
            } else {
                None
            };
            let cas_expected = match previous {
                Some((_, exp)) => exp,
                None => fresh_prev.as_deref(),
            };
            anyhow::ensure!(
                store
                    .compare_exchange_secret_bytes_durable(&key, cas_expected, &bytes)
                    .await?,
                "concurrent account_data CAS slot update"
            );
            Ok(Some((key, bytes)))
        }
        None => {
            store.delete_secret_durable(&key).await?;
            Ok(None)
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AccountDataSnapshot {
    pub revision: u64,
    pub entry: Option<arkret_sdk::AccountDataEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AccountDataMergeDecision {
    Replace(Value),
    KeepCurrent,
    /// The merge concluded there is nothing left to store, so the key is
    /// physically deleted on the same revision it was read at. A whole-value
    /// domain needs this: deciding removal before the read would delete
    /// whatever another device wrote in the meantime.
    Delete,
}

/// Apply a domain merge against the latest Account Data value and retry
/// compare-and-set conflicts with the authoritative conflict snapshot.
pub(crate) async fn update_account_data_with_conditional_merge<F>(
    submitter: &EventSubmitter,
    type_key: &str,
    mut merge: F,
) -> anyhow::Result<Value>
where
    F: FnMut(&AccountDataSnapshot) -> anyhow::Result<AccountDataMergeDecision>,
{
    let mut snapshot = account_data_snapshot(submitter.http(), type_key).await?;
    let mut persisted = load_pending_account_data_write(type_key).await;
    let mut cas_retries_used = persisted
        .as_ref()
        .map_or(0, |(_, _, state)| state.cas_retries_used);

    for _attempt in 1..=MAX_ACCOUNT_DATA_CAS_ATTEMPTS {
        let content = match merge(&snapshot)? {
            AccountDataMergeDecision::Replace(value) => Some(value),
            AccountDataMergeDecision::KeepCurrent => {
                let _ = save_pending_account_data_write(type_key, None, None).await;
                let current = snapshot.entry.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("account_data merge cannot keep an absent current entry")
                })?;
                return serde_json::to_value(current).map_err(anyhow::Error::from);
            }
            AccountDataMergeDecision::Delete => {
                if snapshot.entry.is_none() {
                    let _ = save_pending_account_data_write(type_key, None, None).await;
                    return Ok(Value::Null);
                }
                None
            }
        };
        let set_event = if let Some((_, _, saved)) = persisted.as_ref()
            && saved.expected_revision == snapshot.revision
            && saved.content == content
        {
            saved.event.clone()
        } else {
            let authored = account_data_set_submission(
                submitter,
                type_key,
                content.clone(),
                snapshot.revision,
            )
            .await?;
            let next_pending = consent::PendingAccountDataWrite {
                expected_revision: snapshot.revision,
                cas_retries_used,
                content: content.clone(),
                event: authored.clone(),
            };
            let prev_ref = persisted
                .as_ref()
                .map(|(k, b, _)| (k.as_str(), b.as_deref()));
            if let Some((k, raw)) =
                save_pending_account_data_write(type_key, prev_ref, Some(&next_pending)).await?
            {
                persisted = Some((k, Some(raw), next_pending));
            }
            authored
        };
        let body = arkret_wire::ActorPrivateEventSubmitRequestBody::new(set_event.clone());
        let outcome = submitter
            .http()
            .submit_actor_private_event(&submitter.verify_publication(body)?)
            .await;
        match outcome {
            Ok(arkret_wire::ActorPrivateEventSubmitResponseBody::AccountDataSet {
                revision,
                updated_at,
                ..
            }) => {
                let _ = save_pending_account_data_write(type_key, None, None).await;
                anyhow::ensure!(
                    Some(revision) == snapshot.revision.checked_add(1),
                    "account_data outcome revision does not match the accepted Event"
                );
                return match content {
                    None => Ok(Value::Null),
                    Some(content) => serde_json::to_value(arkret_sdk::AccountDataEntry {
                        account_data_key: type_key.to_owned(),
                        revision,
                        content,
                        updated_at,
                    })
                    .map_err(anyhow::Error::from),
                };
            }
            Ok(_) => anyhow::bail!("account_data submit returned a different Event kind"),
            Err(error) => {
                if !matches!(error, arkret_sdk::http_client::Error::Api { .. }) {
                    // Transport timeout / uncertain outcome: retain the exact pre-signed Event!
                    return Err(error.into());
                }
                match consent::classify_account_data_conflict(
                    type_key,
                    &set_event,
                    &error,
                    cas_retries_used,
                )? {
                    consent::AccountDataConflictResolution::InlineSnapshot(current) => {
                        cas_retries_used = cas_retries_used.saturating_add(1);
                        snapshot = current;
                    }
                    consent::AccountDataConflictResolution::FetchViaResourceGet {
                        min_revision,
                    } => {
                        cas_retries_used = cas_retries_used.saturating_add(1);
                        let fetched = account_data_snapshot(submitter.http(), type_key).await?;
                        anyhow::ensure!(
                            fetched.revision >= min_revision,
                            "account_data resource.get returned stale revision below conflict watermark"
                        );
                        snapshot = fetched;
                    }
                    consent::AccountDataConflictResolution::Stop => {
                        let _ = save_pending_account_data_write(type_key, None, None).await;
                        return Err(error.into());
                    }
                }
            }
        }
    }
    let _ = save_pending_account_data_write(type_key, None, None).await;
    anyhow::bail!("account_data CAS single-recompute budget exhausted")
}

/// Apply a merge that always replaces the current Account Data value.
///
/// This preserves the original helper API for domains whose merge result is
/// always a write. LWW domains that can keep an authoritative current value
/// use [`update_account_data_with_conditional_merge`] so a losing or exact
/// replay does not create a no-op Event and revision.
pub(crate) async fn update_account_data_with_merge<F>(
    submitter: &EventSubmitter,
    type_key: &str,
    mut merge: F,
) -> anyhow::Result<Value>
where
    F: FnMut(&AccountDataSnapshot) -> anyhow::Result<Value>,
{
    update_account_data_with_conditional_merge(submitter, type_key, |snapshot| {
        merge(snapshot).map(AccountDataMergeDecision::Replace)
    })
    .await
}

/// Persist one holder-private blocklist successor, then close every durable
/// Contact-tombstone leg whose exact actor is still a live DM block in that
/// accepted full-list value. The ordering is deliberate: a Contact lineage is
/// never changed for a blocklist write that failed CAS/admission.
///
/// A target without a current accepted Contact has no directional authority to
/// revoke, so that leg closes without synthesizing a peer lineage. Existing
/// accepted Contacts use the canonical holder self operation with
/// `block_peer=true`; Consent is not read or written anywhere in this saga.
pub(crate) async fn persist_personal_block_saga(
    submitter: &EventSubmitter,
    authority: &arkret_sdk::AccountId,
    state_store: &crate::runtime::input::StateStoreHandle,
    entries: &[arkret_models_collaboration::objects::productivity::AccountBlocklistEntry],
) -> anyhow::Result<Value> {
    let outcome = update_account_data_with_conditional_merge(
        submitter,
        arkret_wire::AccountDataKey::ACCOUNT_BLOCKLIST,
        |snapshot| {
            if let Some(current) = snapshot.entry.as_ref() {
                let plaintext = crate::account_data::decrypt_account_data_entry(
                    authority,
                    arkret_wire::AccountDataKey::ACCOUNT_BLOCKLIST,
                    current,
                )?;
                let payload = crate::account_data::blocklist_payload_from_account_data(&plaintext)
                    .map_err(anyhow::Error::msg)?;
                if payload.entries == entries {
                    return Ok(AccountDataMergeDecision::KeepCurrent);
                }
            }
            let plaintext = crate::account_data::build_blocklist_account_data_body(entries)
                .map_err(anyhow::Error::msg)?;
            crate::account_data::encrypt_account_data_value(
                authority,
                arkret_wire::AccountDataKey::ACCOUNT_BLOCKLIST,
                &plaintext,
            )
            .map(AccountDataMergeDecision::Replace)
        },
    )
    .await?;

    state_store.write(LocalStateStore::mark_personal_blocklist_sagas_committed);
    resume_personal_block_contact_sagas(submitter.http(), state_store, entries).await?;
    Ok(outcome)
}

/// Resume only the already-accepted Contact legs. Keeping this separate from
/// the Account Data write is what makes a tombstone transport failure an exact
/// retry instead of manufacturing a new full-list revision on every tick.
pub(crate) async fn resume_personal_block_contact_sagas(
    http: &arkret_sdk::http_client::Client,
    state_store: &crate::runtime::input::StateStoreHandle,
    entries: &[arkret_models_collaboration::objects::productivity::AccountBlocklistEntry],
) -> anyhow::Result<()> {
    let pending = state_store.read(LocalStateStore::committed_personal_block_sagas);
    if pending.is_empty() {
        return Ok(());
    }
    let now = arkret_canonical::Timestamp::now();
    let accepted_peers = http
        .contacts_list()
        .await?
        .contacts
        .into_iter()
        .filter(|row| row.state == arkret_sdk::ContactState::Accepted)
        .map(|row| row.peer.contact_actor_id().to_string())
        .collect::<std::collections::BTreeSet<_>>();

    for peer in pending {
        if !crate::account_data::requires_contact_tombstone(entries, &peer, now)
            || !accepted_peers.contains(&peer)
        {
            state_store.write(|store| store.complete_personal_block_saga(&peer));
            continue;
        }
        tombstone_contact(http, &peer, true).await?;
        state_store.write(|store| store.complete_personal_block_saga(&peer));
    }
    Ok(())
}

/// Replace a per-account whole value through the canonical CAS binding.
///
/// This is the explicit whole-value replacement strategy: the latest local
/// command remains the candidate after a conflict. Domains with richer merge
/// rules use `update_account_data_with_merge` directly.
pub async fn set_account_data(
    submitter: &EventSubmitter,
    type_key: &str,
    content: Value,
) -> anyhow::Result<Value> {
    update_account_data_with_merge(submitter, type_key, |_| Ok(content.clone())).await
}

/// Delete an account-data entry through the versioned physical-delete binding.
pub async fn delete_account_data(submitter: &EventSubmitter, type_key: &str) -> anyhow::Result<()> {
    delete_account_data_event(submitter, type_key)
        .await
        .map(|_| ())
}

/// Return the exact original Event only after its physical deletion is accepted.
pub(crate) async fn delete_account_data_event(
    submitter: &EventSubmitter,
    type_key: &str,
) -> anyhow::Result<arkret_sdk::Event> {
    let mut snapshot = account_data_snapshot(submitter.http(), type_key).await?;
    let mut persisted = load_pending_account_data_write(type_key).await;
    let mut cas_retries_used = persisted
        .as_ref()
        .map_or(0, |(_, _, state)| state.cas_retries_used);

    for _attempt in 1..=MAX_ACCOUNT_DATA_CAS_ATTEMPTS {
        let event = if let Some((_, _, saved)) = persisted.as_ref()
            && saved.expected_revision == snapshot.revision
            && saved.content.is_none()
        {
            saved.event.clone()
        } else {
            let authored =
                account_data_set_submission(submitter, type_key, None, snapshot.revision).await?;
            let next_pending = consent::PendingAccountDataWrite {
                expected_revision: snapshot.revision,
                cas_retries_used,
                content: None,
                event: authored.clone(),
            };
            let prev_ref = persisted
                .as_ref()
                .map(|(k, b, _)| (k.as_str(), b.as_deref()));
            if let Some((k, raw)) =
                save_pending_account_data_write(type_key, prev_ref, Some(&next_pending)).await?
            {
                persisted = Some((k, Some(raw), next_pending));
            }
            authored
        };
        let body = arkret_wire::ActorPrivateEventSubmitRequestBody::new(event.clone());
        match submitter
            .http()
            .submit_actor_private_event(&submitter.verify_publication(body)?)
            .await
        {
            Ok(arkret_wire::ActorPrivateEventSubmitResponseBody::AccountDataSet {
                revision,
                ..
            }) => {
                let _ = save_pending_account_data_write(type_key, None, None).await;
                anyhow::ensure!(
                    Some(revision) == snapshot.revision.checked_add(1),
                    "account_data delete outcome does not match the accepted Event"
                );
                return Ok(event);
            }
            Ok(_) => anyhow::bail!("account_data delete returned a different Event kind"),
            Err(error) => {
                if !matches!(error, arkret_sdk::http_client::Error::Api { .. }) {
                    return Err(error.into());
                }
                match consent::classify_account_data_conflict(
                    type_key,
                    &event,
                    &error,
                    cas_retries_used,
                )? {
                    consent::AccountDataConflictResolution::InlineSnapshot(current) => {
                        cas_retries_used = cas_retries_used.saturating_add(1);
                        snapshot = current;
                    }
                    consent::AccountDataConflictResolution::FetchViaResourceGet {
                        min_revision,
                    } => {
                        cas_retries_used = cas_retries_used.saturating_add(1);
                        let fetched = account_data_snapshot(submitter.http(), type_key).await?;
                        anyhow::ensure!(
                            fetched.revision >= min_revision,
                            "account_data resource.get returned stale revision below conflict watermark"
                        );
                        snapshot = fetched;
                    }
                    consent::AccountDataConflictResolution::Stop => {
                        let _ = save_pending_account_data_write(type_key, None, None).await;
                        return Err(error.into());
                    }
                }
            }
        }
    }
    let _ = save_pending_account_data_write(type_key, None, None).await;
    anyhow::bail!("account_data delete CAS single-recompute budget exhausted")
}

/// Cancel a scheduled-send plan by deleting its account-data entry through
/// the same CAS binding (spec §4: a plan is principal-private state, so
/// cancellation is the account-data delete, not a shared Event).
pub async fn cancel_scheduled_send_plan(
    submitter: &EventSubmitter,
    scheduled_send_id: &str,
) -> anyhow::Result<()> {
    let key = crate::account_data::scheduled_send_account_data_key(scheduled_send_id)?;
    delete_account_data(submitter, &key).await
}

pub async fn submit_read_cursor_advance(
    submitter: &EventSubmitter,
    marker: &crate::state::ReadMarkerRecord,
) -> anyhow::Result<(arkret_sdk::ActorId, arkret_sdk::ReadCursorMarker)> {
    let authority = submitter.authority()?;
    if crate::mls_api_helpers::principal_core_id(&marker.actor)? != authority.principal_id {
        anyhow::bail!("read marker actor does not belong to the authenticated account");
    }
    // A notification may be read before this device opens its Realm. Event
    // authoring selects the digest suite from the typed Realm identity; the
    // removed Seal frontier is not a signing or acceptance authority.
    let payload = arkret_sdk::ReadCursor {
        read_scope: marker.body.read_scope.clone(),
        position: marker.body.position.clone(),
    };
    // read-receipts.md §6.1: the cursor object carries no `updated_at`. The
    // time this device read the position is carried by the envelope
    // `created_at`, which is why the local marker time is the authoring time.
    let event = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::ReadCursorAdvance,
    >(marker.body.realm_id.clone(), marker.actor.clone(), payload)
    .created_at(marker.updated_at)
    .build_sdk_event("inkson")?;
    let authored = submitter
        .author_independent_events(vec![event.into_intent()])
        .await?;
    let event = authored
        .into_iter()
        .next()
        .map(arkret_sdk::AuthoredEvent::into_event)
        .ok_or_else(|| anyhow::anyhow!("read cursor submission was not authored"))?;
    anyhow::ensure!(
        event.actor_id.as_account_id() == Some(authority),
        "read cursor author changed"
    );
    let actor_id = event.actor_id.clone();
    let expected_id = event.event_id.clone();
    let expected_scope = marker.body.read_scope.clone();
    let expected_realm = marker.body.realm_id.clone();
    let body = arkret_wire::ActorPrivateEventSubmitRequestBody::new(event);
    match submitter
        .http()
        .submit_actor_private_event(&submitter.verify_publication(body)?)
        .await?
    {
        arkret_wire::ActorPrivateEventSubmitResponseBody::ReadCursorAdvance {
            marker,
            accepted_event_id,
        } => {
            anyhow::ensure!(
                accepted_event_id == expected_id
                    && marker.realm_id.as_str() == expected_realm
                    && marker.read_scope == expected_scope,
                "read cursor acknowledgement differs from submitted Event"
            );
            Ok((actor_id, *marker))
        }
        _ => anyhow::bail!("read cursor submit returned a different Event kind"),
    }
}

#[cfg(test)]
mod tests;

mod consent;
#[cfg(test)]
use consent::account_data_conflict_snapshot;
use consent::account_data_set_submission;
pub(crate) use consent::{account_data_snapshot, read_consent_edit, replace_consent};
pub use consent::{request_consent, submit_did_operation};

mod conversations;
#[cfg(test)]
pub(crate) use conversations::direct_conversation_entry;
pub(crate) use conversations::{
    cached_direct_conversation_peer, current_account_from_viewer,
    direct_conversation_client_local_blockers, direct_conversation_coordinates,
    direct_conversation_entry_with_local_blockers, primary_handle_from_viewer,
    set_agent_participation,
};
pub use conversations::{
    consent_cells, create_direct_conversation_from_resolve, direct_conversation_resolve,
    identity_describe, tombstone_contact, update_contact_scopes,
};
#[cfg(test)]
use conversations::{
    direct_conversation_peer_descriptor, founding_evidence_for_resolve,
    preserve_resolved_direct_conversation,
};

mod profile;
pub(crate) use profile::current_principal_for_authority;
pub use profile::{
    contacts, get_invite_receive_policy, resolve_active_account_context, respond_contact,
    respond_contact_with_request_id, set_invite_receive_policy, update_profile,
};
