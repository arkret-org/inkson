//! Current List names disclosed by an authorized endpoint. No historical
//! Event or content key is recovered from this presentation cache.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_crypto::{CurrentListTitle, HistoryGrant, HistoryRequest};
use arkret_sdk::{AccountId, ActorId, DeviceId, EncryptedEnvelope, Hash, RealmId, SpaceId};
use arkret_wire::{CommitStreamRef, CurrentRevision, CurrentSelector, CurrentState};
use garth::mls::content_history::HistoryExchangeVault;

use super::*;
use crate::secure_key_store::SecureKeyStore;

pub(super) struct ListVersion {
    board: SpaceId,
    revision: CurrentRevision,
    digest: Hash,
    envelope: EncryptedEnvelope,
}

pub(super) type Catalog = BTreeMap<SpaceId, ListVersion>;

pub(super) fn catalog(realm: &RealmId, entries: &[CurrentState]) -> Catalog {
    catalog_matching(realm, entries, None)
}

fn catalog_matching(
    realm: &RealmId,
    entries: &[CurrentState],
    selected: Option<&SpaceId>,
) -> Catalog {
    let mut boards = BTreeSet::new();
    let mut parents = BTreeMap::new();
    let mut lists = Vec::new();
    for row in entries {
        let CurrentState::Value {
            selector,
            source_stream_ref: CommitStreamRef::Realm { realm_id },
            revision,
            value,
        } = row
        else {
            continue;
        };
        if realm_id != realm {
            continue;
        }
        match selector {
            CurrentSelector::Space { space_id }
                if value["realm_id"].as_str() == Some(realm.as_str())
                    && value["id"].as_str() == Some(space_id.as_str())
                    && value["state"].as_str() != Some("tombstoned") =>
            {
                match value["kind"].as_str() {
                    Some("board") => {
                        boards.insert(space_id);
                    }
                    Some("list")
                        if selected.is_none_or(|id| id == space_id)
                            && !value["encrypted_metadata"].is_null() =>
                    {
                        lists.push((space_id, revision, &value["encrypted_metadata"]));
                    }
                    _ => {}
                }
            }
            CurrentSelector::SpaceParent { space_id }
                if selected.is_none_or(|id| id == space_id) =>
            {
                if let Some(parent) = value["parent_space_id"]
                    .as_str()
                    .and_then(|id| SpaceId::new(id).ok())
                {
                    parents.insert(space_id, parent);
                }
            }
            _ => {}
        }
    }
    lists
        .into_iter()
        .filter_map(|(id, revision, cipher)| {
            let board = parents.get(id).filter(|board| boards.contains(board))?;
            let envelope = serde_json::from_value(cipher.clone()).ok()?;
            let digest = Hash::new(arkret_sdk::canonical::canonical_sha256(cipher).ok()?).ok()?;
            Some((
                id.clone(),
                ListVersion {
                    board: board.clone(),
                    revision: revision.clone(),
                    digest,
                    envelope,
                },
            ))
        })
        .collect()
}

impl ListVersion {
    fn matches(&self, title: &CurrentListTitle) -> bool {
        self.revision == title.revision
            && self.board == title.board_space_id
            && self.digest == title.metadata_digest
    }

    fn key(
        &self,
        vault: &HistoryExchangeVault<'_>,
        realm: &RealmId,
        list: &SpaceId,
    ) -> anyhow::Result<String> {
        Ok(vault.list_title_key(realm, &self.board, list, &self.revision, &self.digest)?)
    }
}

pub(crate) fn cached_title(
    store: &crate::state::LocalStateStore,
    realm: &str,
    id: &str,
    account: &AccountId,
    device: &DeviceId,
) -> Option<String> {
    let active = crate::secure_key_store::active_device_seed_scope()?;
    if &active.authority != account
        || &active.device_id != device
        || store.active_authority().as_ref() != Some(account)
        || store.account_scope_read_denied(realm)
        || store.current_product_view_stamp(realm).is_none()
    {
        return None;
    }
    let view = store.current_product_view()?;
    let actor = ActorId::account(account.clone());
    if view.realm_id != realm || !view.complete_joined_members().ok()??.contains(&actor) {
        return None;
    }
    let realm = RealmId::new(realm).ok()?;
    let list = SpaceId::new(id).ok()?;
    let version = catalog_matching(&realm, &view.entries, Some(&list)).remove(&list)?;
    let endpoint = arkret_sdk::MlsWelcomeRecipientEndpoint::Device {
        device_id: device.clone(),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let vault = HistoryExchangeVault::new(secure.as_ref(), &actor, &endpoint);
    let key = version.key(&vault, &realm, &list).ok()?;
    let bytes = secure.get_secret_bytes(&key).ok()??;
    String::from_utf8(bytes.as_slice().to_vec()).ok()
}

pub(super) async fn missing(
    state: &StateStoreHandle,
    realm: &RealmId,
    catalog: &Catalog,
    active: &crate::secure_key_store::ActiveDeviceSeedScope,
    secure: &dyn SecureKeyStore,
    vault: &HistoryExchangeVault<'_>,
) -> anyhow::Result<Vec<SpaceId>> {
    let mut missing = Vec::new();
    for (list, version) in catalog {
        let key = version.key(vault, realm, list)?;
        if let Some(bytes) = secure.read_secret_bytes_durable(&key).await? {
            // Another tab may have accepted the grant after this tab loaded its cache.
            if secure.get_secret_bytes(&key)?.is_none() {
                secure
                    .compare_exchange_secret_bytes_durable(
                        &key,
                        Some(bytes.as_slice()),
                        bytes.as_slice(),
                    )
                    .await?;
            }
            continue;
        }
        let readable = state.read(|store| {
            crate::identity::metadata::open_metadata(
                store,
                realm.as_str(),
                list.as_str(),
                &version.envelope,
                &active.authority,
                &active.device_id,
            )
            .is_some()
        });
        if !readable {
            missing.push(list.clone());
        }
    }
    Ok(missing)
}

pub(super) async fn request(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    vault: &HistoryExchangeVault<'_>,
    scope: &ScopeRef,
    recipient: &arkret_models_crypto::ContentEndpoint,
    ids: &[SpaceId],
    cut: &CommittedEventRef,
    controls: &[CommittedEventFullView],
) -> anyhow::Result<()> {
    let selected = vault.for_list_selection(ids);
    pending::expire_request(&selected, scope, crate::clock::now_utc()).await?;
    let old = selected.request(scope).await?;
    let pending = if let Some(old) = old.filter(|old| {
        old.has_private_key()
            && old.event().as_mls_history_request().is_ok_and(|r| {
                r.recipient == *recipient && r.current_list_space_ids.as_deref() == Some(ids)
            })
    }) {
        old
    } else {
        let keys = arkret_crypto::hpke::generate_x25519_keypair()?;
        let payload = HistoryRequest {
            current_list_space_ids: Some(ids.to_vec()),
            recipient: recipient.clone(),
            recipient_hpke_key_base64url: arkret_sdk::canonical::base64url_encode(
                keys.public_key(),
            ),
            history_cut: cut.clone(),
            expires_at: crate::clock::now_utc_millis() + chrono::Duration::seconds(900),
        };
        let op = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::MlsHistoryRequest,
        >(scope.clone(), recipient.actor_id.clone(), payload)
        .build_sdk_event("inkson")?;
        let active = require_reader(source, state)?;
        let event = crate::event_submit::EventSubmitter::new(source.http_client()?)
            .with_state_store(state.clone())
            .with_authority(active.authority)
            .author_for_direct_submission(&op)
            .await?;
        selected
            .freeze_request(
                PendingHistoryRequest::new(event.event().clone(), keys.private_key())?,
                crate::clock::now_utc(),
            )
            .await?
    };
    if !controls
        .iter()
        .any(|full| full.event.event_id == pending.event().event_id)
    {
        publish(source, state, pending.event()).await?;
    }
    Ok(())
}

pub(super) async fn grant(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    vault: &HistoryExchangeVault<'_>,
    realm: &RealmId,
    catalog: &Catalog,
    original: &Event,
    request: &HistoryRequest,
    controls: &[CommittedEventFullView],
) -> anyhow::Result<()> {
    let active = require_reader(source, state)?;
    let frozen = if let Some(old) = vault.frozen_grant(&original.event_id, &[], None).await? {
        old
    } else {
        let mut rows = Vec::new();
        for list in request.current_list_space_ids.iter().flatten() {
            let Some(version) = catalog.get(list) else {
                continue;
            };
            let title = state
                .read(|store| {
                    crate::identity::metadata::open_metadata(
                        store,
                        realm.as_str(),
                        list.as_str(),
                        &version.envelope,
                        &active.authority,
                        &active.device_id,
                    )
                })
                .and_then(|meta| meta["title"].as_str().map(str::to_owned));
            let Some(title) = title else { continue };
            let row = CurrentListTitle {
                space_id: list.clone(),
                board_space_id: version.board.clone(),
                revision: version.revision.clone(),
                metadata_digest: version.digest.clone(),
                title,
            };
            rows.push(row);
            // Keep the complete HPKE pack below its wire bound, including JSON escaping.
            if arkret_sdk::canonical::canonical_json_bytes(&rows)?.len() + 48 > 65536 {
                rows.pop();
                break;
            }
        }
        if rows.is_empty() {
            return Ok(());
        }
        let mut grant = HistoryGrant {
            recipient: request.recipient.clone(),
            recipient_hpke_key_base64url: request.recipient_hpke_key_base64url.clone(),
            recipient_key_event_ref: original.event_id.clone(),
            history_cut: request.history_cut.clone(),
            expires_at: request.expires_at,
            entries: Vec::new(),
            sealed_list_titles_base64url: None,
        };
        grant.sealed_list_titles_base64url = Some(
            arkret_crypto::content_history::seal_list_titles(&grant, request, &rows)?,
        );
        grant.validate_for_request(&original.event_id, request)?;
        let op = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::MlsHistoryGrant,
        >(
            original.scope_ref.clone(),
            ActorId::account(active.authority.clone()),
            grant,
        )
        .build_sdk_event("inkson")?;
        let event = crate::event_submit::EventSubmitter::new(source.http_client()?)
            .with_state_store(state.clone())
            .with_authority(active.authority)
            .author_for_direct_submission(&op)
            .await?;
        vault
            .frozen_grant(&original.event_id, &[], Some(event.event()))
            .await?
            .ok_or_else(|| anyhow::anyhow!("List title grant was not retained"))?
    };
    if !controls
        .iter()
        .any(|full| full.event.event_id == frozen.event_id)
    {
        publish(source, state, &frozen).await?;
    }
    Ok(())
}

pub(super) async fn receive(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    realm: &RealmId,
    catalog: &Catalog,
    grant: &HistoryGrant,
    vault: &HistoryExchangeVault<'_>,
    secure: &dyn SecureKeyStore,
) -> anyhow::Result<bool> {
    let original = garth::own_station_results::read_window_dependency_by_event_id(
        source,
        &grant.recipient_key_event_ref,
    )
    .await?;
    let event = &original.full()?.event;
    let request = event.as_mls_history_request()?;
    let Some(ids) = &request.current_list_space_ids else {
        return Ok(false);
    };
    let selected = vault.for_list_selection(ids);
    let Some(pending) = selected.request(&event.scope_ref).await? else {
        return Ok(false);
    };
    if pending.event() != event || !pending.has_private_key() {
        return Ok(false);
    }
    current_endpoint(source, &grant.recipient).await?;
    let rows = pending.open_list_titles(grant, crate::clock::now_utc())?;
    let mut changed = false;
    let complete_reply = rows.len() == ids.len();
    for row in rows {
        let Some(version) = catalog
            .get(&row.space_id)
            .filter(|version| version.matches(&row))
        else {
            continue;
        };
        let key = version.key(vault, realm, &row.space_id)?;
        let previous = secure.read_secret_bytes_durable(&key).await?;
        let active = require_reader(source, state)?;
        anyhow::ensure!(
            grant.recipient.actor_id == ActorId::account(active.authority)
                && grant.recipient.endpoint
                    == (arkret_sdk::MlsWelcomeRecipientEndpoint::Device {
                        device_id: active.device_id
                    }),
            "current List title recipient changed"
        );
        if previous.is_none() {
            changed |= secure
                .compare_exchange_secret_bytes_durable(&key, None, row.title.as_bytes())
                .await?;
        }
    }
    // A complete but stale response must also allow a fresh request for the new revision.
    if complete_reply {
        selected
            .consume_request(&event.scope_ref, &event.event_id)
            .await?;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn title_is_usable_only_for_current_cipher_revision_and_board() {
        let realm = RealmId::new("ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6").unwrap();
        let id = |seed| {
            SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [seed; 32],
            ))
        };
        let (board, list) = (id(1), id(2));
        let rev = CurrentRevision {
            commit_id: arkret_sdk::RealmCommitId::from_digest([5; 32]),
            stream_position: 5,
        };
        let row = |selector, value| CurrentState::Value {
            selector,
            value,
            revision: rev.clone(),
            source_stream_ref: CommitStreamRef::Realm {
                realm_id: realm.clone(),
            },
        };
        let fx =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let envelope = &fx["kat"]["envelope"];
        let entries = vec![
            row(
                CurrentSelector::Space {
                    space_id: board.clone(),
                },
                json!({"id":board,"realm_id":realm,"kind":"board"}),
            ),
            row(
                CurrentSelector::Space {
                    space_id: list.clone(),
                },
                json!({"id":list,"realm_id":realm,"kind":"list","encrypted_metadata":envelope}),
            ),
            row(
                CurrentSelector::SpaceParent {
                    space_id: list.clone(),
                },
                json!({"parent_space_id":board}),
            ),
        ];
        let version = catalog(&realm, &entries).remove(&list).unwrap();
        let title = CurrentListTitle {
            space_id: list.clone(),
            board_space_id: board.clone(),
            revision: rev.clone(),
            metadata_digest: Hash::new(arkret_sdk::canonical::canonical_sha256(envelope).unwrap())
                .unwrap(),
            title: "Ready".into(),
        };
        assert!(version.matches(&title));
        let mut changed = title.clone();
        changed.board_space_id = id(3);
        assert!(!version.matches(&changed));
        changed = title.clone();
        changed.revision.stream_position += 1;
        assert!(!version.matches(&changed));
        changed = title;
        changed.metadata_digest =
            Hash::new(arkret_sdk::canonical::sha256_digest("different envelope")).unwrap();
        assert!(!version.matches(&changed));
        assert!(catalog(&realm, &entries[..2]).is_empty());
        let mut removed = entries;
        let CurrentState::Value { value, .. } = &mut removed[1];
        value["state"] = json!("tombstoned");
        assert!(catalog(&realm, &removed).is_empty());
    }
}
