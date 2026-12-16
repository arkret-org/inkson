//! The selected private stream has a separate signed authority clock.
//! A replayable history head alone cannot enable new collaboration.
use arkret_models_collaboration::sidecar::SidecarAudienceState;
use arkret_sdk::{AccountId, StreamRef};

pub(crate) fn same_audience(left: &SidecarAudienceState, right: &SidecarAudienceState) -> bool {
    left.realm_id == right.realm_id
        && left.governance_station_id == right.governance_station_id
        && left.audience_revision == right.audience_revision
        && left.participant_authority_digest == right.participant_authority_digest
        && left.confirmation_pending == right.confirmation_pending
        && left.encryption_mode == right.encryption_mode
}

pub(crate) struct VerifiedAudience {
    state: SidecarAudienceState,
    refreshed: bool,
}

impl VerifiedAudience {
    pub(crate) fn state(&self) -> &SidecarAudienceState {
        &self.state
    }

    pub(crate) fn check_previous(&self, previous: &SidecarAudienceState) -> garth::Result<()> {
        if self.refreshed {
            garth::check_sidecar_audience_refresh(previous, &self.state)
        } else {
            garth::check_sidecar_audience_successor(previous, &self.state)
        }
    }

    fn authenticate(
        owner: &AccountId,
        stream: &StreamRef,
        state: &SidecarAudienceState,
        resolution: &arkret_sdk::AuthenticatedServiceResolution,
    ) -> garth::Result<Self> {
        garth::verify_sidecar_audience_state(state, stream, &owner.station_id, resolution, None)?;
        Ok(Self {
            state: state.clone(),
            refreshed: false,
        })
    }

    pub(crate) async fn window(
        http: &arkret_sdk::http_client::Client,
        owner: &AccountId,
        stream: &StreamRef,
        state: &SidecarAudienceState,
        previous: Option<&SidecarAudienceState>,
    ) -> garth::Result<Self> {
        let home = &owner.station_id;
        let resolution = http.open_service_resolution(home).await?;
        let mut proof = Self::authenticate(owner, stream, state, &resolution)?;
        if let Some(previous) = previous {
            garth::check_sidecar_audience_refresh(previous, state)?;
            if garth::check_sidecar_audience_successor(previous, state).is_err() {
                // A skipped revision needs independent current access. A newer
                // View cannot be mixed with this window or authorize its cursor.
                let view = http.sidecar_get(&state.realm_id).await?;
                view.validate()
                    .map_err(|e| garth::Error::Protocol(e.to_string()))?;
                garth::verify_sidecar_audience_state(
                    &view.audience_state,
                    stream,
                    home,
                    &resolution,
                    None,
                )?;
                if &view.sidecar.controller_account_id != owner
                    || !same_audience(&view.audience_state, state)
                {
                    return Err(garth::Error::AuthorityCutBehind);
                }
                proof.refreshed = true;
            }
        }
        Ok(proof)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use arkret_models_collaboration::sidecar::{SidecarAudienceUnsigned, SidecarEncryptionMode};

    use super::*;
    use crate::state::LocalStateStore;

    #[test]
    fn audience_only_window_is_signed_home_bound_and_revocable_across_restart() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
        let multibase =
            arkret_sdk::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
        let did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
        let home = arkret_wire::project_did_to_core_id(&did).unwrap();
        let method = format!("{did}#{multibase}");
        let now = crate::clock::now_utc_millis();
        let resolution = arkret_identity::build_authenticated_did_key_service_resolution(
            home.clone(),
            "station".to_owned(),
            did,
            now,
        )
        .unwrap();
        let account = crate::test_support::AccountFixture::new("did:web:alice.example")
            .station(home.as_str())
            .build();
        let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [9; 32],
        ));
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let sign = |revision, pending| {
            let unsigned = SidecarAudienceUnsigned {
                realm_id: realm.clone(),
                participant_authority_digest: arkret_sdk::Hash::new(
                    arkret_sdk::canonical::sha256_digest(b"readers"),
                )
                .unwrap(),
                audience_revision: revision,
                confirmation_pending: pending,
                encryption_mode: SidecarEncryptionMode::PlaintextAllowed,
                governance_station_id: home.clone(),
                issued_at: now,
            };
            let signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
                &[77; 32],
                &method,
                &unsigned.signing_bytes().unwrap(),
            )
            .unwrap();
            unsigned.signed(signature)
        };
        let verify = |state: &SidecarAudienceState| {
            VerifiedAudience::authenticate(&account.authority, &stream, state, &resolution)
        };
        let first = sign(1, false);
        let frame: arkret_sdk::sync::AccountSubscribeFrame = serde_json::from_value(serde_json::json!({
            "kind": "delta", "cursor": "ak:cursor:Yg",
            "sidecar_windows":[{"window":{
                "stream_ref": stream, "head_commit_ref": arkret_wire::StreamCommitId::from_digest([42;32]),
                "next_position": 8, "limited": true, "max_window_event_count": 2,
                "complete": true, "preview_only": true
            },"committed_events":[],"audience_state":first}]
        })).unwrap();
        frame.validate().unwrap();
        let first_proof = verify(
            frame.sidecar_windows.as_ref().unwrap()[0]
                .audience_state
                .as_ref()
                .unwrap(),
        )
        .unwrap();
        let main = arkret_sdk::StrandId::from_event_id(&realm.event_id());
        let binding = crate::sidecar::tests::request_binding();
        let message = |audience| {
            crate::views::chat::model::sidecar_plaintext_message_intent(
                &main,
                arkret_sdk::ContentBlock::text("private"),
                binding.clone(),
                audience,
            )
        };
        let payload = message(first_proof.state()).unwrap().payload();
        assert_eq!(payload.strand_id, Some(main.clone()));
        assert_eq!(payload.audience_revision, Some(1));
        assert_eq!(
            payload.participant_authority_digest.as_ref(),
            Some(&first.participant_authority_digest)
        );
        assert_eq!(
            payload.metadata.unwrap().sidecar_exchange_binding.as_ref(),
            Some(&binding)
        );
        assert!(message(&sign(2, true)).is_err());

        let mut tampered = first.clone();
        tampered.audience_revision += 1;
        assert!(verify(&tampered).is_err());
        let other = crate::test_support::authority("did:web:alice.example");
        assert!(VerifiedAudience::authenticate(&other, &stream, &first, &resolution).is_err());
        assert!(
            VerifiedAudience::authenticate(
                &account.authority,
                &StreamRef::RealmControl {
                    realm_id: realm.clone()
                },
                &first,
                &resolution
            )
            .is_err()
        );

        let temp = tempfile::tempdir().unwrap();
        let open = || {
            let mut store = LocalStateStore::with_path(temp.path().join("account.json"));
            store.switch_active_account(&account).unwrap();
            store
        };
        let mut store = open();
        let id = realm.as_str();
        let install = |store: &mut LocalStateStore, state: &VerifiedAudience| {
            store.verified_projection_transaction(|s| s.stage_sidecar_audience(state))
        };
        install(&mut store, &first_proof).unwrap();
        assert!(store.live_sidecar_audience(id).is_none());
        let subscription = std::sync::Arc::new(());
        store.publish_sidecar_audience(&first_proof, &account.authority, &subscription);
        assert_eq!(store.live_sidecar_audience(id), Some(&first));
        drop(subscription);
        assert!(store.live_sidecar_audience(id).is_none());
        drop(store);

        let mut store = open();
        assert_eq!(store.observed_sidecar_audience(id), Some(first.clone()));
        assert!(store.live_sidecar_audience(id).is_none());
        let subscription = std::sync::Arc::new(());
        let pending = verify(&sign(2, true)).unwrap();
        install(&mut store, &pending).unwrap();
        store.publish_sidecar_audience(&pending, &account.authority, &subscription);
        assert!(store.live_sidecar_audience(id).is_none());
        let confirmed = verify(&sign(2, false)).unwrap();
        install(&mut store, &confirmed).unwrap();
        store.publish_sidecar_audience(&confirmed, &account.authority, &subscription);
        assert_eq!(store.live_sidecar_audience(id), Some(confirmed.state()));
        store.suspend_sidecar_audience(Some(id));
        assert!(store.live_sidecar_audience(id).is_none());
        let restored = verify(&sign(3, false)).unwrap();
        assert!(install(&mut store, &pending).is_err());
        assert!(install(&mut store, &first_proof).is_err());
        assert!(install(&mut store, &verify(&sign(4, false)).unwrap()).is_err());
        assert_eq!(
            store.observed_sidecar_audience(id).as_ref(),
            Some(confirmed.state())
        );
        install(&mut store, &restored).unwrap();
        store.publish_sidecar_audience(&restored, &account.authority, &subscription);
        assert_eq!(store.live_sidecar_audience(id), Some(restored.state()));
    }
}
