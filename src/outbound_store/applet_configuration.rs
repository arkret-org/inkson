//! Account-private Applet intents share the existing durable outbound vault.

use arkret_models_applet::AppletConfigurationResponseBody;
use garth::applet_configuration as journal;
pub(crate) use journal::ConfigurationRecord;

use super::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use arkret_models_applet::{
        AppletConfigurationAdmissionStatus as Status, AppletConfigurationIntent,
    };

    use super::*;

    fn original() -> ConfigurationRecord {
        ConfigurationRecord {
            authority: arkret_sdk::AccountId::new(
                "ak:did_core:web:admin.example".parse().unwrap(),
                "ak:did_core:web:account.example".parse().unwrap(),
            ),
            applet_id: "ak:applet:01904100-0000-7000-8000-000000000011"
                .parse()
                .unwrap(),
            intent: AppletConfigurationIntent {
                request_id: arkret_wire::new_prefixed_uuid7("ak:request:")
                    .parse()
                    .unwrap(),
                service_id: "ak:did_core:web:applet.example".parse().unwrap(),
                effective_scope: arkret_sdk::ScopeRef::realm(arkret_sdk::RealmId::from_event_id(
                    &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [71; 32]),
                )),
                selection: arkret_models_applet::AppletConfigurationSelection::NewBot {
                    display_name: Some("Helper".into()),
                },
            },
            outcome: None,
        }
    }

    #[tokio::test]
    async fn cold_retry_retains_original_and_other_service_has_independent_intent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outbound.json");
        let candidate = original();
        let store = InksonOutboundStore::for_test_path(path.clone());
        let frozen = store
            .freeze_applet_configuration(candidate.clone())
            .await
            .unwrap();
        drop(store);
        let store = InksonOutboundStore::for_test_path(path);
        let retry = store.freeze_applet_configuration(original()).await.unwrap();
        assert_eq!(retry.intent.request_id, frozen.intent.request_id);
        let mut conflict = original();
        conflict.intent.selection = arkret_models_applet::AppletConfigurationSelection::NewBot {
            display_name: Some("Another".into()),
        };
        assert!(store.freeze_applet_configuration(conflict).await.is_err());
        let mut other = original();
        other.intent.service_id = "ak:did_core:web:other-applet.example".parse().unwrap();
        store.freeze_applet_configuration(other).await.unwrap();
        assert_eq!(
            store
                .pending_applet_configurations(&candidate.authority)
                .await
                .unwrap()
                .len(),
            2
        );
        let outcome = AppletConfigurationResponseBody {
            request_id: frozen.intent.request_id.clone(),
            intent_digest: format!("sha256:{}", "7".repeat(64)).parse().unwrap(),
            source_response_body: None,
            admission_status: Status::Cancelled,
        };
        let final_record = store
            .retain_applet_configuration_outcome(&frozen, outcome.clone())
            .await
            .unwrap();
        assert!(!final_record.pending());
        let mut stale = outcome;
        stale.admission_status = Status::Pending;
        assert!(
            !store
                .retain_applet_configuration_outcome(&frozen, stale)
                .await
                .unwrap()
                .pending()
        );
        let mut wrong_account = candidate.authority.clone();
        wrong_account.station_id = "ak:did_core:web:wrong.example".parse().unwrap();
        assert!(
            store
                .pending_applet_configurations(&wrong_account)
                .await
                .is_err()
        );
    }
}

impl InksonOutboundStore {
    fn check_configuration_owner(&self, authority: &arkret_sdk::AccountId) -> garth::Result<()> {
        if self.account_id().is_some_and(|owner| owner != authority) {
            return Err(garth::Error::Storage(
                "Applet intent belongs to another Account vault".into(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn pending_applet_configurations(
        &self,
        authority: &arkret_sdk::AccountId,
    ) -> garth::Result<Vec<ConfigurationRecord>> {
        self.check_configuration_owner(authority)?;
        self.mutate_state(|state| journal::pending_for(&state.applet_configurations, authority))
            .await
    }

    pub(crate) async fn freeze_applet_configuration(
        &self,
        candidate: ConfigurationRecord,
    ) -> garth::Result<ConfigurationRecord> {
        self.check_configuration_owner(&candidate.authority)?;
        self.mutate_state(|state| journal::freeze(&mut state.applet_configurations, candidate))
            .await
    }

    pub(crate) async fn retain_applet_configuration_outcome(
        &self,
        original: &ConfigurationRecord,
        outcome: AppletConfigurationResponseBody,
    ) -> garth::Result<ConfigurationRecord> {
        self.check_configuration_owner(&original.authority)?;
        self.mutate_state(|state| {
            journal::retain(&mut state.applet_configurations, original, outcome)
        })
        .await
    }
}
