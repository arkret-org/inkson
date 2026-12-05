//! Administrator intent goes through the authenticated account Station.

use arkret_models_integration::{
    AppletConfigurationAdmissionStatus, AppletConfigurationCommand, AppletConfigurationIntent,
    AppletConfigurationSelection,
};

use super::*;
use crate::outbound_store::applet_configuration::ConfigurationRecord;
use crate::outbound_store::{InksonOutboundStore, OutboundLane};

async fn submit(
    base: &str,
    token: String,
    original: ConfigurationRecord,
    command: AppletConfigurationCommand,
    signatures: String,
) -> anyhow::Result<ConfigurationRecord> {
    with_event_submitter(base, token, |submitter| async move {
        anyhow::ensure!(
            submitter.authority()? == &original.authority,
            "active Account changed before Applet configuration"
        );
        let mut request = original.request(command);
        if !signatures.trim().is_empty() {
            request.approval_signatures = Some(serde_json::from_str(signatures.trim())?);
        }
        request.validate()?;
        let outcome = submitter
            .http()
            .applet_configuration_submit(&original.applet_id, &request)
            .await?;
        let store = InksonOutboundStore::open(&original.authority, OutboundLane::Standard)?;
        Ok(store
            .retain_applet_configuration_outcome(&original, outcome)
            .await?)
    })
    .await
    .map_err(|error| anyhow::anyhow!(error.display()))
}

fn outcome_label(record: &ConfigurationRecord) -> String {
    let key = match record
        .outcome
        .as_ref()
        .map(|outcome| outcome.admission_status)
    {
        Some(AppletConfigurationAdmissionStatus::Accepted) => "applets.configure_accepted",
        Some(AppletConfigurationAdmissionStatus::Denied) => "applets.configure_denied",
        Some(AppletConfigurationAdmissionStatus::Cancelled) => "applets.configure_cancelled",
        _ => "applets.configure_pending",
    };
    tr(key)
}

#[derive(Clone)]
struct ConfigurationState {
    context: Rc<InksonContext>,
    owner: glory::ui::WeakScope,
    realm_id: String,
    applet_id: String,
    service_id: String,
    name: Cage<String>,
    existing: Cage<bool>,
    actor: Cage<String>,
    signatures: Cage<String>,
    busy: Cage<bool>,
    ready: Cage<bool>,
    pending: Cage<Option<ConfigurationRecord>>,
    feedback: Cage<String>,
}
impl ConfigurationState {
    fn create(self) {
        self.signatures.revise(String::clear);
        let owner = self.owner.clone();
        let context = self.context.clone();
        let active_account = context.active_account;
        let token = context.token;
        let base = context.base_url.get_untracked();
        let realm_id = self.realm_id.clone();
        let applet_id = self.applet_id.clone();
        let service_id = self.service_id.clone();
        let name = self.name;
        let busy = self.busy;
        let _ready = self.ready;
        let pending = self.pending;
        let feedback = self.feedback;
        let handler = {
            let base = base.clone();
            move |_| {
                let Some(account) = active_account.get().map(|account| account.authority) else {
                    return;
                };
                let intent = (|| -> anyhow::Result<_> {
                    let scope = applet_effective_scope(&realm_id).map_err(anyhow::Error::msg)?;
                    let label = name.get().trim().to_owned();
                    let selection = if self.existing.get() {
                        AppletConfigurationSelection::ExistingRealmActor {
                            actor_id: arkret_sdk::ActorId::realm(arkret_wire::RealmActorId {
                                realm_id: scope.realm_id().clone(),
                                principal_id: self.actor.get().trim().parse()?,
                            }),
                        }
                    } else {
                        AppletConfigurationSelection::NewBot {
                            display_name: (!label.is_empty()).then_some(label),
                        }
                    };
                    Ok(ConfigurationRecord {
                        authority: account,
                        applet_id: applet_id.parse()?,
                        intent: AppletConfigurationIntent {
                            request_id: arkret_wire::new_prefixed_uuid7("ak:request:").parse()?,
                            service_id: service_id.parse()?,
                            effective_scope: scope,
                            selection,
                        },
                        outcome: None,
                    })
                })();
                let record = match intent {
                    Ok(record) => record,
                    Err(error) => {
                        feedback.revise(|value| {
                            *value = error.to_string();
                        });
                        return;
                    }
                };
                let base = base.clone();
                let credential = token.get();
                busy.revise(|value| {
                    *value = true;
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                        let expected_account = record.authority.clone();
                        let result = async {
                            let store = InksonOutboundStore::open(
                                &record.authority,
                                OutboundLane::Standard,
                            )?;
                            let original = store.freeze_applet_configuration(record).await?;
                            if active_account
                                .get()
                                .map(|account| account.authority)
                                .as_ref()
                                != Some(&expected_account)
                            {
                                anyhow::bail!(
                                    "active Account changed before configuration delivery"
                                );
                            }
                            if owner.upgrade().is_some() {
                                pending.revise(|value| *value = Some(original.clone()));
                            }
                            submit(
                                &base,
                                credential,
                                original,
                                AppletConfigurationCommand::Configure,
                                String::new(),
                            )
                            .await
                        }
                        .await;
                        if owner.upgrade().is_none()
                            || active_account
                                .get()
                                .map(|account| account.authority)
                                .as_ref()
                                != Some(&expected_account)
                        {
                            return;
                        }
                        match result {
                            Ok(record) => {
                                feedback.revise(|value| {
                                    *value = outcome_label(&record);
                                });
                                pending.revise(|value| {
                                    *value = record.pending().then_some(record);
                                });
                            }
                            Err(error) => feedback.revise(|value| {
                                *value = error.to_string();
                            }),
                        }
                        busy.revise(|value| {
                            *value = false;
                        });
                    });
                };
            }
        };
        handler(());
    }
    fn command(self, original: ConfigurationRecord, command: AppletConfigurationCommand) {
        let owner = self.owner.clone();
        let context = self.context.clone();
        let active_account = context.active_account;
        let token = context.token;
        let base = context.base_url.get_untracked();
        let _realm_id = self.realm_id.clone();
        let _applet_id = self.applet_id.clone();
        let _service_id = self.service_id.clone();
        let _name = self.name;
        let busy = self.busy;
        let _ready = self.ready;
        let pending = self.pending;
        let feedback = self.feedback;
        let handler = {
            let base = base.clone();
            let original = original.clone();
            move |_| {
                let base = base.clone();
                let original = original.clone();
                let signatures = if command == AppletConfigurationCommand::Configure {
                    self.signatures.get()
                } else {
                    String::new()
                };
                let credential = token.get();
                busy.revise(|value| {
                    *value = true;
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                        let expected_account = original.authority.clone();
                        let result = submit(&base, credential, original, command, signatures).await;
                        if owner.upgrade().is_none()
                            || active_account
                                .get()
                                .map(|account| account.authority)
                                .as_ref()
                                != Some(&expected_account)
                        {
                            return;
                        }
                        match result {
                            Ok(record) => {
                                feedback.revise(|value| {
                                    *value = outcome_label(&record);
                                });
                                pending.revise(|value| {
                                    *value = record.pending().then_some(record);
                                });
                            }
                            Err(error) => feedback.revise(|value| {
                                *value = error.to_string();
                            }),
                        }
                        busy.revise(|value| {
                            *value = false;
                        });
                    });
                };
            }
        };
        handler(());
    }
}
pub(super) fn page(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    applet_id: String,
    service_id: String,
) -> View {
    let state = ConfigurationState {
        context: context.clone(),
        owner: scope.downgrade(),
        realm_id: realm_id.clone(),
        applet_id: applet_id.clone(),
        service_id: service_id.clone(),
        name: scope.cage(String::new()),
        existing: scope.cage(false),
        actor: scope.cage(String::new()),
        signatures: scope.cage(String::new()),
        busy: scope.cage(false),
        ready: scope.cage(false),
        pending: scope.cage(None),
        feedback: scope.cage(String::new()),
    };
    let name = state.name;
    let existing = state.existing;
    let actor = state.actor;
    let signatures = state.signatures;
    let busy = state.busy;
    let ready = state.ready;
    let pending = state.pending;
    let feedback = state.feedback;
    let active_account = context.active_account;
    let _token = context.token;
    let load_applet = applet_id.clone();
    let load_service = service_id.clone();
    let load_realm = crate::operation::trim_realm_id(&realm_id);
    let load_context = context.clone();
    let row_owner = scope.downgrade();
    scope.effect(move || {
        let account = active_account.get().map(|account| account.authority);
        let applet = load_applet.clone();
        let service = load_service.clone();
        let realm = load_realm.clone();
        ready.revise(|value| {
            *value = false;
        });
        busy.revise(|value| {
            *value = false;
        });
        feedback.revise(|value| {
            *value = String::new();
        });
        name.revise(|value| {
            *value = String::new();
        });
        pending.revise(|value| {
            *value = None;
        });
        {
            let owner = row_owner.clone();
            let task_owner = load_context.clone();
            let _ = task_owner.spawn(async move {
                let expected_account = account.clone();
                let result = async {
                    let account =
                        account.ok_or_else(|| anyhow::anyhow!("active Account unavailable"))?;
                    let store = InksonOutboundStore::open(&account, OutboundLane::Standard)?;
                    let records = store.pending_applet_configurations(&account).await?;
                    Ok::<_, anyhow::Error>(records.into_iter().find(|record| {
                        record.applet_id.as_str() == applet
                            && record.intent.service_id.as_str() == service
                            && record.intent.effective_scope.realm_id().as_str() == realm
                    }))
                }
                .await;
                if owner.upgrade().is_none()
                    || active_account.get().map(|account| account.authority) != expected_account
                {
                    return;
                }
                match result {
                    Ok(record) => {
                        if let Some(record) = &record {
                            match &record.intent.selection {
                                AppletConfigurationSelection::NewBot { display_name } => {
                                    name.revise(|v| *v = display_name.clone().unwrap_or_default())
                                }
                                AppletConfigurationSelection::ExistingRealmActor { actor_id } => {
                                    existing.revise(|v| *v = true);
                                    actor.revise(|v| {
                                        *v = actor_id.signing_principal_id().to_string()
                                    });
                                }
                            }
                        }
                        pending.revise(|value| {
                            *value = record;
                        });
                        ready.revise(|value| {
                            *value = true;
                        });
                    }
                    Err(error) => feedback.revise(|value| {
                        *value = error.to_string();
                    }),
                }
            });
        };
    });

    let editable = scope.bond(move || !busy.get() && pending.get().is_none());
    let create_enabled = scope.bond(move || ready.get() && !busy.get() && pending.get().is_none());
    let st = state.clone();
    let create_context = context.clone();
    let create = reactive(existing, move |scope, existing| {
        let st = st.clone();
        action(
            scope,
            create_context.clone(),
            "applet-create-bot",
            if existing {
                "applets.configure_actor"
            } else {
                "applets.create_bot"
            },
            "secondary",
            create_enabled,
            move || st.clone().create(),
        )
    });
    let st = state.clone();
    let commands = reactive(pending, move |scope, record| {
        let Some(record) = record else {
            return empty();
        };
        let mut children = vec![paragraph("muted", tr("applets.configure_pending"))];
        if let Some(review) = record
            .outcome
            .as_ref()
            .and_then(|outcome| outcome.review_request_id.as_ref())
        {
            children.push(paragraph(
                "mono",
                applet_value_label("applets.review_id", &review.to_string()),
            ));
            if let Some(event) = record
                .outcome
                .as_ref()
                .and_then(|outcome| outcome.source_response_body.as_ref())
                .and_then(|source| source.create_event.clone())
            {
                let shared = (|| -> anyhow::Result<String> {
                    let candidate: arkret_models_integration::RealmActorCreatePayload =
                        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                    let operation = match candidate.actor_role {
                        arkret_models_integration::RealmActorCreatePayloadActorRole::Bot => {
                            arkret_sdk::ManagementOperation::CreateBot
                        }
                        arkret_models_integration::RealmActorCreatePayloadActorRole::Ghost => {
                            arkret_sdk::ManagementOperation::MapGhost
                        }
                    };
                    let request = arkret_sdk::ManagementReviewRequestBody {
                        request_id: review.to_string(),
                        effective_scope: record.intent.effective_scope.clone(),
                        management_operation: operation,
                        requester_actor_id: event.actor_id.clone(),
                        target: arkret_sdk::ManagementReviewTarget::Event { event },
                        configuration_ref: Some(
                            arkret_models_integration::AppletConfigurationRef {
                                request_id: record.intent.request_id.clone(),
                                intent_digest: record
                                    .outcome
                                    .as_ref()
                                    .ok_or_else(|| {
                                        anyhow::anyhow!("Missing configuration outcome")
                                    })?
                                    .intent_digest
                                    .clone(),
                            },
                        ),
                    };
                    crate::transport::management_review::candidate(&request)?;
                    Ok(serde_json::to_string_pretty(&request)?)
                })();
                if let Ok(shared) = shared {
                    children.push(action(
                        scope,
                        st.context.clone(),
                        "applet-export-review",
                        "applets.export_review",
                        "secondary",
                        true,
                        move || {
                            crate::components::platform_io::download_text_as_file(
                                "applet-review.json",
                                &shared,
                            )
                        },
                    ));
                }
            }
            children.push(field(
                scope,
                st.context.clone(),
                "applet-approval-signatures",
                "applets.signatures",
                signatures,
                scope.bond(move || !busy.get()),
                true,
                move |s| signatures.revise(|v| *v = s),
            ));
        }
        for (command, label) in [
            (
                AppletConfigurationCommand::Configure,
                "applets.configure_retry",
            ),
            (
                AppletConfigurationCommand::Recover,
                "applets.configure_recover",
            ),
            (
                AppletConfigurationCommand::Cancel,
                "applets.configure_cancel",
            ),
        ] {
            let st = st.clone();
            let record = record.clone();
            children.push(action(
                scope,
                st.context.clone(),
                label,
                label,
                "secondary",
                scope.bond(move || !busy.get()),
                move || st.clone().command(record.clone(), command),
            ));
        }
        stack("applet-configuration-commands", children)
    });
    stack(
        "workflow-form applet-configuration-panel",
        vec![
            toggle(
                scope,
                context.clone(),
                "applet-existing",
                "applets.existing",
                existing,
                editable,
                move |next| existing.revise(|v| *v = next),
            ),
            reactive(existing, move |scope, existing| {
                if existing {
                    input(
                        scope,
                        context.clone(),
                        "applet-actor-id",
                        "applets.actor_did",
                        actor,
                        editable,
                    )
                } else {
                    input(
                        scope,
                        context.clone(),
                        "applet-bot-name",
                        "applets.bot_name",
                        name,
                        editable,
                    )
                }
            }),
            create,
            commands,
            paragraph("muted applet-configuration-status", feedback),
        ],
    )
}
