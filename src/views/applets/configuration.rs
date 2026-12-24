//! Administrator intent goes through the authenticated account Station.

use arkret_models_applet::{
    AppletConfigurationAdmissionStatus, AppletConfigurationCommand, AppletConfigurationSelection,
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
) -> Result<ConfigurationRecord, ApiCallError> {
    with_event_submitter(base, token, |submitter| async move {
        anyhow::ensure!(
            submitter.authority()? == &original.authority,
            "active Account changed before Applet configuration"
        );
        let outcome = original
            .submit(submitter.http(), command, &signatures)
            .await?;
        let store = InksonOutboundStore::open(&original.authority, OutboundLane::Standard)?;
        Ok(store
            .retain_applet_configuration_outcome(&original, outcome)
            .await?)
    })
    .await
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
    retry: Cage<RetryWindow>,
    pending: Cage<Option<ConfigurationRecord>>,
    feedback: Cage<String>,
}
impl ConfigurationState {
    fn candidate(&self, account: arkret_sdk::AccountId) -> anyhow::Result<ConfigurationRecord> {
        let scope = applet_effective_scope(&self.realm_id).map_err(anyhow::Error::msg)?;
        let label = self.name.get();
        let selection = if self.existing.get() {
            AppletConfigurationSelection::ExistingRealmActor {
                actor_id: arkret_sdk::ActorId::realm(arkret_wire::RealmActorId::new(
                    scope.require_realm_id()?.clone(),
                    self.actor.get().trim().parse()?,
                )?),
            }
        } else {
            AppletConfigurationSelection::NewBot {
                display_name: (!label.is_empty()).then_some(label),
            }
        };

        Ok(ConfigurationRecord::new(
            account,
            self.applet_id.parse()?,
            self.service_id.parse()?,
            scope,
            selection,
        )?)
    }
    fn create(self) {
        let Some(account) = self.context.active_account.get() else {
            return;
        };
        match self.candidate(account.authority) {
            Ok(record) => self.deliver(record, AppletConfigurationCommand::Configure, true),
            Err(error) => self.feedback.revise(|value| *value = error.to_string()),
        }
    }
    fn command(self, original: ConfigurationRecord, command: AppletConfigurationCommand) {
        self.deliver(original, command, false);
    }
    fn deliver(
        self,
        record: ConfigurationRecord,
        command: AppletConfigurationCommand,
        freeze: bool,
    ) {
        if self.busy.get() || !self.ready.get() {
            return;
        }
        if let Some(seconds) = self.retry.get().remaining(now_ms()) {
            self.feedback.revise(|v| *v = wait_label(seconds, false));
            return;
        }
        let context = self.context.clone();
        let account = context.active_account.get();
        if account.as_ref().map(|a| &a.authority) != Some(&record.authority) {
            return;
        }
        let generation = context.session_generation.get();
        let base = context.base_url.get_untracked();
        let credential = context.token.get();
        let signatures = if !freeze && ConfigurationRecord::accepts_approval(command) {
            self.signatures.get()
        } else {
            String::new()
        };
        self.busy.revise(|v| *v = true);
        let _ = context.spawn(async move {
            let current = || {
                self.owner.upgrade().is_some()
                    && self.context.session_matches(generation, &account)
                    && self.context.base_url.get_untracked() == base
            };
            if !current() {
                return;
            }
            let original = if freeze {
                let result = async {
                    let store =
                        InksonOutboundStore::open(&record.authority, OutboundLane::Standard)?;
                    Ok::<_, anyhow::Error>(store.freeze_applet_configuration(record).await?)
                }
                .await;
                if !current() {
                    return;
                }
                match result {
                    Ok(original) => {
                        self.pending.revise(|v| *v = Some(original.clone()));
                        original
                    }
                    Err(error) => {
                        self.feedback.revise(|v| *v = error.to_string());
                        self.busy.revise(|v| *v = false);
                        return;
                    }
                }
            } else {
                record
            };
            let result = submit(&base, credential, original, command, signatures).await;
            if !current() {
                return;
            }
            match result {
                Ok(record) => {
                    self.signatures.revise(String::clear);
                    self.feedback.revise(|v| *v = outcome_label(&record));
                    self.pending
                        .revise(|v| *v = record.pending().then_some(record));
                }
                Err(error) => {
                    self.retry.revise(|w| w.observe(now_ms(), failure(&error)));
                    self.feedback.revise(|v| *v = failure_label(&error, false));
                }
            }
            self.busy.revise(|v| *v = false);
        });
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
        retry: scope.cage(RetryWindow::default()),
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
    let retry = state.retry;
    let load_applet = applet_id.clone();
    let load_service = service_id.clone();
    let load_realm = crate::operation::trim_realm_id(&realm_id);
    let load_context = context.clone();
    let row_owner = scope.downgrade();
    scope.effect(move || {
        let generation = load_context.session_generation.get();
        let base = load_context.base_url.get();
        let session = active_account.get();
        let account = session.as_ref().map(|account| account.authority.clone());
        signatures.revise(String::clear);
        actor.revise(String::clear);
        existing.revise(|v| *v = false);
        retry.revise(|w| *w = RetryWindow::default());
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
            let check = load_context.clone();
            let _ = task_owner.spawn(async move {
                let result = async {
                    let account =
                        account.ok_or_else(|| anyhow::anyhow!("active Account unavailable"))?;
                    let store = InksonOutboundStore::open(&account, OutboundLane::Standard)?;
                    let records = store.pending_applet_configurations(&account).await?;
                    Ok::<_, anyhow::Error>(records.into_iter().find(|record| {
                        record.applet_id.as_str() == applet
                            && record.intent.service_id.as_str() == service
                            && record
                                .intent
                                .effective_scope
                                .realm_id()
                                .is_some_and(|id| id.as_str() == realm)
                    }))
                }
                .await;
                if owner.upgrade().is_none()
                    || !check.session_matches(generation, &session)
                    || check.base_url.get_untracked() != base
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
                                        *v = actor_id
                                            .as_realm_actor_id()
                                            .map(|bot| bot.bot_id.to_string())
                                            .unwrap_or_default()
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
        if let Ok(outcome) = record.approval_material() {
            children.push(paragraph(
                "mono",
                applet_value_label(
                    "applets.configuration_request_id",
                    outcome.request_id.as_ref(),
                ),
            ));
            if let Ok(shared) = serde_json::to_string_pretty(outcome) {
                children.push(action(
                    scope,
                    st.context.clone(),
                    "applet-export-review",
                    "applets.export_review",
                    "secondary",
                    true,
                    move || {
                        crate::components::platform_io::download_text_as_file(
                            "applet-configuration.json",
                            &shared,
                        )
                    },
                ));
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
                        "applets.bot_id",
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
