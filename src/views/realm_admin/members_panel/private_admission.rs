//! First-leaf publication and designated replacement handoff.
use super::*;

#[derive(Clone, Copy)]
enum Operation {
    FirstLeaf,
    SignLeaf,
    Settings,
    Leaf,
}

const OPERATIONS: &[(Operation, &str)] = &[
    (Operation::FirstLeaf, "mls.private.first_leaf"),
    (Operation::Settings, "mls.private.settings"),
    (Operation::SignLeaf, "mls.private.sign_leaf"),
    (Operation::Leaf, "mls.private.leaf"),
];

pub(crate) fn panel(context: Rc<InksonContext>, selected_realm: Option<String>) -> View {
    reactive(context.session_generation, move |scope, _| {
        let fixed = selected_realm.is_some();
        let realm = scope.cage(selected_realm.clone().unwrap_or_default());
        let selected = scope.cage("mls.private.first_leaf".to_owned());
        let options = OPERATIONS
            .iter()
            .map(|(_, key)| (key.to_string(), context.tr(key)))
            .collect();
        let form_context = context.clone();
        stack(
            "mls-private-admission",
            vec![
                heading(
                    3,
                    "entity-title",
                    context.translated(scope, "mls.private.title"),
                ),
                input(
                    scope,
                    context.clone(),
                    "admission-realm",
                    "mls.private.realm",
                    realm,
                    !fixed,
                ),
                choice(
                    scope,
                    context.clone(),
                    "admission-operation",
                    "mls.private.operation",
                    selected,
                    options,
                    true,
                    move |next| selected.revise(|v| *v = next),
                ),
                reactive(selected, move |scope, key| {
                    let Some(&(op, label)) = OPERATIONS.iter().find(|(_, label)| *label == key)
                    else {
                        return empty();
                    };
                    form(scope, form_context.clone(), realm, op, label)
                }),
            ],
        )
    })
}

fn json_input(
    scope: &Scope,
    context: Rc<InksonContext>,
    label: &'static str,
    destination: Cage<String>,
    message: Cage<String>,
    busy: Cage<bool>,
) -> View {
    let owner = scope.downgrade();
    let ctx = context.clone();
    let field_key = label.replace('.', "-");
    stack(
        "private-json-input",
        vec![
            field(
                scope,
                context.clone(),
                &field_key,
                label,
                destination,
                scope.bond(move || !busy.get()),
                true,
                move |s| destination.revise(|v| *v = s),
            ),
            action(
                scope,
                context,
                &field_key,
                "mls.private.open_json",
                "secondary",
                scope.bond(move || !busy.get()),
                move || {
                    let Some(scope) = owner.upgrade() else { return };
                    let ctx = ctx.clone();
                    let generation = ctx.session_generation.get_untracked();
                    let account = ctx.active_account.get_untracked();
                    spawn(&scope, async move {
                        let result = crate::components::platform_io::choose_json().await;
                        if !ctx.session_matches(generation, &account) || !destination.is_alive() {
                            return;
                        }
                        match result {
                            Ok(Some(json)) => destination.revise(|v| *v = json),
                            Ok(None) => {}
                            Err(_) => message.revise(|v| *v = ctx.tr("mls.private.failed")),
                        }
                    });
                },
            ),
        ],
    )
}

fn form(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: Cage<String>,
    operation: Operation,
    label: &'static str,
) -> View {
    let original = scope.cage(String::new());
    let material = scope.cage(String::new());
    let message = scope.cage(String::new());
    let busy = scope.cage(false);
    let exported = scope.cage(None::<(u64, &'static str, String)>);
    let fields: &[(&str, Cage<String>)] = match operation {
        Operation::FirstLeaf | Operation::Settings => &[],
        Operation::SignLeaf => &[
            ("mls.private.input_settings", material),
            ("mls.private.replaced", original),
        ],
        Operation::Leaf => &[("mls.private.input_leaf", material)],
    };
    let mut rows: Vec<View> = fields
        .iter()
        .map(|(label, value)| json_input(scope, context.clone(), label, *value, message, busy))
        .collect();
    let owner = scope.downgrade();
    let ctx = context.clone();
    rows.push(action(
        scope,
        context.clone(),
        label,
        label,
        "secondary",
        scope.bond(move || !busy.get()),
        move || {
            let Some(_scope) = owner.upgrade() else {
                return;
            };
            let Some(account) = ctx.active_account.get_untracked() else {
                return;
            };
            if busy.get_untracked() {
                return;
            }
            busy.revise(|v| *v = true);
            exported.revise(|v| *v = None);
            let event = original.get_untracked();
            let input = material.get_untracked();
            let base = ctx.base_url.get_untracked();
            let token = ctx.token.get_untracked();
            let realm = realm_id.get_untracked();
            let ctx = ctx.clone();
            let state_handle = ctx.state_store.handle();
            let generation = ctx.session_generation.get_untracked();
            let active = Some(account.clone());
            let device = crate::secure_key_store::ActiveDeviceSeedScope {
                authority: account.authority,
                device_id: account.device_id,
            };
            ctx.clone().spawn_session_write(async move {
                let result = crate::transport::auth::with_authed_sdk_client(
                    &base,
                    token,
                    |http| async move {
                        use crate::mls::private_admission as admission;
                        Ok(match operation {
                            Operation::FirstLeaf => {
                                admission::publish_first_leaf(
                                    &http,
                                    &device,
                                    &realm,
                                    &state_handle,
                                )
                                .await?;
                                None
                            }
                            Operation::Settings => Some((
                                "mls-leaf-settings.json",
                                admission::prepare_settings(&http, &device, &realm, &state_handle)
                                    .await?,
                            )),
                            Operation::SignLeaf => Some((
                                "mls-leaf-allocation.json",
                                admission::sign_leaf(
                                    &http,
                                    &device,
                                    &realm,
                                    &input,
                                    &event,
                                    &state_handle,
                                )
                                .await?,
                            )),
                            Operation::Leaf => {
                                admission::import_leaf(&http, &device, &realm, &input).await?;
                                None
                            }
                        })
                    },
                )
                .await;
                if !ctx.session_matches(generation, &active) || !busy.is_alive() {
                    return;
                }
                let label = match result {
                    Ok(output) => {
                        exported
                            .revise(|v| *v = output.map(|(name, json)| (generation, name, json)));
                        if matches!(operation, Operation::FirstLeaf) {
                            "mls.private.first_leaf_saved"
                        } else {
                            "mls.private.saved"
                        }
                    }
                    Err(_) => "mls.private.failed",
                };
                message.revise(|v| *v = ctx.tr(label));
                busy.revise(|v| *v = false);
            });
        },
    ));
    if matches!(operation, Operation::Settings | Operation::SignLeaf) {
        let session_generation = context.session_generation;
        let export_context = context.clone();
        rows.push(action(
            scope,
            context.clone(),
            "admission-export",
            "mls.private.export",
            "secondary",
            scope.bond(move || {
                exported
                    .get()
                    .is_some_and(|(g, ..)| g == session_generation.get())
            }),
            move || {
                if let Some((generation, name, json)) = exported.get_untracked()
                    && generation == session_generation.get_untracked()
                {
                    match crate::components::platform_io::try_download_text_as_file(name, &json) {
                        Ok(true) => {
                            message.revise(|v| *v = export_context.tr("mls.private.exported"))
                        }
                        Ok(false) => {}
                        Err(_) => {
                            message.revise(|v| *v = export_context.tr("mls.private.export_failed"))
                        }
                    }
                }
            },
        ));
    }
    rows.push(status(message));
    stack("mls-private-admission", rows)
}
