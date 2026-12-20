//! Explicit private JSON handoff between the target and its designated committer.
use super::*;

#[derive(Clone, Copy)]
enum Operation {
    Endpoint,
    EndPreparation,
    Renew,
    SignLeaf,
    PrepareOriginal,
    ExportOriginal,
    Settings,
    Sign,
    Issue,
    Leaf,
    ExportClaim,
    SignCompensation,
    Escrow,
    Publish,
}

const OPERATIONS: &[(Operation, &str)] = &[
    (Operation::Endpoint, "mls.private.endpoint"),
    (Operation::Settings, "mls.private.settings"),
    (Operation::PrepareOriginal, "mls.private.prepare_event"),
    (Operation::ExportOriginal, "mls.private.load_event"),
    (Operation::EndPreparation, "mls.private.end"),
    (Operation::Sign, "mls.private.sign"),
    (Operation::Issue, "mls.private.issue"),
    (Operation::SignLeaf, "mls.private.sign_leaf"),
    (Operation::Leaf, "mls.private.leaf"),
    (Operation::Renew, "mls.private.renew"),
    (Operation::Publish, "mls.private.publish"),
    (Operation::ExportClaim, "mls.private.export_claim"),
    (Operation::SignCompensation, "mls.private.sign_compensation"),
    (Operation::Escrow, "mls.private.escrow"),
];

pub(crate) fn panel(context: Rc<InksonContext>, selected_realm: Option<String>) -> View {
    reactive(context.session_generation, move |scope, _| {
        let fixed = selected_realm.is_some();
        let realm = scope.cage(selected_realm.clone().unwrap_or_default());
        let selected = scope.cage("mls.private.prepare_event".to_owned());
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
    let coordinates = scope.cage(String::new());
    let message = scope.cage(String::new());
    let busy = scope.cage(false);
    let exported = scope.cage(None::<(u64, &'static str, String)>);
    let fields: &[(&str, Cage<String>)] = match operation {
        Operation::PrepareOriginal | Operation::ExportOriginal | Operation::Endpoint => &[],
        Operation::Settings => &[("mls.private.successor", material)],
        Operation::Sign => &[
            ("mls.private.event", original),
            ("mls.private.input_settings", material),
        ],
        Operation::SignLeaf => &[
            ("mls.private.input_settings", material),
            ("mls.private.replaced", original),
        ],
        Operation::Issue => &[
            ("mls.private.event", original),
            ("mls.private.input_reservation", material),
        ],
        Operation::SignCompensation => &[
            ("mls.private.event", original),
            ("mls.private.input_receipt", material),
            ("mls.private.compensation_input", coordinates),
        ],
        Operation::EndPreparation => &[("mls.private.end_original", original)],
        Operation::Renew => &[("mls.private.event", original)],
        Operation::Publish => &[
            ("mls.private.event", original),
            ("mls.private.input_receipt", material),
        ],
        Operation::ExportClaim => &[("mls.private.input_receipt", material)],
        Operation::Escrow => &[
            ("mls.private.input_submission", original),
            ("mls.private.input_join", material),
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
            let Some(scope) = owner.upgrade() else { return };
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
            let compensation_input = coordinates.get_untracked();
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
            spawn(&scope, async move {
                let result = crate::transport::auth::with_authed_sdk_client(
                    &base,
                    token,
                    |http| async move {
                        use crate::mls::private_admission as admission;
                        Ok(match operation {
                            Operation::Endpoint => Some((
                                "mls-device-endpoint.json",
                                admission::export_endpoint(&http, &device).await?,
                            )),
                            Operation::Settings => Some((
                                "mls-reservation-settings.json",
                                admission::prepare_settings(
                                    &http,
                                    &device,
                                    &realm,
                                    &input,
                                    &state_handle,
                                )
                                .await?,
                            )),
                            Operation::EndPreparation => {
                                admission::end_preparation(&device, &realm, &event).await?;
                                None
                            }
                            Operation::PrepareOriginal => {
                                admission::prepare_original(&device, &realm).await?;
                                None
                            }
                            Operation::ExportOriginal => Some((
                                "mls-member-event.json",
                                admission::export_original(&device, &realm)?,
                            )),
                            Operation::Sign => Some((
                                "mls-join-reservation.json",
                                admission::sign_reservation(&http, &device, &realm, &event, &input)
                                    .await?,
                            )),
                            Operation::Issue => Some((
                                "mls-join-admission-receipt.json",
                                admission::issue(&http, &device, &realm, &event, &input).await?,
                            )),
                            Operation::SignCompensation => Some((
                                "mls-timeout-submission.json",
                                admission::custody::sign_compensation(
                                    &http,
                                    &device,
                                    &realm,
                                    &event,
                                    &input,
                                    &compensation_input,
                                )
                                .await?,
                            )),
                            Operation::Publish => {
                                admission::custody::publish(&http, &device, &realm, &event, &input)
                                    .await?;
                                None
                            }
                            Operation::ExportClaim => Some((
                                "mls-claim-candidate.json",
                                admission::custody::export_claim(&device, &realm, &input)?,
                            )),
                            Operation::Escrow => {
                                admission::custody::confirm_escrow(
                                    &http, &device, &realm, &event, &input,
                                )
                                .await?;
                                None
                            }
                            Operation::Renew => {
                                admission::renew_join_claim(&http, &device, &realm, &event).await?;
                                None
                            }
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
                        match operation {
                            Operation::Publish => "mls.private.accepted",
                            Operation::Escrow => "mls.private.escrowed",
                            _ => "mls.private.saved",
                        }
                    }
                    Err(_) => "mls.private.failed",
                };
                message.revise(|v| *v = ctx.tr(label));
                busy.revise(|v| *v = false);
            });
        },
    ));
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
                    Ok(true) => message.revise(|v| *v = export_context.tr("mls.private.exported")),
                    Ok(false) => {}
                    Err(_) => {
                        message.revise(|v| *v = export_context.tr("mls.private.export_failed"))
                    }
                }
            }
        },
    ));
    rows.push(status(message));
    stack("mls-private-admission", rows)
}
