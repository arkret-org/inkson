//! Explicit private JSON handoff between the target and its designated committer.
use super::*;

#[derive(Clone, Copy)]
enum Operation {
    SignLeaf,
    PrepareOriginal,
    ExportOriginal,
    Settings,
    Sign,
    Issue,
    Leaf,
    Delegate,
    Custody,
    Publish,
}

pub(crate) fn panel(
    scope: &Scope,
    context: Rc<InksonContext>,
    selected_realm: Option<String>,
) -> View {
    let fixed = selected_realm.is_some();
    let realm_id = scope.cage(selected_realm.unwrap_or_default());
    let original = scope.cage(String::new());
    let material = scope.cage(String::new());
    let exported = scope.cage(None::<(&'static str, String)>);
    let message = scope.cage(String::new());
    let busy = scope.cage(false);
    let mut rows = vec![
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
            realm_id,
            !fixed,
        ),
        field(
            scope,
            context.clone(),
            "admission-event",
            "mls.private.event",
            original,
            true,
            true,
            move |s| original.revise(|v| *v = s),
        ),
        field(
            scope,
            context.clone(),
            "admission-material",
            "mls.private.material",
            material,
            true,
            true,
            move |s| material.revise(|v| *v = s),
        ),
    ];
    for (label, destination) in [
        ("mls.private.open_event", original),
        ("mls.private.open_material", material),
    ] {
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
                let ctx = ctx.clone();
                let generation = ctx.session_generation.get_untracked();
                let account = ctx.active_account.get_untracked();
                spawn(&scope, async move {
                    let result = crate::components::platform_io::choose_json().await;
                    if !ctx.session_matches(generation, &account) {
                        return;
                    }
                    match result {
                        Ok(Some(json)) => destination.revise(|v| *v = json),
                        Ok(None) => {}
                        Err(_) => message.revise(|v| *v = ctx.tr("mls.private.failed")),
                    }
                });
            },
        ));
    }
    for (operation, label) in [
        (Operation::Settings, "mls.private.settings"),
        (Operation::PrepareOriginal, "mls.private.prepare_event"),
        (Operation::ExportOriginal, "mls.private.load_event"),
        (Operation::Sign, "mls.private.sign"),
        (Operation::Issue, "mls.private.issue"),
        (Operation::SignLeaf, "mls.private.sign_leaf"),
        (Operation::Leaf, "mls.private.leaf"),
        (Operation::Delegate, "mls.private.delegate"),
        (Operation::Custody, "mls.private.custody"),
        (Operation::Publish, "mls.private.publish"),
    ] {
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
                                Operation::Settings => Some((
                                    "mls-reservation-settings.json",
                                    admission::prepare_settings(
                                        &http,
                                        &device,
                                        &realm,
                                        &state_handle,
                                    )
                                    .await?,
                                )),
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
                                    admission::sign_reservation(
                                        &http, &device, &realm, &event, &input,
                                    )
                                    .await?,
                                )),
                                Operation::Issue => Some((
                                    "mls-join-admission-receipt.json",
                                    admission::issue(&http, &device, &realm, &event, &input)
                                        .await?,
                                )),
                                Operation::Delegate => Some((
                                    "mls-private-delegation.json",
                                    admission::custody::delegate(
                                        &http, &device, &realm, &event, &input,
                                    )
                                    .await?,
                                )),
                                Operation::Custody => Some((
                                    "mls-executor-ack.json",
                                    admission::custody::accept(&http, &device, &realm, &input)
                                        .await?,
                                )),
                                Operation::Publish => {
                                    admission::custody::publish(
                                        &http, &device, &realm, &event, &input,
                                    )
                                    .await?;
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
                    if !ctx.session_matches(generation, &active) {
                        return;
                    }
                    let label = match result {
                        Ok(output) => {
                            exported.revise(|v| *v = output);
                            if matches!(operation, Operation::Publish) {
                                "mls.private.accepted"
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
    }
    rows.push(action(
        scope,
        context.clone(),
        "admission-export",
        "mls.private.export",
        "secondary",
        scope.bond(move || exported.get().is_some()),
        move || {
            if let Some((name, json)) = exported.get_untracked() {
                crate::components::platform_io::download_text_as_file(name, &json);
            }
        },
    ));
    rows.push(status(message));
    stack("mls-private-admission", rows)
}
