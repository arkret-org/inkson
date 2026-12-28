use std::collections::BTreeSet;
use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::realm_navigation::{displayed_contents, move_navigation, shared};
use crate::presentation::widgets::{empty, line, paragraph, reactive_distinct, resource, stack};
use crate::presentation::{InksonContext, View};

pub(super) fn page(scope: &Scope, app: Rc<InksonContext>, realm: String) -> View {
    let Some(state) = app.realm_navigation.contents(app.clone(), realm.clone()) else {
        return empty();
    };
    let data = state.data;
    let shared_order = scope.cage(false);
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let owner = app.clone();
    let target_realm = realm.clone();
    let entries = scope.bond(move || {
        owner.state_revision.get();
        owner.locale.get();
        let Some(Ok(contents)) = data.get() else {
            return Vec::new();
        };
        if shared_order.get() {
            let mut entries = owner.state_store.read(|store| {
                shared::ordered_chats(store, &target_realm, &contents.chat_current, contents.chats)
            });
            for entry in &mut entries {
                entry.title = crate::views::metadata::discussion_title(&entry.title);
            }
            entries
        } else {
            displayed_contents(&owner, &target_realm, contents).chats
        }
    });
    let permission_app = app.clone();
    let permission_realm = realm.clone();
    let permissions = resource(scope, move || {
        let account = permission_app.active_account.get();
        permission_app.session_generation.get();
        permission_app.state_revision.get();
        let ids: Vec<_> = data
            .get()
            .and_then(|value| value.ok())
            .map(|contents| contents.chats.into_iter().map(|entry| entry.id).collect())
            .unwrap_or_default();
        let store = permission_app.state_store.clone();
        let realm = permission_realm.clone();
        async move {
            let account =
                account.ok_or_else(|| "Sign in before changing Realm defaults".to_owned())?;
            let actor = arkret_sdk::ActorId::account(account.authority);
            let realm = arkret_sdk::RealmId::new(realm).map_err(|error| error.to_string())?;
            Ok(store.read(|store| {
                ids.into_iter()
                    .filter(|id: &String| {
                        let Ok(strand) = arkret_sdk::StrandId::new(id) else {
                            return false;
                        };
                        let target =
                            arkret_sdk::WireResourceSelector::strand(realm.clone(), strand);
                        store
                            .local_authorization_preview(
                                &actor,
                                arkret_wire::CapabilityActionId::STRAND_UPDATE,
                                &target,
                            )
                            .is_some()
                    })
                    .collect::<BTreeSet<_>>()
            }))
        }
    });
    let gate_app = app.clone();
    let gate_realm = realm.clone();
    let enabled = scope.bond(move || {
        gate_app.state_revision.get();
        if busy.get() {
            BTreeSet::new()
        } else if shared_order.get() {
            let mut allowed = permissions
                .data
                .get()
                .and_then(|value| value.ok())
                .unwrap_or_default();
            gate_app.state_store.read(|store| {
                if store.current_reset_required() || store.account_scope_read_denied(&gate_realm) {
                    allowed.clear();
                    return;
                }
                if let Some(Ok(contents)) = data.get() {
                    for id in shared::unsettled_targets(store, &gate_realm, &contents.chat_current)
                    {
                        allowed.remove(&id);
                    }
                }
            });
            allowed
        } else {
            entries.get().into_iter().map(|entry| entry.id).collect()
        }
    });
    let reset_app = app.clone();
    let reset_realm = realm.clone();
    let toolbar = line(
        "board-management-toolbar",
        vec![
            Box::new(
                sapid::button()
                    .unstyled()
                    .class(scope.bond(move || {
                        if shared_order.get() {
                            "secondary navigation-order-personal"
                        } else {
                            "primary navigation-order-personal"
                        }
                        .to_owned()
                    }))
                    .label(app.translated(scope, "realm.navigation_order_personal"))
                    .on_press(move || shared_order.revise(|value| *value = false)),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class(scope.bond(move || {
                        if shared_order.get() {
                            "primary navigation-order-default"
                        } else {
                            "secondary navigation-order-default"
                        }
                        .to_owned()
                    }))
                    .label(app.translated(scope, "realm.navigation_order_default"))
                    .on_press(move || shared_order.revise(|value| *value = true)),
            ),
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("secondary navigation-order-reset")
                    .label(app.translated(scope, "realm.navigation_order_reset"))
                    .on_press(move || {
                        crate::presentation::realm_navigation::reset_navigation(
                            reset_app.clone(),
                            &reset_realm,
                            crate::account_data::NavigationKind::Chats,
                        )
                    }),
            ),
        ],
    );
    let error = reactive_distinct(scope.bond(move || status.get()), |_, value| {
        if value.is_empty() {
            empty()
        } else {
            paragraph("error", value)
        }
    });
    let loading_app = app.clone();
    let hint = reactive_distinct(
        scope.bond(move || data.get()),
        move |scope, value| match value {
            None => paragraph("muted", loading_app.translated(scope, "common.loading")),
            Some(Err(error)) => paragraph("error", error),
            Some(Ok(value)) if value.chats.is_empty() => {
                paragraph("muted", loading_app.translated(scope, "chat.no_chats"))
            }
            _ => empty(),
        },
    );
    let account = app.active_account.get_untracked();
    let generation = app.session_generation.get_untracked();
    let writer = app.clone();
    let policy_realm = realm.clone();
    let rows = crate::presentation::reorder_list::reorder_list(
        scope,
        entries,
        enabled,
        move |moved, target, after| {
            if !writer.session_matches(generation, &account)
                || !enabled.get_untracked().contains(moved)
            {
                return;
            }
            if shared_order.get_untracked() {
                let Some(Ok(contents)) = data.get_untracked() else {
                    return;
                };
                shared::move_default(
                    writer.clone(),
                    realm.clone(),
                    contents.chat_current,
                    entries.get_untracked(),
                    moved,
                    target,
                    after,
                    busy,
                    status,
                );
            } else {
                move_navigation(
                    writer.clone(),
                    &realm,
                    crate::account_data::NavigationKind::Chats,
                    entries.get_untracked(),
                    moved,
                    target,
                    after,
                );
            }
        },
    );
    stack(
        "realm-chat-management",
        vec![
            toolbar,
            hint,
            error,
            rows,
            super::policy_cards::read_receipt_policy_card(scope, app, policy_realm),
        ],
    )
}
