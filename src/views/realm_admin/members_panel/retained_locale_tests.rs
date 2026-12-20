use std::cell::Cell;

use super::*;
use crate::i18n::{UiLocale, with_locale};
const ORIGINAL: &str = "realm_admin.roster.realm_owner {member} 原文";
const QUERY: &str = "member-0:original.example";
fn rendered(_scope: &Scope, query: Cage<String>, section: Cage<MemberRosterSection>) -> View {
    let raw = query.get_untracked();
    assert_eq!(section.get_untracked(), MemberRosterSection::Members);
    assert_eq!(raw, QUERY);
    assert_eq!(arkret_sdk::Handle::parse(QUERY).unwrap().canonical(), QUERY);
    // Exercise the actual roster projection above the real search threshold,
    // without mounting session effects or inventing membership permissions.
    let profiles = (0..10)
        .map(|index| {
            let principal =
                arkret_sdk::DidCoreId::new(format!("ak:did_core:web:member-{index}.example"))
                    .unwrap();
            let station = arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap();
            let mut profile = MemberProfile::bare(
                arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(principal, station))
                    .to_string(),
            );
            profile.membership = Some("join".to_owned());
            profile.display_name = Some(if index == 0 {
                ORIGINAL.to_owned()
            } else {
                format!("Original {index}")
            });
            profile.handles = vec![format!("member-{index}:original.example")];
            profile
        })
        .collect();
    let view = build_realm_roster(RealmRosterInput {
        members: profiles,
        owned_agents: Vec::new(),
        principal_id: "ak:did_core:web:local.example",
        section: section.get(),
        query: &raw,
        visible_limit: MEMBER_PAGE_SIZE,
    });
    assert!(view.show_search);
    assert_eq!(view.filtered_count, 1);
    assert_eq!(view.visible_groups.len(), 1);
    let profile = &view.visible_groups[0].controller;
    assert_eq!(profile.display_name.as_deref(), Some(ORIGINAL));
    assert_eq!(profile.handles, ["member-0:original.example"]);
    // The real identity ladder prefers the valid cached handle to display_name.
    // Search the rendered handle and keep the underlying display name verbatim.
    assert_eq!(profile.primary_label(), QUERY);
    let actor = profile.actor_id.clone();
    let display = profile.display_name.clone().unwrap();
    let handle_text = profile.handles[0].clone();
    let mut role_profile = profile.clone();
    role_profile.is_owner = true;
    let owner = member_role_label(&role_profile);
    role_profile.is_owner = false;
    role_profile.is_admin = true;
    let admin = member_role_label(&role_profile);
    role_profile.is_admin = false;
    let member = member_role_label(&role_profile);

    let mut labels = vec![];
    for item in [
        MemberRosterSection::Members,
        MemberRosterSection::Owners,
        MemberRosterSection::Admins,
        MemberRosterSection::MyAgents,
        MemberRosterSection::PendingInvites,
    ] {
        labels.push(member_section_title(item));
        labels.push(member_section_description(item));
    }
    labels.extend([
        owner,
        admin,
        member,
        member_handles_label(&profile.handles, &profile.handles),
        member_handles_label(&profile.handles, &[]),
    ]);
    for policy in [
        AgentMentionPolicy::Allowed,
        AgentMentionPolicy::OwnerOnly,
        AgentMentionPolicy::Unknown,
    ] {
        labels.push(member_mention_label(policy));
    }
    for state in [
        "pending",
        "pending_runtime_key",
        "ready",
        "active",
        "paused",
        "deactivated",
        ORIGINAL,
    ] {
        labels.push(member_agent_state_label(state));
    }
    labels.extend([raw, actor.to_string(), display, handle_text]);
    stack(
        "retained-member-presentation",
        labels
            .into_iter()
            .map(|label| paragraph("", label))
            .collect(),
    )
}
fn texts(app: &glory::ui::App) -> Vec<String> {
    let tree = app.tree();
    let mut pending = tree.roots().to_vec();
    let mut out = vec![];
    while let Some(id) = pending.pop() {
        let node = tree.node(id).unwrap();
        if let glory::render::Props::Text(props) = node.descriptor.view().props {
            out.push(props.content.clone());
        }
        pending.extend(&node.children);
    }
    out
}
#[test]
fn retained_member_labels_and_real_roster_search_preserve_typed_sections_and_original_values() {
    let app = glory::ui::App::memory();
    let scope = app.scope();
    let initialized = Rc::new(Cell::new(0));
    initialized.set(initialized.get() + 1);
    let query = scope.cage(QUERY.to_owned());
    let section = scope.cage(MemberRosterSection::Members);
    let locale = scope.cage(UiLocale::En);
    app.mount(reactive(locale, move |scope, locale| {
        with_locale(locale, || rendered(scope, query, section))
    }))
    .unwrap();
    let english = texts(&app);
    for expected in [
        "Members",
        "Owners",
        "Admins",
        "My agents",
        "Pending invites",
        "Realm owner",
        "Realm admin",
        "Realm member",
        "Handles",
        "Other handles",
        "Members can @",
        "Controller only",
        "@ policy unknown",
        "Awaiting runtime",
        "Ready",
        "Active",
        "Paused",
        "Deactivated",
        ORIGINAL,
        QUERY,
    ] {
        assert!(
            english.iter().any(|value| value == expected),
            "missing label: {expected}"
        );
    }
    for language in [UiLocale::Zh, UiLocale::En] {
        locale.revise(|value| *value = language);
        app.flush().unwrap();
        let text = texts(&app);
        assert_eq!(initialized.get(), 1, "raw query Cage remains mounted");
        assert_eq!(query.get_untracked(), QUERY);
        assert!(text.iter().any(|value| value == ORIGINAL));
        assert!(text.iter().any(|value| value == QUERY));
        if language == UiLocale::Zh {
            for expected in [
                "成员",
                "所有者",
                "管理员",
                "我的 Agent",
                "待处理邀请",
                "Realm 所有者",
                "Realm 管理员",
                "Realm 成员",
                "账号标识",
                "其他账号标识",
                "成员可以 @提及",
                "仅控制者",
                "@提及策略未知",
                "等待运行时",
                "就绪",
                "活跃",
                "已暂停",
                "已停用",
            ] {
                assert!(
                    text.iter().any(|value| value == expected),
                    "missing label: {expected}"
                );
            }
        } else {
            assert_eq!(text, english);
        }
    }
}
