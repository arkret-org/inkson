//! State retained for the lifetime of the authenticated shell.
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use glory::prelude::*;

pub(super) struct ShellState {
    pub shortcut_open: Cage<bool>,
    pub search_open: Cage<bool>,
    pub search_query: Cage<String>,
    pub realm_query: Cage<String>,
    pub contact_query: Cage<String>,
    pub has_private_chats: Cage<bool>,
    pub contacts_loaded: Cage<bool>,
    pub agents: Cage<Vec<arkret_sdk::AgentProjection>>,
    pub agents_loaded: Cage<bool>,
    pub own_agents_expanded: Cage<bool>,
    pub expanded_contacts: Cage<BTreeSet<String>>,
    pub expanded_notices: Cage<BTreeSet<(u64, String)>>,
    pub expanded_realms: Cage<BTreeSet<String>>,
    pub row_menu: Cage<Option<String>>,
    pub invite_realm: Cage<Option<String>>,
    pub realm_members_open: Cage<bool>,
    pub row_perms: Cage<BTreeMap<String, super::sidebar::SidebarRowRealmPerms>>,
    pub opening: Cage<Option<String>>,
    pub display_name: Cage<String>,
    pub avatar: Cage<String>,
    pub identity_key: Cage<String>,
    pub pending_leave: Cage<Option<(String, String)>>,
    pub pending_delete: Cage<Option<(String, String)>>,
}
impl ShellState {
    pub fn new(scope: &Scope, context: &crate::presentation::InksonContext) -> Rc<Self> {
        Rc::new(Self {
            shortcut_open: scope.cage(false),
            search_open: scope.cage(false),
            search_query: scope.cage(String::new()),
            realm_query: scope.cage(String::new()),
            contact_query: scope.cage(String::new()),
            has_private_chats: scope.cage(false),
            contacts_loaded: scope.cage(false),
            agents: scope.cage(Vec::new()),
            agents_loaded: scope.cage(false),
            own_agents_expanded: scope.cage(true),
            expanded_contacts: scope.cage(BTreeSet::new()),
            expanded_notices: scope.cage(BTreeSet::new()),
            expanded_realms: scope.cage(
                context
                    .state_store
                    .read(super::sidebar::realm_expansion::load),
            ),
            row_menu: scope.cage(None),
            invite_realm: scope.cage(None),
            realm_members_open: scope.cage(false),
            row_perms: scope.cage(BTreeMap::new()),
            opening: scope.cage(None),
            display_name: scope.cage(String::new()),
            avatar: scope.cage(String::new()),
            identity_key: scope.cage(String::new()),
            pending_leave: scope.cage(None),
            pending_delete: scope.cage(None),
        })
    }
}
