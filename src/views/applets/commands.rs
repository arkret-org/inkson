//! Inkson view-model projection for Applet command discovery and provider
//! disambiguation (`ak.profile.applet_commands.v1`), delegating protocol
//! verification and launch preparation to `garth::applet_commands`.

use std::collections::BTreeSet;

use arkret_sdk::{ActorId, RealmId};
use garth::applet_commands::{
    AppletCommandBinding, AppletCommandContext, ResolvedAppletCommandEntry,
    VerifiedBotCommandProviderInput, resolve_applet_commands_for_context,
};

/// Display-ready command item for composer slash menus and message/strand action sheets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppletCommandMenuItem {
    pub command_key: String,
    pub title: String,
    pub description: Option<String>,
    pub provider_label: String,
    pub disambiguated: bool,
    pub is_widget: bool,
    pub enabled: bool,
    pub requires_pre_load_disclosure: bool,
    pub resolved: ResolvedAppletCommandEntry,
}

/// Project verified Bot command providers into sorted, disambiguated menu items
/// for the given UI entry surface (`Composer`, `Message`, or `Strand`).
#[must_use]
pub fn build_applet_command_menu_items(
    realm_id: &RealmId,
    context: AppletCommandContext,
    providers: &[VerifiedBotCommandProviderInput],
    active_mls_members: Option<&BTreeSet<ActorId>>,
    query_prefix: &str,
) -> Vec<AppletCommandMenuItem> {
    let normalized_prefix = query_prefix
        .trim()
        .trim_start_matches('/')
        .to_ascii_lowercase();
    resolve_applet_commands_for_context(realm_id, context, providers, active_mls_members)
        .into_iter()
        .filter(|entry| {
            normalized_prefix.is_empty()
                || entry.command.command_key.starts_with(&normalized_prefix)
                || entry
                    .command
                    .title
                    .to_ascii_lowercase()
                    .contains(&normalized_prefix)
        })
        .map(|entry| {
            let is_widget = matches!(entry.command.binding, AppletCommandBinding::Widget { .. });
            let enabled = is_widget || entry.bot_message_reachable;
            AppletCommandMenuItem {
                command_key: entry.command.command_key.clone(),
                title: entry.command.title.clone(),
                description: entry.command.description.clone(),
                provider_label: entry.provider_label.clone(),
                disambiguated: entry.requires_provider_disambiguation,
                is_widget,
                enabled,
                requires_pre_load_disclosure: entry.requires_pre_load_disclosure,
                resolved: entry,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_providers_produce_empty_command_menu() {
        let realm = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let items = build_applet_command_menu_items(
            &realm,
            AppletCommandContext::Composer,
            &[],
            None,
            "/pi",
        );
        assert!(items.is_empty());
    }
}
