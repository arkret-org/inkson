use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("dashboard.notifications_label", "Notifications");
    dict.set(
        "dashboard.notifications_delta_unread",
        "Unread and approvals",
    );
    dict.set("dashboard.notifications_delta_signin", "Sign in required");
    dict.set("dashboard.node_kind.realm", "Realm");
    dict.set("dashboard.node_kind.space", "Space");
    dict.set("dashboard.collection.realms_and_spaces", "Realms & Spaces");
    dict.set("dashboard.collection.spaces", "Spaces");
    dict.set("dashboard.collection.realms", "Realms");
    dict.set(
        "dashboard.collection.recent_realms_and_spaces",
        "Recent Realms & Spaces",
    );
    dict.set("dashboard.collection.recent_spaces", "Recent Spaces");
    dict.set("dashboard.collection.recent_realms", "Recent Realms");
    dict.set(
        "dashboard.collection.browse_realm_or_space",
        "Search or join a Realm or Space",
    );
    dict.set(
        "dashboard.collection.browse_space",
        "Search or join a Space",
    );
    dict.set(
        "dashboard.collection.browse_realm",
        "Search or join a Realm",
    );
    dict.set(
        "dashboard.collection.signin_realms_and_spaces",
        "Sign in to load Realms and Spaces",
    );
    dict.set(
        "dashboard.collection.signin_spaces",
        "Sign in to load Spaces",
    );
    dict.set(
        "dashboard.collection.signin_realms",
        "Sign in to load Realms",
    );
    dict.set("dashboard.object_state.active", "active");
    dict.set("dashboard.object_state.archived", "archived");
    dict.set("dashboard.object_state.redacted", "redacted");
    dict.set("dashboard.contacts_loading", "Loading contacts");
    dict.set("dashboard.contacts_unavailable", "Contacts unavailable");
    dict.set("dashboard.active_strands", "Active strands");
    dict.set("dashboard.open_board_view", "Open Board view");
    dict.set("dashboard.realm_setup", "Realm Setup");
    dict.set("dashboard.ready", "Ready");
    dict.set("dashboard.sign_in", "Sign in");
    dict.set(
        "dashboard.setup_help",
        "Bootstrap your first Realm and initial policy",
    );
    dict.set("dashboard.recent_strands", "Recent Strands");
    dict.set("dashboard.strand_title", "Title");
    dict.set("dashboard.strand_state", "State");
    dict.set("dashboard.strand_updated", "Updated");
    dict.set("dashboard.client_status", "Client Status");
    dict.set("dashboard.sync_frontier", "Sync frontier");
    dict.set("dashboard.loaded", "loaded");
    dict.set("dashboard.not_connected", "not connected");
    dict.set("dashboard.event_frontier", "Event frontier");
    dict.set("dashboard.station_reported", "Station reported");
    dict.set("dashboard.queued_writes", "Queued writes");
    dict.set("dashboard.local_replay_queue", "local replay queue");
    dict.set("dashboard.checking_health", "Checking health");
    dict.set("dashboard.run_health_checks", "Run health checks");
    dict.set("dashboard.health_help", "Run checks after changing the Station. Collaboration starts in Spaces; operational checks stay here.");
    dict.set("dashboard.realm_remark", "Remark");
    dict.set("dashboard.client_status_help", "Operational status stays visible, but separate tool pages are no longer promoted in the main navigation.");
    dict.set("dashboard.snapshot_lower_trust", "lower-trust");
    dict.set("dashboard.snapshot_degraded", "degraded");
    dict.set("dashboard.open_board", "Open Board");
    dict.set(
        "dashboard.contacts_delta",
        "Pending {pending} · Direct {direct}",
    );
    dict.set("dashboard.notification_kind.message", "message");
    dict.set("dashboard.notification_kind.mention", "mention");
    dict.set("dashboard.notification_kind.reply", "reply");
    dict.set("dashboard.notification_kind.assignment", "assignment");
    dict.set("dashboard.notification_kind.schedule", "schedule");
    dict.set("dashboard.notification_kind.invite", "invite");
    dict.set("dashboard.notification_kind.reaction", "reaction");
    dict.set("dashboard.notification_kind.policy", "policy");
    dict.set("dashboard.notification_kind.call", "call");
    dict.set("dashboard.notification_kind.applet", "applet");
    dict.set("dashboard.notification_kind.agent", "agent");
    dict.set("dashboard.notification_kind.moderation", "moderation");
    dict.set("dashboard.notification_kind.system", "system");
    dict.set("dashboard.health.describe", "Describe");
    dict.set("dashboard.health.sync", "Sync");
    dict.set("dashboard.health.api", "API");
    dict.set("dashboard.health.service", "{service} v{version}");
    dict.set("dashboard.health.profiles", "{count} profiles");
    dict.set("dashboard.health.error", "Error: {error}");
}
