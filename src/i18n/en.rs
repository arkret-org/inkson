//! English (`en`) translation dictionary plus its private helper
//! string sets. `english_translations` is the authoritative reference
//! locale; feature modules own their corresponding strings.

mod applets;
mod chat;
mod dashboard;
mod general;
mod kanban;
mod realm;
mod realm_admin;
mod recovery;
mod settings;

mod setup;
use setup::setup_strings;
mod prompts;
use prompts::prompt_copy_strings;
mod contacts;
use contacts::add_contacts_keys;

use super::{BuiltinTranslationDict, TranslationDict, UiLocale};

/// Build the default English translation dictionary.
pub fn english_translations() -> TranslationDict {
    let mut dict = BuiltinTranslationDict::new(UiLocale::En);
    general::populate(&mut dict);
    realm::populate(&mut dict);
    kanban::populate(&mut dict);
    chat::populate(&mut dict);
    settings::populate(&mut dict);
    dashboard::populate(&mut dict);
    realm_admin::populate(&mut dict);
    recovery::populate(&mut dict);
    applets::populate(&mut dict);

    for (state, label, description) in [
        (
            "unconfirmed",
            "Awaiting confirmation",
            "Waiting for the Station to confirm the original request.",
        ),
        (
            "synced",
            "Synced",
            "The accepted write is reflected in the local view.",
        ),
        (
            "optimistic",
            "Draft",
            "Saved locally; not yet queued for sending.",
        ),
        (
            "queued",
            "Queued",
            "Saved in the offline queue, waiting for the network.",
        ),
        (
            "submitted",
            "Sending",
            "Sent for processing; waiting for confirmation.",
        ),
        (
            "accepted",
            "Accepted",
            "The server accepted this write; the local view is catching up.",
        ),
        (
            "soft_failed",
            "Failed",
            "The write did not succeed. Review the error before retrying.",
        ),
        (
            "cas_conflict",
            "Conflict",
            "The write's expected state changed. Refresh and retry.",
        ),
        (
            "quarantined",
            "Under review",
            "This write is waiting for moderation review.",
        ),
    ] {
        dict.set(format!("write_state.{state}.label"), label);
        dict.set(format!("write_state.{state}.description"), description);
    }

    add_r3_error_keys(&mut dict);
    add_generic_error_keys(&mut dict);

    add_contacts_keys(&mut dict);

    add_feedback_keys(&mut dict);

    setup_strings(&mut dict);
    route_label_strings(&mut dict);
    prompt_copy_strings(&mut dict);

    dict.0
}

/// English strings for the unified feedback surface
/// (`components::feedback` — toast host + app banner). zh follows in
/// `add_feedback_keys_zh`; other locales fall back through the
/// `xx → en → key` chain.
fn add_feedback_keys(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "feedback.policy_denied",
        "This action isn't allowed by the server's policy.",
    );
    dict.set(
        "feedback.banner_offline",
        "You are offline. Changes will sync once the connection is restored.",
    );
    dict.set("feedback.toast_overflow", "+{count} more");
    dict.set("feedback.copy_detail", "Copy details");
    dict.set("feedback.dismiss", "Dismiss");
    dict.set("feedback.external_link_failed", "Could not open the link");

    // Wave 1 — operation-feedback toasts (former global status writes).
    dict.set(
        "feedback.account_not_connected",
        "Account is not connected; sign in first",
    );
    dict.set("feedback.contacts_load_failed", "Failed to load contacts");
    dict.set("feedback.realm_leaving", "Leaving Realm: {realm}");
    dict.set("feedback.realm_left", "Left Realm: {realm}");
    dict.set(
        "feedback.realm_leave_failed",
        "Failed to leave Realm {realm}",
    );
    dict.set("feedback.contact_deleting", "Deleting contact: {name}");
    dict.set("feedback.contact_deleted", "Deleted contact: {name}");
    dict.set(
        "feedback.contact_delete_failed",
        "Failed to delete contact {name}",
    );
    dict.set(
        "feedback.direct_open_failed",
        "Could not open the direct conversation",
    );
    dict.set("feedback.direct_temporarily_unavailable", "The identity or authorization needed to create this conversation cannot be verified yet. Please try again shortly.");
    dict.set(
        "feedback.direct_awaiting_founder",
        "Waiting for the other participant to create this conversation first.",
    );
    dict.set(
        "feedback.direct_creation_blocked",
        "Current authorization or runtime state prevents creating this conversation.",
    );
    dict.set(
        "feedback.directory_search_failed",
        "Directory search failed",
    );
    dict.set("feedback.realm_create_failed", "Realm creation failed");
    dict.set("feedback.copied_did", "DID copied");
    dict.set("feedback.copied_handles", "Handles copied");
    dict.set("feedback.copied_device_id", "Device ID copied");
    dict.set("feedback.avatar_updated", "Avatar updated");
    dict.set("feedback.mimi_failed", "MIMI request failed");
    dict.set("feedback.notification_kind_enabled", "{label} enabled");
    dict.set("feedback.notification_kind_muted", "{label} muted");
    dict.set(
        "feedback.override_pick_realm",
        "Pick a Realm before adding an override",
    );
    dict.set("feedback.watch_level_set", "Set {realm} to {level}");
    dict.set("feedback.override_removed", "Removed override for {realm}");
    dict.set(
        "feedback.overrides_cleared",
        "Cleared all per-Realm overrides",
    );
    dict.set("feedback.push_registered", "Push registered: {label}");
    dict.set("feedback.push_register_failed", "Push registration failed");
    dict.set("feedback.push_unregistered", "Push unregistered");
    dict.set("feedback.push_unregister_failed", "Push unregister failed");
    dict.set(
        "feedback.presence_visibility_set",
        "Presence visibility: {visibility}",
    );
    dict.set(
        "feedback.read_receipt_default_send_on",
        "Read receipts: send by default",
    );
    dict.set(
        "feedback.read_receipt_default_send_off",
        "Read receipts: skip by default",
    );
    dict.set(
        "feedback.read_receipt_default_display_on",
        "Read receipts: shown in conversations",
    );
    dict.set(
        "feedback.read_receipt_default_display_off",
        "Read receipts: hidden in conversations",
    );
    dict.set(
        "feedback.read_receipt_override_send",
        "Read receipts for {realm}: send",
    );
    dict.set(
        "feedback.read_receipt_override_skip",
        "Read receipts for {realm}: skip",
    );
    dict.set(
        "feedback.read_receipt_override_inherit",
        "Read receipts for {realm}: inherit default",
    );
    dict.set(
        "feedback.realm_remark_saved",
        "Realm remark saved: {realm} \u{2192} {name}",
    );
    dict.set(
        "feedback.realm_remark_cleared",
        "Realm remark cleared for {realm}",
    );
    dict.set(
        "feedback.enter_realm_and_name",
        "Choose a Realm and enter a local name",
    );
    dict.set(
        "feedback.invalid_realm_id",
        "Realm ID must start with ak:realm:",
    );
}

/// R3 spec sync (b47ff6ec) — English toast / inline-error strings for
/// the new error codes. Sub-grouped into agent FSM, media binding,
/// handle wire-level enforce, and recovery proof.
fn add_r3_error_keys(dict: &mut BuiltinTranslationDict) {
    // Agent authorization.
    dict.set(
        "error.agent.proof_invalid",
        "Proof signature did not verify — re-sign the request and retry.",
    );
    dict.set(
        "error.agent.paused",
        "Agent is paused. Resume the agent before retrying.",
    );
    dict.set(
        "error.agent.deactivated",
        "Agent is permanently deactivated. Provision a new agent to continue.",
    );
    dict.set(
        "error.agent.accountability_grant_missing",
        "The agent's owner approval is missing or out of date. Reconnect the agent's approval, then try again.",
    );
    dict.set(
        "error.agent.approval_already_consumed",
        "This approval nonce was already consumed. Request a fresh approval.",
    );
    dict.set(
        "error.agent.approval_expired",
        "This confirmation reached the Station after its expiry. Ask the agent for a new request, then confirm again.",
    );
    dict.set(
        "error.agent.approval_required",
        "The confirmation for this action has expired. Confirm the action again before it can be published.",
    );

    // Media binding.
    dict.set(
        "error.call.focus_unavailable_for_client",
        "This call's media connection isn't available in this app. Try again, or leave the call and rejoin.",
    );
    dict.set(
        "error.call.focus_mismatch",
        "The call's connection info is out of sync. Leave and rejoin the call to fix it.",
    );
    dict.set(
        "error.call.unknown_focus_type",
        "This call uses a connection type this app doesn't understand. Update the app to the latest version.",
    );
    dict.set(
        "error.call.token_issuer_unauthorised",
        "The call's access token did not come from this Realm's media service, so the connection was refused.",
    );
    dict.set(
        "error.call.participant_binding_invalid",
        "A participant's call credentials did not pass validation, so they can't join.",
    );
    dict.set(
        "error.call.participant_id_unrecognised",
        "The server reported a participant who isn't in this call. The connection was refused to stay safe.",
    );
    dict.set(
        "error.call.e2ee_key_source_unauthorised",
        "The call's encryption key came from an untrusted source, so it was refused. Keys may only come from the group's own encryption.",
    );
    dict.set(
        "error.call.recording_artifact_pipeline_bypassed",
        "The recording destination isn't a verified Arkret storage location, so recording was refused.",
    );
    dict.set(
        "error.call.transcription_artifact_pipeline_bypassed",
        "The transcript destination isn't a verified Arkret storage location, so transcription was refused.",
    );
    dict.set(
        "error.call.media_service_binding_uncovered",
        "This Realm hasn't approved the call's media service, so joining was refused. Ask an admin to review the call settings.",
    );
    dict.set(
        "error.call.media_plaintext_service_not_authorised",
        "This media service isn't allowed to handle unencrypted media, so the connection was refused.",
    );
    dict.set(
        "error.call.media_plaintext_warning_required",
        "Show the plaintext-media security warning and obtain explicit confirmation before joining this call.",
    );
    dict.set(
        "error.call.mls_governance_binding_stale",
        "The call's approval record is out of date for the current media policy, so the connection was refused. Rejoin the call to refresh it.",
    );
    dict.set(
        "error.call.desktop_media_unavailable",
        "Desktop calling isn't ready in this build yet. Use the web app to place this call.",
    );
    dict.set(
        "error.invite.live_target_occupied",
        "This person already has a live invite to this Realm, so a second one wasn't created.",
    );

    // Recovery.
    dict.set(
        "error.recovery.policy_mismatch",
        "Recovery policy mismatch: the on-server policy version differs from the request.",
    );
    dict.set(
        "error.recovery.challenge_proof_invalid",
        "Recovery challenge proof did not verify. Re-collect the proof and retry.",
    );
}

/// Generic API-error copy for the user-facing error funnel
/// ([`crate::api_error::display_user_facing`]). These keys cover the common
/// server-failure classes that have no dedicated `error.*` key; every
/// string follows the error formula (what happened + what it means + one
/// next action) and carries no protocol identifiers.
fn add_generic_error_keys(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "error.precondition_not_met",
        "The server refused this operation because a required condition is not met. Check the related settings, then try again.",
    );
    dict.set(
        "error.generic",
        "Something went wrong while talking to the server. Try again.",
    );
    dict.set(
        "error.realm_snapshot_capacity_exceeded",
        "This change would make the Realm too large for a complete state snapshot. Reduce the Realm state before trying again.",
    );
    dict.set(
        "error.network_unavailable",
        "Can't reach the server. Check your connection, then try again.",
    );
    dict.set(
        "error.server_format_mismatch",
        "The server responded, but this app cannot read its response format. Refresh or update the app and try again.",
    );
    dict.set(
        "error.server_unavailable",
        "The server is unavailable right now. Check the server address, or wait a moment and try again.",
    );
    dict.set(
        "error.session_expired",
        "Your session has expired. Sign in again to continue.",
    );
    dict.set(
        "error.device_not_authorized",
        "This device isn't authorized for that action. Authorize it from a device that's already signed in, then try again.",
    );
    dict.set(
        "error.rate_limited",
        "Too many requests. Wait a moment, then try again.",
    );
    dict.set(
        "error.invite_locator_unavailable",
        "This invite link is unavailable. It may have expired or been revoked. Ask the other person to generate a fresh invite link in Settings and use it within 15 minutes.",
    );
    dict.set(
        "error.not_found",
        "The server couldn't find what you were looking for. It may have been moved or deleted. Refresh and try again.",
    );
    dict.set(
        "error.permission_denied",
        "You don't have permission to perform this action. Ask a Realm owner or administrator to review your access.",
    );
    dict.set(
        "error.unsupported_profile",
        "This Realm uses a profile this app or server does not support. Update the unsupported component, then try again.",
    );
    dict.set(
        "error.unsupported_protocol_data",
        "This operation uses a protocol data type this app or server does not support. Update the unsupported component, then try again.",
    );
    dict.set(
        "error.invalid_protocol_data",
        "The server rejected data that does not match the current protocol. Refresh and try again; if it continues, report the problem.",
    );
    dict.set(
        "error.realm_state_conflict",
        "This Realm has an unresolved state conflict affecting this operation. Resolve or repair the conflicting Realm state before trying again.",
    );
}

/// Breadcrumb / context-bar labels resolved by `app::feature_gate`.
fn route_label_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("route.dashboard", "Home");
    dict.set("route.login", "Login");
    dict.set("route.register", "Create identity");
    dict.set("route.realms_manage", "Manage Realms");
    dict.set("route.principal_control", "Principal Control");
    dict.set("route.realm", "Realm");
    dict.set("route.chat", "Discussion");
    dict.set("route.direct", "Direct");
    dict.set("route.contacts_manage", "Manage Contacts");
    dict.set("route.contacts", "Contacts");
    dict.set("route.directory", "Search");
    dict.set("route.setup", "Setup");
    dict.set("route.setup_realms", "New Realm");
    dict.set("route.setup_new_space", "New Space");
    dict.set("route.account", "Account");
    dict.set("route.settings", "Settings");
    dict.set("route.notifications", "Notifications");
    dict.set("route.realm_members", "Members");
    dict.set("route.realm_admin", "Realm Settings");
    dict.set("route.realm_admin.profile", "Profile");
    dict.set("route.realm_admin.access", "Access Policy");
    dict.set("route.realm_admin.security", "Security & MLS");
    dict.set("route.realm_admin.federation", "Federation Trust");
    dict.set("route.realm_admin.repair", "Repair & Danger");
    dict.set("route.audit", "Activity & diagnostics");
    dict.set("route.developer", "Activity & diagnostics");
    dict.set("route.board", "Board View");
    dict.set("route.call", "Call");
    dict.set("route.recovery", "Recovery");
    dict.set("route.devices", "Devices");
    dict.set("route.devices_pair", "Add a device");
    dict.set("route.onboarding", "Onboarding");
    dict.set("route.quarantine", "Pending Review");
    dict.set("route.applets", "Applets");

    dict.set("route.settings.server", "Account & server");
    dict.set("route.settings.storage", "Device storage");
    dict.set("route.settings.encryption", "Security");
    dict.set("route.settings.mimi", "Integrations");
    dict.set("route.settings.privacy", "Privacy & sharing");
    dict.set("route.settings.invite_policy", "Who can invite me");
    dict.set("route.settings.blocklist", "Blocked actors");
    dict.set("route.settings.capabilities", "Capabilities");
    dict.set("route.settings.theme", "Appearance & language");
    dict.set("route.settings.release", "Diagnostics");
}
