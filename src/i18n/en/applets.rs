use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "applets.feedback.configure_forbidden",
        "You do not have permission to configure this applet.",
    );
    dict.set(
        "applets.feedback.configure_rate_limited",
        "Configuration rate limited. Try again in {seconds}s.",
    );
    dict.set(
        "applets.feedback.configure_conflict",
        "Configuration changed. Recover the original request first.",
    );
    dict.set("applets.region", "Applet registry and bridge errors");
    dict.set("applets.registry", "Applet registry");
    dict.set("applets.registry_help", "Spec extensions/applet-integration.md §2 — registrations are emitted from a verified, signed Applet Package. The registry lists every ak.applet.registration the local raw-operation log has observed.");
    dict.set("applets.registry_empty", "No registrations yet.");
    dict.set("applets.bridge_errors", "Bridge errors");
    dict.set("applets.bridge_errors_empty", "No bridge errors observed.");
    dict.set("applets.audit.title", "Installation and revoke audit");
    dict.set("applets.audit.applet", "Applet");
    dict.set("applets.audit.service", "Service");
    dict.set("applets.audit.scope", "Exact scope");
    dict.set("applets.audit.attempt", "Attempt identity");
    dict.set("applets.audit.requested", "Package requested scopes");
    dict.set("applets.audit.approved", "Administrator approved actions");
    dict.set("applets.audit.receipt", "Server receipt");
    dict.set("applets.audit.install_id", "Installation");
    dict.set("applets.audit.registration", "Registration original ref");
    dict.set("applets.audit.epoch", "Registration epoch");
    dict.set("applets.audit.accepted_grant", "Receipt accepted grant");
    dict.set("applets.audit.not_accepted", "Grant not accepted");
    dict.set("applets.audit.rejection", "Rejected scope and reason");
    dict.set("applets.audit.widget", "Widget policy");
    dict.set("applets.audit.no_policy", "No Widget policy declared");
    dict.set(
        "applets.audit.unconfirmed",
        "No receipt; outcome unconfirmed. The original request can be resumed.",
    );
    dict.set("applets.audit.mode", "Revoke mode");
    dict.set(
        "applets.audit.planned_revoke",
        "Planned grant revoke and revision",
    );
    dict.set("applets.audit.affected_actor", "Affected actor");
    dict.set(
        "applets.audit.widget_ref",
        "Public Widget ref to invalidate",
    );
    dict.set("applets.audit.revoke_plan_digest", "Revoke plan digest");
    dict.set("applets.audit.step", "Effect and status");
    dict.set(
        "applets.audit.review_revoke",
        "Revoke plan ready. Review its details before submitting the original request.",
    );
    dict.set("applets.audit.read_cut", "Verified read cut");
    dict.set("applets.audit.current_registration", "Current registration");
    dict.set(
        "applets.audit.original",
        "Registration original Event / Commit",
    );
    dict.set(
        "applets.audit.original_grant",
        "Grant original Event / Commit",
    );
    dict.set("applets.audit.subject", "Grant subject");
    dict.set("applets.audit.actions", "Actions in the original");
    dict.set("applets.audit.resources", "Resources in the original");
    dict.set("applets.audit.current_grant", "Current grant lifecycle");
    dict.set(
        "applets.audit.original_revoke",
        "Revoke original Event / Commit",
    );
    dict.set(
        "applets.audit.disclosed",
        "Matching original disclosed by ownStation",
    );
    dict.set(
        "applets.audit.unknown",
        "Unconfirmed: material missing, withheld, or the read cut changed",
    );
    dict.set("applets.audit.current", "Current state and originals");
    dict.set("applets.audit.refresh", "Read current state and originals");
    dict.set("applets.audit.resume", "Submit / resume original request");
    dict.set(
        "applets.audit.remaining",
        "Operation unfinished. Review each effect and resume the same request.",
    );
    dict.set(
        "applets.audit.received",
        "Completion receipt received. Read current state and originals for confirmation.",
    );
    dict.set(
        "applets.audit.retryable",
        "No confirmed outcome. The original request is retained for retry.",
    );
    dict.set("applets.audit.receipt_notice", "Receipts and local requests are tracking records. Read current state to confirm authority; grant lifecycle alone does not prove every operation condition.");
    dict.set(
        "applets.audit.empty",
        "This Account has no local installation or revoke attempts in this exact scope.",
    );
    dict.set(
        "applets.audit.manager",
        "Bot / Ghost manager binding in verified private material",
    );
    dict.set(
        "applets.audit.actor_registration",
        "Actor registration basis",
    );
    dict.set("applets.audit.actor_gate", "Actor status gate");
    dict.set("applets.pick_realm", "Select a Realm");
    dict.set(
        "applets.admin_required",
        "Realm administrator access required",
    );
    dict.set("applets.access_unknown", "Could not verify access");
    dict.set("applets.check_access", "Checking access…");
    dict.set("applets.ghost_mode", "Ghost provisioning");
    dict.set("applets.ghost_off", "Disabled");
    dict.set("applets.ghost_controller", "Controller approval");
    dict.set("applets.ghost_policy", "Realm policy");
    dict.set("applets.delegate", "Delegate native actors");
    dict.set("applets.e2ee", "Join encrypted conversations");
    dict.set("applets.widget", "Allow widget");
    dict.set("applets.revoke_mode", "Revoke access");
    dict.set("applets.runtime_only", "Runtime only");
    dict.set("applets.widget_only", "Widget only");
    dict.set("applets.revoke_all", "Entire installation");
    dict.set("applets.prepare", "Prepare revocation");
    dict.set("applets.existing", "Existing Realm actor");
    dict.set("applets.actor_did", "Actor principal DID");
    dict.set("applets.configure_actor", "Configure actor");
    dict.set("applets.configuration_request_id", "Configuration request");
    dict.set("applets.signatures", "Approval signatures (JSON)");
    dict.set("applets.export_review", "Export review request");
    dict.set("applets.registration_event", "Registration event JSON");
    dict.set("applets.recheck", "Check again");
    dict.set("applets.import", "Import JSON");
    dict.set("applets.managed_member", "Applet-managed");
    dict.set(
        "applets.bridge_boundary",
        "Bridge · Arkret encryption ends at the bridge",
    );
    dict.set("applets.active_grants", "Active grants");
    dict.set("applets.grant_unknown", "Grant status unknown");
    dict.set("applets.no_grants", "No active grants");
    dict.set("applets.installed", "Observed Applet Services");
    dict.set("applets.close_install", "Close install");
    dict.set("applets.open_install", "+ Install applet");
    dict.set(
        "applets.manifest_placeholder",
        "Applet package or installation JSON",
    );
    dict.set(
        "applets.actions_placeholder",
        "approved actions, comma or newline separated",
    );
    dict.set("applets.allow_ghost", "allow Applet-managed Ghost Actors");
    dict.set("applets.preview_plan", "Preview plan");
    dict.set("applets.install", "Install applet");
    dict.set(
        "applets.installed_empty",
        "No Applet Services observed in this Realm.",
    );
    dict.set("applets.trace_events", "Trace events");
    dict.set("applets.revoke_scope", "Uninstall target");
    dict.set("applets.bot_name", "Bot display name (optional)");
    dict.set("applets.create_bot", "Create Bot");
    dict.set(
        "applets.configure_accepted",
        "Bot creation accepted. The Applet manages its keys and devices.",
    );
    dict.set(
        "applets.configure_denied",
        "The configuration request was denied.",
    );
    dict.set(
        "applets.configure_cancelled",
        "The configuration request was cancelled.",
    );
    dict.set(
        "applets.configure_pending",
        "This request is pending. Check its original result before starting another.",
    );
    dict.set("applets.configure_recover", "Check original result");
    dict.set("applets.configure_cancel", "Cancel this request");
    dict.set("applets.configure_retry", "Retry original request");
    dict.set("applets.uninstall", "Uninstall");
    dict.set(
        "applets.trace_empty",
        "No events observed for this applet yet.",
    );
    dict.set("applets.registered_count", "{count} registered");
    dict.set("applets.operation_id", "operation_id {value}");
    dict.set("applets.trace_title", "Accountability trace — {value}");
    dict.set("applets.event_id", "event_id {value}");
    dict.set(
        "applets.feedback.invalid_manifest",
        "Provide installation material or a package with its registration event.",
    );
    dict.set(
        "applets.feedback.preview_account_unavailable",
        "cannot preview install: active account context is unavailable",
    );
    dict.set(
        "applets.feedback.invalid_realm",
        "cannot preview install: invalid Realm id: {error}",
    );
    dict.set("applets.feedback.previewing", "previewing install plan…");
    dict.set(
        "applets.feedback.missing_package_digest",
        "Applet package has no signed package_digest",
    );
    dict.set(
        "applets.feedback.plan_ready",
        "plan ready ({scopes} scope(s), {actions} action(s)); digest {digest}",
    );
    dict.set(
        "applets.feedback.scope_mismatch",
        "preview invalid: effective_scope does not match the request",
    );
    dict.set(
        "applets.feedback.invalid_preview",
        "preview invalid: {error}",
    );
    dict.set("applets.feedback.preview_failed", "preview failed: {error}");
    dict.set(
        "applets.feedback.preview_forbidden",
        "Permission denied for preview.",
    );
    dict.set(
        "applets.feedback.preview_rate_limited",
        "Preview rate-limited. Retry in {seconds}s.",
    );
    dict.set(
        "applets.feedback.preview_conflict",
        "Realm state changed; refresh preview.",
    );
    dict.set(
        "applets.feedback.preview_required",
        "preview the plan before installing",
    );
    dict.set("applets.feedback.installing", "installing applet…");
    dict.set(
        "applets.feedback.installed",
        "✅ Service installed: applet_id {applet_id}. Bots are created separately by the Applet.",
    );
    dict.set(
        "applets.feedback.partially_installed",
        "⚠ partially installed: applet_id {applet_id} — {rejected} scope(s) rejected",
    );
    dict.set("applets.feedback.install_failed", "install failed: {error}");
    dict.set(
        "applets.feedback.revoke_account_unavailable",
        "revoke failed: active account context is unavailable",
    );
    dict.set("applets.feedback.revoking", "revoking applet…");
    dict.set(
        "applets.audit.observed",
        "Service observed; no local installation receipt. Read originals and current state.",
    );
    dict.set("applets.feedback.revoke_failed", "revoke failed: {error}");
}
