use super::BuiltinTranslationDict;

pub(super) fn prompt_copy_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("did_health.label.degraded", "Limited");
    dict.set("did_health.label.metadata", "Metadata");
    dict.set("did_health.label.outage", "Offline");
    dict.set("did_health.label.server_metadata", "Server metadata");
    dict.set("did_health.title.degraded", "Identity checks are limited");
    dict.set(
        "did_health.title.metadata_mismatch",
        "Identity info format mismatch",
    );
    dict.set(
        "did_health.title.unavailable",
        "Identity checks are offline",
    );
    dict.set(
        "did_health.title.service_unavailable",
        "Identity service unavailable",
    );
    dict.set("did_health.detail.metadata_mismatch", "The identity service responded, but this app cannot read its response format. Reconnect after updating the app or the identity service.");
    dict.set(
        "did_health.detail.partial",
        "Some identity checks are unavailable right now. Actions that need trust remain paused.",
    );
    dict.set("did_health.detail.unavailable", "The identity service is unavailable. Saved content remains available while the server recovers.");
    dict.set("did_health.detail.server_metadata", "This server did not provide the expected identity metadata, so identity checks are blocked.");
    dict.set(
        "did_health.detail.blocked",
        "Identity checks are blocked until the service recovers.",
    );
    dict.set(
        "recovery_setup.err_requires_account",
        "Sign in before setting up a recovery key.",
    );
    dict.set(
        "recovery_setup.err_generation_failed",
        "The recovery key couldn't be generated ({error}). Try again.",
    );
    dict.set(
        "recovery_setup.status_after_generate",
        "Write the 24 words down offline, then re-enter them. Nothing has been published yet.",
    );
    dict.set("recovery_setup.generating", "Generating recovery key…");
    dict.set(
        "recovery_setup.generating_replacement",
        "Generating a new recovery key…",
    );
    dict.set(
        "recovery_setup.save_first_guard",
        "Save these 24 words first, then confirm them below.",
    );
    dict.set("recovery_setup.aria_label", "Set up your recovery key");
    dict.set(
        "recovery_setup.title",
        "Set up your recovery key (24 words)",
    );
    dict.set("recovery_setup.subtitle", "Required before encryption");
    dict.set("recovery_setup.device_unauthorized", "This device isn't authorized to save recovery data yet. The words stay on this screen only. Authorize this device and try again with the same words, or restore with your existing recovery key.");
    dict.set("recovery_setup.registered", "Enter the 24 words you saved when you registered this account. A new key cannot unlock the recovery policy you registered.");
    dict.set("recovery_setup.intro", "Generate 24 words here and write them down somewhere safe offline, then continue to encrypted Realms. Arkret cannot recover these words for you.");
    dict.set(
        "recovery_setup.generated_key_label",
        "Recovery key (24 words)",
    );
    dict.set("recovery_setup.copied", "Copied");
    dict.set("recovery_setup.copy_words", "Copy words");
    dict.set("recovery_setup.download", "Download .txt");
    dict.set("recovery_setup.save_warning", "Save these words now. They are never uploaded, and won't be shown again once you close this window.");
    dict.set(
        "recovery_setup.confirm_label",
        "Re-enter the saved recovery key",
    );
    dict.set(
        "recovery_setup.confirm_placeholder",
        "Type or paste the 24 words you saved",
    );
    dict.set("recovery_setup.confirm_hint", "You can continue only when the words match exactly. If they're wrong, generate a new key and save that one instead.");
    dict.set(
        "recovery_setup.restore_button",
        "Restore with existing recovery key",
    );
    dict.set("recovery_setup.close", "Close");
    dict.set("recovery_setup.try_again", "Try again");
    dict.set("recovery_setup.generating_button", "Generating…");
    dict.set("recovery_setup.not_now", "Not now");
    dict.set("recovery_setup.regenerate", "Generate a new key");
    dict.set(
        "recovery_setup.close_unpublished",
        "Close without publishing",
    );
    dict.set(
        "recovery_setup.err_word_count",
        "You entered {entered} of 24 words. Complete the phrase, then confirm again.",
    );
    dict.set(
        "recovery_setup.err_word_mismatch",
        "Word {index} does not match this recovery key. Fix it and confirm again.",
    );
    dict.set(
        "recovery_setup.publishing",
        "Saved copy confirmed. Publishing your recovery settings and first encrypted backup…",
    );
    dict.set(
        "recovery_setup.metadata_save_failed",
        "Recovery was set up, but local details couldn't be saved on this device.",
    );
    dict.set("recovery_setup.confirm_button", "Confirm saved key");
    // identity-handles.md §3.8.2 step 5 — every fallback rung MUST be
    // visually marked so a degraded label never looks like a resolved one.
    dict.set("identity.tier.cached", "Cached name");
    dict.set(
        "identity.tier.cached_detail",
        "Shown from a saved copy. We could not re-check this name just now.",
    );
    dict.set("identity.tier.name_only", "Unverified name");
    dict.set(
        "identity.tier.name_only_detail",
        "This is the name captured earlier, not a checked one.",
    );
    dict.set("identity.tier.unresolved", "Name unavailable");
    dict.set(
        "identity.tier.unresolved_detail",
        "We could not look up a name for this account, so the account id is shown.",
    );
    dict.set("settings.devices.title", "Device access");
    dict.set(
        "settings.devices.subtitle",
        "Review trusted devices or approve another one.",
    );
    dict.set("settings.devices.help", "Manage the devices bound to your account. Revoking a device removes it from the active set and triggers MLS leaf removal in any E2EE Realm the device participates in.");
    dict.set("settings.devices.tabs_aria_label", "Device settings");
    dict.set("settings.devices.tab_list", "Devices");
    dict.set("settings.devices.tab_add", "Add a device");
    dict.set("settings.devices.refresh", "Refresh");
    dict.set("settings.devices.active_title", "Active devices");
    dict.set("settings.devices.empty_title", "No devices loaded yet");
    dict.set(
        "settings.devices.empty_message",
        "Loading your devices… or click Refresh to retry.",
    );
    dict.set("settings.devices.column_device", "Device");
    dict.set("settings.devices.column_verification", "Verification");
    dict.set("settings.devices.column_authorized", "Authorized");
    dict.set("settings.devices.column_actions", "Actions");
    dict.set("settings.devices.this_device", "this device");
    dict.set("settings.devices.state_verified", "Verified");
    dict.set("settings.devices.state_unresolved", "Unresolved");
    dict.set("settings.devices.state_stale", "Stale");
    dict.set("settings.devices.source_title", "Verified via {source}");
    dict.set("settings.devices.source_genesis", "account creation");
    dict.set("settings.devices.source_pairing_code", "pairing code");
    dict.set("settings.devices.custody_self", "Self-custody");
    dict.set("settings.devices.custody_enterprise", "Enterprise custody");
    dict.set(
        "settings.devices.generation",
        "Generation {number} · {custody}.",
    );
    dict.set(
        "settings.devices.anchor",
        "This device is the anchor. Its authorization has no 90-day limit.",
    );
    dict.set(
        "settings.devices.certificate",
        "Approved by {issuer}. Expires {expiry}.",
    );
    dict.set(
        "settings.devices.renew_soon",
        "Renew within a week using an eligible device.",
    );
    dict.set(
        "settings.devices.can_approve",
        "This device can approve other endpoints.",
    );
    dict.set(
        "settings.devices.cannot_approve",
        "Approval requires the anchor or a first-level device.",
    );
    dict.set(
        "settings.devices.authority_missing",
        "Signing authority unavailable. Refresh the device list or use account recovery.",
    );
    dict.set(
        "settings.devices.fenced",
        "Previous generation. Only approve a device you still control.",
    );
    dict.set("settings.devices.authority_warning", "A service may hide a revocation on first contact. Revoking access cannot recover information already shared. Recover the account if no eligible device is online.");
    dict.set(
        "settings.devices.reconfirm_wait",
        "Sign in on device {device} within 15 minutes to complete approval.",
    );
    dict.set("settings.devices.reconfirm_success", "Device approved.");
    dict.set(
        "settings.devices.reconfirm_failed",
        "Device approval failed. {error}",
    );
    dict.set(
        "settings.devices.source_reconfirmation",
        "confirmed again after generation change",
    );
    dict.set("settings.devices.source_recovery", "account recovery");
    dict.set(
        "settings.devices.state_title",
        "Device verification state: {state}",
    );
    dict.set("settings.devices.revoke_title", "Revoke device");
    dict.set(
        "settings.devices.revoke_recovery_label",
        "Recovery Key (24 words)",
    );
    dict.set(
        "settings.devices.revoke_recovery_placeholder",
        "Your 24-word Recovery Key — required to rotate encrypted history backups",
    );
    dict.set("settings.devices.revoke_confirm", "Confirm revoke");
    dict.set("settings.devices.accept_title", "Approve using a link");
    dict.set(
        "settings.devices.accept_body",
        "Paste the complete pairing link from the new device here. Compare its code and identity before approving.",
    );
    dict.set(
        "settings.devices.accept_placeholder",
        "Paste the complete pairing link (…#token=…&proof=…)",
    );
    dict.set("settings.devices.session_active", "Signed in");
    dict.set("settings.devices.session_inactive", "Not signed in");
    dict.set("agents.key.reconfirm", "Reapprove this runtime key");
    dict.set("settings.devices.reconfirm", "Approve rejoining");
    dict.set("settings.devices.revoke_self_blocked", "Cannot self-revoke");
    dict.set("settings.devices.revoke", "Revoke");
    dict.set("settings.devices.revoke_body_before", "This will write ");
    dict.set("settings.devices.revoke_body_after", " to your principal control Realm, remove the device from any E2EE Realm it participates in, and rotate the account MLS history secret. The action cannot be undone.");
    dict.set("settings.devices.accept_resolving", "Resolving…");
    dict.set("settings.devices.accept_resolve", "Resolve link");
    dict.set(
        "settings.devices.accept_rejected",
        "Pairing request dismissed. Nothing was approved.",
    );
    dict.set("settings.devices.accept_device_name", "Device name");
    dict.set("settings.devices.accept_device_id", "Device id");
    dict.set("settings.devices.accept_key_fingerprint", "Key fingerprint");
    dict.set(
        "settings.devices.accept_gate_audience",
        "Approving account server",
    );
    dict.set("settings.devices.accept_account_id", "Account being joined");
    dict.set("settings.devices.accept_code_title", "Approve using a code");
    dict.set(
        "settings.devices.accept_code_body",
        "Type the eight-character code shown on the new device. It reaches the same request as the link, and claiming it approves nothing on its own.",
    );
    dict.set(
        "settings.devices.accept_code_placeholder",
        "8-character code",
    );
    dict.set("settings.devices.accept_code_claim", "Look up code");
    dict.set("settings.devices.accept_code_claiming", "Looking up…");
    dict.set("settings.devices.accept_unnamed_device", "Not provided");
    dict.set("settings.devices.revoke_threat_note", "Revoking is not a remote wipe. It cannot erase secrets or cached history already copied onto that device. Treat a lost or stolen device as able to read anything it kept before you revoked it.");
    dict.set("audit.title", "Audit log");
    dict.set("audit.help", "Some Realms record every read, others record every write. This view is read-only and shows only what this device has already seen.");
    dict.set("audit.access_events", "Reads recorded");
    dict.set(
        "audit.access_events_hint",
        "Recorded when a Realm logs every read",
    );
    dict.set("audit.total_observed", "Total seen here");
    dict.set(
        "audit.total_observed_hint",
        "Only what this device has synced so far",
    );
    dict.set("audit.empty_title", "No audit records yet");
    dict.set("audit.empty_message", "Nothing has been recorded yet. Records appear only for Realms whose settings ask for them.");
    dict.set("quarantine.title", "Pending review");
    dict.set("quarantine.status", "Items waiting for your decision are stored privately for you. Review controls appear once the consent flow is available.");
    dict.set("quarantine.invite_delivery_title", "Invitations");
    dict.set(
        "quarantine.invite_delivery_hint",
        "Someone invited you to a Realm. Accepting builds a consent grant; you may still decide about the invitation itself separately.",
    );
    dict.set(
        "quarantine.consent_request_title",
        "Contact permission requests",
    );
    dict.set(
        "quarantine.consent_request_hint",
        "Someone asked for your permission to reach you. Accepting builds a consent grant and nothing else; they retry on their own afterwards.",
    );
    dict.set("quarantine.empty", "Nothing is waiting for your decision.");
    dict.set("quarantine.scope_label", "Requested for");
    dict.set(
        "consent.grant.grantee_station_label",
        "Grantee Station DID (required unless the grantee is a full account selector)",
    );
    dict.set(
        "consent.request.holder_station_label",
        "Holder Station DID (required unless the holder is a full account selector)",
    );
    dict.set("quarantine.expires_label", "Discarded after");
    dict.set("theme.switcher_aria_label", "Theme");
    dict.set("common.delete", "Delete");
    dict.set("app.boot.opening_secure_storage", "Opening secure storage");
    dict.set(
        "app.boot.account_restore_failed",
        "Couldn’t restore local account data",
    );
    dict.set(
        "app.boot.account_restore_retry",
        "Your local account data has been retained. Reload to retry or sign in to another account.",
    );
    dict.set(
        "app.boot.loading_keys",
        "Loading encrypted account and device keys…",
    );
    dict.set(
        "app.recovery.incomplete_title",
        "Recovery setup is incomplete",
    );
    dict.set("app.recovery.incomplete_body", "Generate your Recovery Key (24 words) before relying on this account. Backups are stored server-side as ciphertext only; Arkret cannot recover the 24 words for you.");
    dict.set("app.recovery.configure", "Configure recovery");
    dict.set("app.recovery.history_status", "Encrypted history status");
    dict.set("app.recovery.history_status_body", "Encrypted-history recovery needs an account MLS secret; if this is a brand-new account, the app will prompt again after your first encrypted write creates material that can be backed up.");
    dict.set("app.nav.main_navigation", "Main navigation");
    dict.set("app.nav.resize_menu", "Drag to resize menu");
    dict.set("app.nav.scope_toggle", "Collaboration and contacts");
    dict.set("app.nav.show_navigation", "Show navigation");
    dict.set("app.nav.hide_navigation", "Hide navigation");
    dict.set("app.brand.home", "Inkson | Arkret Home");
    dict.set("app.main_content", "Main content");
    dict.set("app.sidebar.hide_own_agents", "Hide your AI agents");
    dict.set("app.sidebar.show_own_agents", "Show your AI agents");
    dict.set("app.sidebar.opening", "Opening...");
    dict.set("app.sidebar.agent_badge", "AI agent");
    dict.set("app.sidebar.public_agent_badge", "Public agent");
    dict.set("app.sidebar.private_agent_badge", "Private agent");
    dict.set("app.sidebar.remark", "Remark");
    dict.set(
        "app.sidebar.remark_title",
        "Local remark (private to this account)",
    );
    dict.set("app.sidebar.direct_badge", "DM");
    dict.set("app.sidebar.agent_count", "Agents {count}");
    dict.set("app.sidebar.contact_actions", "Contact actions");
    dict.set("app.sidebar.resize", "Resize sidebar");
    dict.set("app.sidebar.join_realm", "Join an existing Realm");
    dict.set("app.sidebar.realm_actions", "Realm actions");
    dict.set("app.sidebar.expand_realm", "Expand Realm");
    dict.set("app.sidebar.collapse_realm", "Collapse Realm");
    dict.set("app.sidebar.close_row_actions", "Close row actions");
    dict.set("app.sidebar.delete_contact", "Delete Contact");
    dict.set("app.topbar.current_view", "Current view: {surface}");
    dict.set("app.topbar.open_global_search", "Open global search");
    dict.set("app.account.did", "DID");
    dict.set("app.account.server", "Server");
    dict.set("app.account.switch_accounts", "Switch accounts");
    dict.set("app.account.manage", "Manage accounts");
    dict.set("app.account.edit_profile", "Edit profile");
    dict.set("app.account.current", "Current");
    dict.set("settings.app_sessions.title", "App logins");
    dict.set(
        "settings.app_sessions.loading",
        "Checking your sign-in provider…",
    );
    dict.set(
        "settings.app_sessions.unavailable",
        "Your sign-in provider does not offer app login management for this account.",
    );
    dict.set(
        "settings.app_sessions.failed",
        "Could not check the sign-in provider. Reopen account settings to retry.",
    );
    dict.set(
        "settings.app_sessions.open",
        "Manage app logins at the provider",
    );
    dict.set("settings.account.session_title", "Session on this device");
    dict.set(
        "settings.account.sign_out_hint",
        "Signing out here keeps your other accounts signed in.",
    );
    dict.set("app.account.sign_out_current", "Sign out of this account");
    dict.set(
        "app.account.logout_unconfirmed",
        "Signed out locally. Remote sign-out is unconfirmed.",
    );
    dict.set("app.account.sign_out_all", "Sign out of all accounts");
    dict.set("app.account.signing_out", "Signing out…");
    dict.set(
        "app.account.sign_out_failed",
        "Sign out could not be completed. Please retry.",
    );
    dict.set("app.account.switching", "Switching account…");
    dict.set("app.account.switch", "Switch account");
    dict.set("app.account.unnamed", "Unnamed account");
    dict.set(
        "login.cancel_previous",
        "Cancel and return to previous account",
    );
    dict.set("login.device_revocation_pending", "This device has a pending revocation. Check its status on an authorized device before retrying.");
    dict.set("login.device_revoked", "This device has been revoked. Use an authorized device or your recovery material to set up a new one.");
    dict.set("login.device_generation_fenced", "This device belongs to an earlier recovery generation. Check your account recovery status before trying again.");
    dict.set(
        "login.superseded",
        "This sign-in was superseded. Return to the current account or start sign-in again.",
    );
    dict.set("login.restart_sign_in", "Start sign-in again.");
    dict.set(
        "login.device_store_retry",
        "Could not read saved device security data. Reopen browser storage and retry sign-in.",
    );
    dict.set("login.saved_device_key_missing", "This browser remembers the account, but its device key is missing. Use another authorized device to approve this one, or choose account recovery.");
    dict.set("app.account.return_previous", "Back to previous account");
    dict.set("app.account.choose", "Choose a saved account");
    dict.set("app.account.add", "Sign in to another account");
    dict.set(
        "app.account.saved_unavailable",
        "Saved accounts could not be loaded. Your data has been retained.",
    );
    dict.set(
        "app.account.switch_failed",
        "Account switching failed. Your saved accounts have been retained. Please retry.",
    );
    dict.set("account.not_signed_in", "Not signed in");
    dict.set("visibility.pill_title", "Who can find and see this");
    dict.set("moderation.workbench_aria_label", "Moderation decisions");
    dict.set("moderation.decide_title", "Record a decision");
    dict.set("moderation.decide_badge", "Decision");
    dict.set(
        "moderation.target_placeholder",
        "What this decision applies to",
    );
    dict.set("moderation.decide_submit", "Record decision");
    dict.set("moderation.standing_title", "Decisions in force");
    dict.set("moderation.pending_tab", "Pending review");
    dict.set(
        "moderation.pending_empty",
        "No items awaiting manual review.",
    );
    dict.set("moderation.approve", "Approve");
    dict.set("moderation.reject", "Reject");
    dict.set(
        "moderation.standing_empty",
        "No decisions are in force on this device yet.",
    );
    dict.set(
        "moderation.decision_row_summary",
        "Applies to {target} — {reason}",
    );
    dict.set("moderation.lift", "Lift decision");
    dict.set(
        "device_pair.aria_label",
        "A new device is requesting access to your account",
    );
    dict.set("device_pair.title", "New device wants to join your account");
    dict.set("device_pair.subtitle", "Device pairing");
    dict.set("device_pair.body", "A device is asking to be added to your account. Approve it only if you started this — compare the code below on both devices first.");
    dict.set("device_pair.platform", "Platform: {platform}");
    dict.set("device_pair.expires", "Request expires {time}");
    dict.set(
        "device_pair.compare_code",
        "Compare this code on both devices",
    );
    dict.set("device_pair.approving", "Approving…");
    dict.set(
        "device_pair.err_approval_failed",
        "Couldn't approve the device: {error}",
    );
    dict.set("device_pair.reject", "Reject");
    dict.set("device_pair.approve", "Approve");
    dict.set("manage.realms_title", "Manage Realms");
    dict.set("manage.realms_start_title", "Create or join a Realm");
    dict.set(
        "manage.realms_start_hint",
        "Start your own shared workspace, or join one with an invitation.",
    );
    dict.set(
        "manage.realms_create_hint",
        "Bring your boards, chats, and members together in one place.",
    );
    dict.set("manage.realms_collection", "Your Realms");
    dict.set("manage.principal_control_button", "PCR");
    dict.set(
        "manage.principal_control_subtitle",
        "System identity and device authority. It is separate from collaboration Realms.",
    );
    dict.set("manage.principal_control_purpose_label", "Purpose");
    dict.set(
        "manage.principal_control_purpose_value",
        "Identity, device authorization, and recovery control",
    );
    dict.set("manage.principal_control_realm_id", "Realm ID");
    dict.set(
        "manage.principal_control_no_business_surfaces",
        "This control-plane Realm does not provide Boards, Spaces, discussions, members, or other business surfaces.",
    );
    dict.set(
        "manage.principal_control_unavailable",
        "The accepted Principal Control Realm has not arrived in the local projection yet.",
    );
    dict.set("manage.back_to_realms", "Back to Realm management");
    dict.set(
        "manage.realms_empty_hint",
        "Realms will appear here once sync finishes.",
    );
    dict.set(
        "manage.no_results_hint",
        "Try a different search to see more.",
    );
    dict.set("manage.row_encrypted", "Encrypted");
    dict.set("manage.row_unencrypted", "Unencrypted");
    dict.set("manage.row_spaces", "{count} spaces");
    dict.set("manage.contacts_title", "Manage contacts");
    dict.set("manage.search_contacts", "Search contacts");
    dict.set(
        "manage.contacts_empty_hint",
        "Your contacts appear here once loading finishes.",
    );
    dict.set("manage.contacts_no_results", "No matching contacts");
    dict.set("manage.contact_no_scopes", "No shared scopes");
    dict.set("manage.contact_dm", "DM {state}");
    dict.set("manage.contact_no_dm", "No DM");
    dict.set("poll_provisional", "Votes pending verified history");
    dict.set("contacts.clear_filter", "Clear search");
    dict.set("kanban.ui.summary", "Summary");
    dict.set("kanban.ui.add_summary", "Add summary");
    dict.set("kanban.ui.edit_summary", "Edit summary and labels");
    dict.set("kanban.ui.add_description", "Add description");
    dict.set("kanban.ui.edit_description", "Edit description");
    dict.set("kanban.ui.add_labels", "Add labels");
    dict.set("kanban.ui.security", "Encryption");
    dict.set("kanban.ui.discussion_scope", "Discussion scope");
    dict.set("kanban.ui.people_time", "People and time");
    dict.set("kanban.ui.status_labels", "Labels");
    dict.set(
        "kanban.ui.access_technical",
        "Access and technical information",
    );
    dict.set("search.time_unknown", "Time not provided");
    dict.set("search.empty_body", "Empty body");
    dict.set(
        "search.metadata_only",
        "Metadata only; no readable body available",
    );

    dict.set("common.loading", "Loading…");
    dict.set("call.control.mute", "Mute");
    dict.set("call.control.unmute", "Unmute");
    dict.set("call.control.camera_on", "Turn camera on");
    dict.set("call.control.camera_off", "Turn camera off");
    dict.set("call.control.share_screen", "Share screen");
    dict.set("call.control.stop_sharing", "Stop sharing");
    dict.set("call.control.record", "Record");
    dict.set("call.control.stop_recording", "Stop recording");
    dict.set("call.control.transcribe", "Transcribe");
    dict.set("call.control.stop_transcribing", "Stop transcribing");
    dict.set("call.control.leave", "Leave call");
    dict.set("call.control.you", "You");
    dict.set("call.control.participant", "Call participant");
    dict.set("call.heading", "Call");
    dict.set("call.back_to_chat", "Back to chat");
    dict.set("call.members_failed", "Could not load members.");
    dict.set("call.confirm", "Start call");
    dict.set("call.video_label", "Video call");
    dict.set("call.voice_label", "Voice call");
    dict.set("call.invite_one", "Call 1 member");
    dict.set("call.invite_count", "Call {count} members");
    dict.set("call.members_loading", "Loading members…");
    dict.set(
        "call.peer_missing",
        "This contact’s call details are unavailable.",
    );
    dict.set("call.members_empty", "No members are available to call.");
    dict.set("call.phase.prepare", "Select participants");
    dict.set("call.phase.outgoing", "Calling");
    dict.set("call.phase.incoming", "Incoming call");
    dict.set("call.phase.connecting", "Connecting");
    dict.set("call.phase.active", "In call");
    dict.set("call.phase.ended", "Call ended");
    dict.set("call.direct_unavailable","This platform cannot make peer-to-peer calls. Choose group calling to use the media service.");
    dict.set("call.start_direct", "Start direct call");
    dict.set("call.start_group", "Start group call");
    dict.set("call.recording_pending", "Recording requested");
    dict.set(
        "call.recording_stopped",
        "Recording stopped (finalizing encrypted artifact)",
    );
    dict.set("call.recording_ready", "Encrypted recording ready");
    dict.set("call.recording_failed", "Recording failed");
    dict.set("call.recording_active", "Recording");
    dict.set("call.transcription_pending", "Transcription requested");
    dict.set("call.history_title", "Recordings and transcripts");
    dict.set("call.history_play", "Play recording");
    dict.set("call.history_transcript", "Read transcript");
    dict.set("call.history_processing", "Processing…");
    dict.set("call.history_empty", "No ready recordings or transcripts");
    dict.set(
        "call.history_unavailable",
        "Unable to open this history. Check your connection and restored keys.",
    );
    dict.set(
        "call.transcription_stopped",
        "Transcription stopped (finalizing encrypted artifact)",
    );
    dict.set("call.transcription_ready", "Encrypted transcript ready");
    dict.set("call.transcription_failed", "Transcription failed");
    dict.set("call.transcription_active", "Transcribing");
    dict.set("call.moderation", "Call moderation");
    dict.set("call.choose_target", "Choose a call target");
    dict.set("call.technical_details", "Call technical information");
    dict.set("call.manual_targets", "Advanced: enter call targets");
    dict.set("call.choose_members", "Choose participants");
    dict.set("call.context_hint", "No member context available. Open the relevant conversation or enter a known target in advanced settings.");

    dict.set("permissions.exact", "View exact permission ceiling");
    dict.set(
        "permissions.sources",
        "View permissions, scopes and source details",
    );
    dict.set("permissions.ceiling_note", "These are configured ceilings, not current effective access. Access still depends on Realm membership, participation, effective grants and runtime readiness.");
    dict.set("permissions.read_ceiling", "Read ceiling");
    dict.set("permissions.write_ceiling", "Write and proposal ceiling");
    dict.set(
        "permissions.none",
        "No matching preset selected; see exact actions",
    );
    dict.set("permissions.controller", "Accountable principal");
    dict.set("permissions.account_station", "Account Station");
    dict.set("permissions.runtime_location_note", "The account Station is not a physical runtime location. This projection does not disclose physical location; pairing or runtime replacement changes neither PCR authority nor historical access eligibility.");
    dict.set("permissions.no_runtime_key", "No runtime key authorization reported. Pairing, paused or expired states do not indicate availability.");
    dict.set("permissions.key_expiry", "Runtime key expiry");
    dict.set(
        "permissions.no_fixed_expiry",
        "No fixed expiry; revocation and other constraints still apply",
    );
    dict.set(
        "permissions.details_unavailable",
        "Permission details are not loaded; availability cannot be inferred.",
    );
    dict.set("permissions.package_needed", "Provide complete registration material to choose from the actions requested by that package.");
    dict.set(
        "permissions.package_unverified",
        "Requested permissions · awaiting approval",
    );
    dict.set("permissions.package_expiry", "Package expiry");
    dict.set(
        "permissions.plan_note",
        "Review the plan before installing.",
    );
    dict.set("permissions.action_read_events", "Read authorized events");
    dict.set("permissions.action_read_objects", "Read authorized objects");
    dict.set("permissions.action_send", "Create messages");
    dict.set("permissions.action_react", "Add reactions");
    dict.set("permissions.action_create_strand", "Create Strands");
    dict.set("permissions.action_update_strand", "Update Strands");
    dict.set("permissions.action_relate", "Create relations");
    dict.set("permissions.action_read_blob", "Read authorized blobs");
    dict.set(
        "permissions.action_other",
        "Other requested capability; review its exact definition",
    );
}
