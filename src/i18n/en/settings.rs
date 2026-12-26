use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("settings.section.account", "Account information");
    dict.set("settings.section.agents", "Agents");
    dict.set("settings.section.server", "Server information");
    dict.set("settings.section.devices", "Devices & sessions");
    dict.set("settings.section.storage", "Device storage");
    dict.set(
        "settings.section.encryption",
        "Encrypted history & content keys",
    );
    dict.set(
        "settings.section.recovery",
        "Identity recovery & new devices",
    );
    dict.set("settings.section.mimi", "Integrations");
    dict.set("settings.section.notifications", "Notifications");
    dict.set("settings.section.privacy", "Privacy & sharing");
    dict.set("settings.section.invite_policy", "Who can invite me");
    dict.set("settings.section.consent", "Invites & consent");
    dict.set("settings.section.blocklist", "Block list");
    dict.set("settings.section.capabilities", "Granted permissions");
    dict.set("settings.section.theme", "Appearance & language");
    dict.set("settings.section.release", "Release status");
    dict.set("settings.section.audit", "Audit log");
    dict.set("settings.section.about", "About");
    dict.set("settings.about.client_version", "Client version");
    dict.set(
        "settings.about.spec_version",
        "Arkret specification version",
    );
    dict.set("settings.about.release_date", "Release date");
    dict.set(
        "settings.about.no_release_date",
        "No release date available",
    );
    dict.set("settings.about.build", "Build ID");
    dict.set("settings.section.developer", "Activity & diagnostics");
    dict.set("settings.group.account", "Account");
    dict.set("settings.group.account.hint", "Profile and account server.");
    dict.set("settings.group.security", "Security & access");
    dict.set(
        "settings.group.security.hint",
        "Signed-in devices, recovery, and app authorizations.",
    );
    dict.set("settings.group.privacy", "Privacy");
    dict.set(
        "settings.group.privacy.hint",
        "Profile visibility, invitations and your block list.",
    );
    dict.set("settings.group.preferences", "General");
    dict.set(
        "settings.group.preferences.hint",
        "Notifications, appearance and language.",
    );
    dict.set("settings.group.advanced", "Advanced");
    dict.set(
        "settings.group.advanced.hint",
        "Data, connections, and protocol diagnostics.",
    );
    dict.set("settings.search.label", "Search settings");
    dict.set("settings.search.placeholder", "Search settings…");
    dict.set("settings.proof_mode.label", "Event signing");
    dict.set("settings.proof_mode.real_ed25519", "real Ed25519");
    dict.set("settings.proof_mode.external_signer", "external signer");
    dict.set("settings.proof_mode.production", "no signer (production)");
    dict.set("settings.signer.label", "Active signer");
    dict.set("settings.server.context", "Server information");
    dict.set("settings.server.station", "Station");
    dict.set("settings.server.session", "Session");
    dict.set("settings.server.session_authenticated", "Authenticated");
    dict.set("settings.server.push", "Push");
    dict.set("settings.avatar.account_alt", "Account avatar");
    dict.set("settings.avatar.edit_dialog", "Edit avatar");
    dict.set("settings.avatar.selected_alt", "Selected avatar");
    dict.set(
        "settings.avatar.cleared_synced",
        "Avatar cleared from synced preferences",
    );
    dict.set(
        "settings.avatar.restored_synced",
        "Avatar restored from synced preferences",
    );
    dict.set(
        "settings.avatar.removing",
        "Removing avatar from the public profile.",
    );
    dict.set(
        "settings.avatar.removed",
        "Avatar removed; syncing clear to other devices.",
    );
    dict.set("settings.storage.quota_title", "Browser origin quota");
    dict.set("settings.storage.low_space", "Low space");
    dict.set("settings.storage.origin_total", "Origin total");
    dict.set("settings.storage.used_available", "Used / available");
    dict.set(
        "settings.storage.quota_warning",
        "Browser storage is above 80% of its reported quota.",
    );
    dict.set(
        "settings.storage.quota_guidance",
        "Review local data before the browser starts rejecting writes.",
    );
    dict.set(
        "settings.storage.cache_title",
        "Encrypted message history on this device",
    );
    dict.set("settings.storage.plaintext", "Protected plaintext");
    dict.set("settings.storage.entries", "Protected entries");
    dict.set(
        "settings.storage.eviction_disabled",
        "Clearing history can be permanent",
    );
    dict.set("settings.storage.cache_warning", "This device may hold the only readable copy of older messages. After clearing the cache, you may be unable to open them again here.");
    dict.set(
        "settings.storage.empty",
        "No protected plaintext is cached for this account.",
    );
    dict.set("settings.storage.clear_realm", "Clear Realm cache");
    dict.set("settings.storage.clear_all", "Clear all cached history");
    dict.set("settings.storage.irreversible", "May be irreversible");
    dict.set(
        "settings.storage.clear_confirm",
        "Clear protected plaintext",
    );
    dict.set(
        "settings.storage.quota_summary",
        "{used} of {quota}{percent}",
    );
    dict.set("settings.storage.checking", "Checking browser quota…");
    dict.set(
        "settings.storage.browser_only",
        "Origin quota is reported by browsers only.",
    );
    dict.set(
        "settings.storage.quota_error",
        "Browser quota unavailable: {detail}",
    );
    dict.set(
        "settings.storage.entry_summary",
        "{entries} across {realms} Realms",
    );
    dict.set(
        "settings.storage.realm_summary",
        "{bytes} · {entries} entries ({authored} authored, {received} received)",
    );
    dict.set("settings.storage.target_all", "all Realms");
    dict.set("settings.storage.target_realm", "Realm {realm}");
    dict.set(
        "settings.storage.clear_title",
        "Clear protected plaintext for {target}?",
    );
    dict.set("settings.storage.clear_body", "This removes locally cached authored and received plaintext for {target}. MLS private-state checkpoints are kept, but older ratcheted content may still not open again on this device. This cannot be undone.");
    dict.set("settings.storage.cleared", "Protected plaintext cleared. MLS private-state checkpoints were retained; old content may still be unavailable.");
    dict.set(
        "settings.storage.no_match",
        "Nothing matched that cleanup scope.",
    );
    dict.set(
        "settings.storage.clear_error",
        "Protected plaintext cleanup failed: {detail}",
    );
    dict.set("settings.storage_risks.title", "Storage diagnostics");
    dict.set(
        "settings.storage_risks.bounded_projection",
        "Bounded localStorage projection ",
    );
    dict.set(
        "settings.storage_risks.bounded_projection_hint",
        "localStorage carries the small root/config projection. Account state, E2EE plaintext, session credentials, and key material use the protected IndexedDB tier.",
    );
    dict.set("settings.storage_risks.badge_bounded", "Bounded");
    dict.set(
        "settings.storage_risks.protected_e2ee",
        "Protected E2EE storage ",
    );
    dict.set(
        "settings.storage_risks.protected_e2ee_hint",
        "E2EE plaintext caches and secret account state are encrypted in IndexedDB with a non-extractable SubtleCrypto wrapping key and are never mirrored to localStorage.",
    );
    dict.set(
        "settings.storage_risks.single_tab",
        "Single Active Browser Tab ",
    );
    dict.set(
        "settings.storage_risks.single_tab_hint",
        "Inkson allows one active tab per browser profile so IndexedDB, device keys, MLS state, cursors, and outbound writes have a single owner.",
    );
    dict.set("settings.storage_risks.badge_info", "Info");
    dict.set("settings.storage_risks.filesystem", "Filesystem Storage ");
    dict.set(
        "settings.storage_risks.filesystem_hint",
        "Native filesystem storage is used. Data persists across sessions. Ensure proper file permissions for security.",
    );
    dict.set("settings.storage_risks.badge_ok", "OK");
    dict.set("settings.encryption.badge", "MLS / E2EE");
    dict.set(
        "settings.encryption.always_on",
        "End-to-end encryption is always on for encrypted Realms. Manage your recovery key below.",
    );
    dict.set("settings.key_backup.title", "Recovery options");
    dict.set("settings.key_backup.body", "Encrypted history backups are created automatically when you set up history recovery. Open recovery settings to manage your recovery methods.");
    dict.set("settings.key_backup.open_recovery", "Recovery & backups");
    dict.set("settings.mimi.title", "MIMI interop checks");
    dict.set("settings.mimi.refresh_directory", "Refresh Directory");
    dict.set("settings.mimi.identifier_query", "Identifier Query");
    dict.set("settings.mimi.proxy_download", "Proxy Download");
    dict.set("settings.mimi.directory_badge", "features");
    dict.set("settings.mimi.receipt_title", "Receipt");
    dict.set("settings.mimi.receipt_badge", "last action");
    dict.set("settings.mimi.not_loaded", "Not loaded");
    dict.set("settings.mimi.no_receipt", "No MIMI action receipt");
    dict.set(
        "settings.notifications.defaults_title",
        "Global notification defaults",
    );
    dict.set("settings.notifications.defaults_badge", "synced");
    dict.set(
        "settings.notifications.defaults_body",
        "Apply to every Realm unless you add a per-Realm override below.",
    );
    dict.set("settings.notifications.sound_on", " Sound alerts");
    dict.set("settings.notifications.sound_off", " Sound alerts off");
    dict.set(
        "settings.notifications.sound_enabled",
        "Sound alerts enabled.",
    );
    dict.set(
        "settings.notifications.sound_disabled",
        "Sound alerts disabled.",
    );
    dict.set("settings.notifications.sound_test", "Test sound");
    dict.set(
        "settings.notifications.sound_test_played",
        "Sound alert test played.",
    );
    dict.set(
        "settings.notifications.sound_test_blocked",
        "Enable sound alerts before testing.",
    );
    dict.set("settings.notifications.dnd_mode", "Do not disturb mode");
    dict.set(
        "settings.notifications.dnd_repair",
        "Couldn’t apply the synced Do Not Disturb schedule. Review the settings and save again.",
    );
    dict.set("settings.notifications.dnd", " Do not disturb");
    dict.set("settings.notifications.dnd_off", "Off");
    dict.set("settings.notifications.dnd_now", "Now");
    dict.set("settings.notifications.dnd_scheduled", "Saved schedule");
    dict.set(
        "settings.notifications.overrides_title",
        "Per-realm overrides",
    );
    dict.set(
        "settings.notifications.overrides_body",
        "Pick a Realm and how much it should notify you. This overrides the global defaults above for that Realm only.",
    );
    dict.set(
        "settings.notifications.no_realms",
        "No Realms available yet",
    );
    dict.set("settings.notifications.select_realm", "Select a Realm…");
    dict.set("settings.notifications.notify_label", "Notify me about");
    dict.set(
        "settings.notifications.kind_mention",
        "Mention notifications",
    );
    dict.set(
        "settings.notifications.kind_reaction",
        "Reaction notifications",
    );
    dict.set("settings.notifications.kind_invite", "Invite notifications");
    dict.set(
        "settings.notifications.kind_message",
        "Message notifications",
    );
    dict.set("settings.notifications.kind_enabled", " Enabled");
    dict.set("settings.notifications.kind_muted", " Muted");
    dict.set("settings.notifications.remove_override", "Remove");
    dict.set(
        "settings.notifications.configured_count",
        "{count} configured",
    );
    dict.set("settings.recovery_policy.title", "Account recovery policy");
    dict.set("settings.recovery_policy.description", "If recovery was disabled, enter the previously authorized recovery key. Approving here signs a new policy with this device and the recovery key.");
    dict.set(
        "settings.recovery_policy.republish",
        "Approve recovery policy republication",
    );
    dict.set(
        "settings.recovery_policy.republished",
        "Recovery policy restored.",
    );
    dict.set(
        "settings.mls_recovery.authority_missing",
        "Account recovery details are unavailable. Refresh your account and try again.",
    );
    dict.set("settings.mls_recovery.authority_mismatch", "Recovery details belong to another account. Switch back or refresh this account before trying again.");
    dict.set(
        "settings.mls_recovery.session_missing",
        "Your session is unavailable. Sign in again and retry.",
    );
    dict.set("settings.mls_recovery.badge.loading", "Loading…");
    dict.set(
        "settings.mls_recovery.badge.no_local_secret",
        "Not ready yet",
    );
    dict.set("settings.mls_recovery.badge.backed_up", "Backed up");
    dict.set("settings.mls_recovery.badge.not_backed_up", "Not backed up");
    dict.set("settings.notifications.level_all", "All messages");
    dict.set("settings.notifications.add_override", "Add override");
    dict.set(
        "settings.notifications.overrides_empty",
        "No per-Realm overrides yet. Unconfigured Realms follow the global defaults.",
    );
    dict.set(
        "settings.notifications.clear_overrides",
        "Clear all overrides",
    );
    dict.set("settings.push.title", "Push delivery");
    dict.set("settings.push.badge", "configure");
    dict.set(
        "settings.push.body",
        "Push notification preferences and gateway registration.",
    );
    dict.set("settings.push.current", "Current: {state}");
    dict.set("settings.push.not_registered", "Not registered");
    dict.set("settings.privacy.badge", "visibility controls");
    dict.set(
        "settings.privacy.presence_visibility",
        "Presence visibility",
    );
    dict.set(
        "settings.privacy.presence_visibility.public",
        "Everyone in shared Realms",
    );
    dict.set(
        "settings.privacy.presence_visibility.contacts_only",
        "Contacts only",
    );
    dict.set(
        "settings.privacy.presence_visibility.consent_only",
        "Only explicitly authorized people",
    );
    dict.set(
        "settings.privacy.presence_visibility.nobody",
        "Nobody (appear offline)",
    );
    dict.set("settings.privacy.presence", "Presence");
    dict.set("settings.privacy.status_expiry", "Clear status after");
    dict.set("settings.privacy.status_message", "Status message");
    dict.set("settings.privacy.status_title", "My status");
    dict.set("settings.privacy.status_badge", "manual presence");
    dict.set("settings.privacy.presence_state.auto", "Automatic");
    dict.set("settings.privacy.presence_state.online", "Online");
    dict.set("settings.privacy.presence_state.idle", "Idle");
    dict.set(
        "settings.privacy.presence_state.dnd",
        "Do not disturb (busy)",
    );
    dict.set(
        "settings.privacy.status_message_placeholder",
        "Status message (e.g. In a meeting)",
    );
    dict.set("settings.privacy.status_expiry.never", "Don't clear");
    dict.set("settings.privacy.status_expiry.30m", "Clear in 30 minutes");
    dict.set("settings.privacy.status_expiry.1h", "Clear in 1 hour");
    dict.set("settings.privacy.status_expiry.today", "Clear today");
    dict.set("settings.privacy.status_save", "Save status");
    dict.set("settings.privacy.status_clear", "Clear");
    dict.set(
        "settings.privacy.status_invalid",
        "Status message is invalid: {error}",
    );
    dict.set(
        "settings.privacy.status_state_unknown",
        "Status state is not in the protocol closed set.",
    );
    dict.set("settings.privacy.status_cleared", "Status cleared.");
    dict.set("settings.privacy.status_saved", "Status saved.");
    dict.set("settings.read_receipts.default_badge", "Default");
    dict.set(
        "settings.read_receipts.send_default",
        " Send read receipts by default",
    );
    dict.set(
        "settings.read_receipts.display_default",
        " Show others' read receipts by default",
    );
    dict.set(
        "settings.read_receipts.realm_exceptions",
        "Realm exceptions",
    );
    dict.set("settings.read_receipts.badge_sending", "sending");
    dict.set("settings.read_receipts.badge_skipping", "skipping");
    dict.set("settings.read_receipts.locked", "locked by Realm policy");
    dict.set("settings.read_receipts.switch_to_skip", "Switch to skip");
    dict.set("settings.read_receipts.switch_to_send", "Switch to send");
    dict.set("settings.read_receipts.inherit_default", "Inherit default");
    dict.set("settings.read_receipts.add_skip", "Add (skip)");
    dict.set("settings.read_receipts.add_send", "Add (send)");
    dict.set("settings.remarks.badge_private", "Private");
    dict.set("settings.realm_remarks.title", "Realm remarks");
    dict.set(
        "settings.realm_remarks.empty",
        "No remarks yet. Add one below to distinguish duplicate-titled Realms.",
    );
    dict.set(
        "settings.realm_remarks.local_name_private",
        "Local name (private)",
    );
    dict.set("settings.realm_remarks.local_name", "Local name");
    dict.set("settings.realm_remarks.add", "Add remark");
    dict.set("settings.contact_petnames.title", "Contact petnames");
    dict.set(
        "settings.contact_petnames.body",
        "Petnames are global across all Realms. Add or edit them from an accepted human Contact row; arbitrary DIDs and Realm members cannot receive a petname.",
    );
    dict.set(
        "settings.contact_petnames.empty",
        "No saved contact petnames.",
    );
    dict.set("settings.handle.title", "Handle");
    dict.set(
        "settings.handle.managed_badge",
        "Managed by your organization",
    );
    dict.set(
        "settings.handle.managed_body",
        "Your handle is managed by your organization. This client cannot set or change it directly — request changes through your organization's issuer.",
    );
    dict.set(
        "settings.handle.issuer_link",
        "Manage handle at your organization's issuer",
    );
    dict.set(
        "settings.handle.issuer_link_unavailable",
        "Issuer link unavailable",
    );
    dict.set("settings.theme.light", "Light");
    dict.set("settings.theme.night", "Dark");
    dict.set("settings.theme.system", "Follow system");
    dict.set("settings.language.title", "Language");
    dict.set("settings.session_diagnostics.title", "Session diagnostics");
    dict.set(
        "settings.security.sessions_cursors_title",
        "Sessions & sync cursors",
    );
    dict.set("settings.security.cursor_placeholder", "Sync cursor token");
    dict.set("settings.security.cursor_scope_single", "This cursor");
    dict.set("settings.security.cursor_scope_session", "Same session");
    dict.set("settings.security.cursor_scope_device", "Same device");
    dict.set("settings.security.revoke_cursor", "Revoke cursor");
    dict.set("settings.security.cursor_revoked", "Cursor revoked");
    dict.set("settings.mls_recovery.series_title", "Backup series");
    dict.set("settings.mls_recovery.series_refresh", "Load backup series");
    dict.set(
        "settings.mls_recovery.series_empty",
        "No backup series loaded",
    );
    dict.set(
        "settings.mls_recovery.series_delete_challenge",
        "Delete challenge",
    );
    dict.set(
        "settings.mls_recovery.series_challenge_issued",
        "Delete challenge issued",
    );
    dict.set(
        "settings.security.revoke_all_sessions",
        "Revoke all sessions",
    );
    dict.set("settings.security.sessions_revoked", "Sessions revoked");
    dict.set("settings.register_push", "Register Push");
    dict.set("settings.unregister_push", "Unregister Push");
    dict.set(
        "settings.personal_history.title",
        "Personal history on this replacement device",
    );
    dict.set(
        "settings.personal_history.unavailable_blob",
        "Could not read Blob {blob} for personal original {event}.",
    );
    dict.set(
        "settings.personal_history.unavailable_root",
        "Could not recover root {root} for personal original {event}.",
    );
    dict.set(
        "settings.personal_history.unavailable_original",
        "Could not read personal original {event}.",
    );
    dict.set(
        "settings.personal_history.preparing",
        "This device is authorized. Your home station is preparing the recovery inventory.",
    );
    dict.set("settings.personal_history.progress", "This device is authorized. It has verified and retained {restored}/{total} personal PCR originals. Security cleanup requires checking each of the {groups} groups in the inventory.");
    dict.set(
        "settings.personal_history.restore",
        "Restore history with recovery words",
    );
    dict.set("settings.personal_history.refresh", "Check progress again");
    dict.set(
        "settings.personal_history.cleanup_done",
        "All groups were verified and the security checkpoint was submitted.",
    );
    dict.set(
        "settings.personal_history.cleanup_pending",
        "Group security cleanup is pending.",
    );
    dict.set("settings.mls_recovery.title", "Encrypted history recovery");
    dict.set(
        "settings.mls_recovery.status.loading",
        "Checking backup status…",
    );
    dict.set(
        "settings.mls_recovery.status.no_local_secret",
        "Not yet used encryption — there's nothing to back up until you send an encrypted message or write to an encrypted board.",
    );
    dict.set(
        "settings.mls_recovery.status.backed_up",
        "Backed up — encrypted history can be restored with your 24-word recovery key.",
    );
    dict.set(
        "settings.mls_recovery.status.not_backed_up",
        "Not backed up — create a 24-word recovery key so a fresh browser or device can restore your encrypted history.",
    );
    dict.set(
        "settings.mls_recovery.submit",
        "Create / replace recovery key words",
    );
    dict.set(
        "settings.mls_keypackages.refill_description",
        "If invitations cannot reach this device, publish one bounded batch of fresh MLS KeyPackages.",
    );
    dict.set(
        "settings.mls_keypackages.refill_button",
        "Check and replenish KeyPackages",
    );
    dict.set(
        "settings.mls_keypackages.refill_busy",
        "Checking the local MLS KeyPackage inventory…",
    );
    dict.set(
        "settings.mls_keypackages.refill_done",
        "KeyPackage maintenance complete; published:",
    );
    dict.set(
        "settings.mls_keypackages.refill_failed",
        "MLS KeyPackage refill failed:",
    );
    dict.set("settings.privacy.blocklist.title", "Personal blocklist");
    dict.set(
        "settings.privacy.blocklist.description",
        "Blocked targets are hidden from messages and notifications on your devices. Blocks stay private and do not change what other members see.",
    );
    dict.set("settings.privacy.blocklist.empty_title", "Blocklist empty");
    dict.set(
        "settings.privacy.blocklist.empty_body",
        "You haven't blocked anything yet.",
    );
    dict.set("settings.privacy.blocklist.kind.service", "Service");
    dict.set("settings.privacy.blocklist.kind.realm", "Realm actor");
    dict.set("settings.privacy.blocklist.target.service", "Service ID");
    dict.set(
        "settings.privacy.blocklist.target.realm_actor",
        "Realm actor ID",
    );
    dict.set(
        "settings.privacy.blocklist.target.station",
        "Home Station ID",
    );
    dict.set("settings.privacy.blocklist.target.realm", "Realm ID");
    dict.set("settings.privacy.blocklist.kind.domain", "Domain");
    dict.set("settings.privacy.blocklist.kind.actor", "Person or agent");
    dict.set(
        "settings.privacy.blocklist.applies_summary",
        "Applies to: {surfaces}",
    );
    dict.set(
        "settings.privacy.blocklist.expires_summary",
        "Expires: {expires}",
    );
    dict.set(
        "settings.privacy.blocklist.reason_summary",
        "Reason: {reason}",
    );
    dict.set("settings.privacy.blocklist.unblock", "Unblock");
    dict.set(
        "settings.privacy.blocklist.status.unblocked",
        "Unblocked {target}",
    );
    dict.set("settings.privacy.blocklist.target_type", "Target type");
    dict.set(
        "settings.privacy.blocklist.target.actor",
        "Account or agent ID",
    );
    dict.set("settings.privacy.blocklist.target.domain", "Target domain");
    dict.set(
        "settings.privacy.blocklist.invalid.actor",
        "Enter the complete account or agent identity, including its Station.",
    );
    dict.set(
        "settings.privacy.blocklist.invalid.domain",
        "Enter a valid domain, such as example.com.",
    );
    dict.set("settings.privacy.blocklist.applies_to", "Applies to");
    dict.set(
        "settings.privacy.blocklist.applies_required",
        "Select at least one surface to block.",
    );
    dict.set("settings.privacy.blocklist.surface.messages", "Messages");
    dict.set("settings.privacy.blocklist.surface.mentions", "Mentions");
    dict.set("settings.privacy.blocklist.surface.dm", "Direct messages");
    dict.set("settings.privacy.blocklist.surface.calls", "Calls");
    dict.set("settings.privacy.blocklist.surface.contacts", "Contacts");
    dict.set("settings.privacy.blocklist.surface.applets", "Apps");
    dict.set("settings.privacy.blocklist.surface.presence", "Presence");
    dict.set(
        "settings.privacy.blocklist.surface.notifications",
        "Notifications",
    );
    dict.set("settings.privacy.blocklist.surface.directory", "Directory");
    dict.set(
        "settings.privacy.blocklist.reason_optional",
        "Reason (optional)",
    );
    dict.set("settings.privacy.blocklist.no_reason", "No reason");
    dict.set("settings.privacy.blocklist.expires", "Expires");
    dict.set(
        "settings.privacy.blocklist.expiry.never",
        "Never (permanent)",
    );
    dict.set("settings.privacy.blocklist.expiry.1d", "24 hours");
    dict.set("settings.privacy.blocklist.expiry.7d", "7 days");
    dict.set("settings.privacy.blocklist.expiry.30d", "30 days");
    dict.set("settings.privacy.blocklist.block", "Block target");
    dict.set(
        "settings.privacy.blocklist.status.added",
        "Blocked {target}",
    );
    dict.set(
        "settings.privacy.blocklist.status.duplicate",
        "{target} is already blocked",
    );
    dict.set("settings.avatar.upload", "Upload new avatar");
    dict.set("settings.avatar.replace_image", "Choose another image");
    dict.set("settings.avatar.clear", "Remove avatar");
    dict.set("settings.avatar.uploading", "Uploading avatar…");
    dict.set("settings.avatar.processing", "Preparing avatar…");
    dict.set("settings.avatar.crop_ready", "Adjust crop, then upload.");
    dict.set(
        "settings.avatar.invalid_image",
        "Selected file is not an image.",
    );
    dict.set("settings.avatar.upload_cropped", "Upload cropped avatar");
    dict.set("settings.avatar.cancel_crop", "Cancel crop");
    dict.set("settings.avatar.zoom", "Zoom");
    dict.set("settings.avatar.pan_x", "Horizontal");
    dict.set("settings.avatar.pan_y", "Vertical");
    dict.set("settings.avatar.error", "Avatar upload failed");
    dict.set("settings.account.identity", "Account identity");
    dict.set("settings.profile.display_name", "Display name");
    dict.set("settings.profile.biography", "Bio");
    dict.set("settings.profile.save", "Save profile");
    dict.set("settings.profile.saving", "Saving profile…");
    dict.set("settings.profile.saved", "Profile saved");
    dict.set("settings.profile.save_failed", "Profile save failed");
    dict.set(
        "settings.profile.display_name_required",
        "Display name is required",
    );
    dict.set(
        "settings.profile.invalid_display_name",
        "Invalid display name",
    );
    dict.set(
        "settings.account.no_device_session",
        "No authenticated device session",
    );
    dict.set("settings.account.handles", "Handles");
    dict.set("settings.account.current_device", "Current device");
    dict.set("settings.account.copy_did", "Copy DID");
    dict.set("settings.account.copy_handles", "Copy handles");
    dict.set("settings.account.copy_device_id", "Copy device ID");
    dict.set("settings.invite_locator.reload", "Refresh links");
    dict.set("settings.invite_locator.active", "Active");
    dict.set("settings.invite_locator.consumed", "Used, still revocable");
    dict.set("settings.invite_locator.next", "Next page");
    dict.set("settings.invite_locator.generate", "Generate link");
    dict.set("settings.invite_locator.revoke", "Revoke link");
    dict.set("settings.invite_locator.revoking", "Revoking link…");
    dict.set(
        "settings.invite_locator.revoked",
        "Link revoked. Generate a new link to share again.",
    );
    dict.set(
        "settings.invite_locator.revoke_failed",
        "Revocation could not be confirmed; retry revocation",
    );
    dict.set("settings.invite_locator.scope", "Other links stay active until they expire or you revoke them. Copy this link before leaving the page.");
    dict.set("settings.invite_locator.title", "Invite locator");
    dict.set("settings.invite_locator.expiry", "Expires in 15 min");
    dict.set("settings.invite_locator.issuing", "Issuing secure locator…");
    dict.set(
        "settings.invite_locator.rotating",
        "Rotating secure locator…",
    );
    dict.set(
        "settings.invite_locator.unavailable",
        "Invite locator unavailable",
    );
    dict.set(
        "settings.invite_locator.refresh_failed",
        "Invite locator refresh failed",
    );
    dict.set("settings.invite_locator.qr_aria", "Invite locator QR code");
    dict.set("settings.invite_locator.url_aria", "Invite locator URL");
    dict.set(
        "settings.invite_locator.sign_in",
        "Sign in to show invite locator",
    );
    dict.set("settings.theme.effective", "Currently using: {theme}");
}
