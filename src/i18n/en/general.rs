use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("owned.allowed", "Local check allows this");
    dict.set("owned.unknown", "Local check inconclusive");
    dict.set("owned.pending", "Withdrawal is unconfirmed");
    dict.set("owned.verified", "Current membership verified");
    dict.set("owned.used", "used");
    dict.set("owned.unused", "unused");
    dict.set(
        "owned.verifying",
        "Verifying membership and issuing a new grant…",
    );
    dict.set(
        "owned.changed",
        "Membership changed. Refresh and confirm the new membership before proceeding.",
    );
    dict.set("owned.unreachable", "Selected Strand is unreachable");
    dict.set("owned.mismatch", "Accepted grant binding differs");
    dict.set("owned.create", "Send messages");
    dict.set("owned.add", "Add reactions");
    dict.set("owned.remove", "Remove reactions");
    dict.set("owned.edit", "Edit own messages");
    dict.set("owned.withdraw_message", "Withdraw own messages");
    dict.set("owned.strand", "Read Strand");
    dict.set("owned.events", "Read events");
    dict.set("owned.objects", "Read objects");
    dict.set("owned.info", "Read object information");
    dict.set("owned.content", "Read object content");
    dict.set("owned.history", "Read object history");
    dict.set("owned.offline", "Account disconnected");
    dict.set("owned.rules", "Current Agent governance rules");
    dict.set("owned.scope", "Scope restricted to the selected Strand");
    dict.set("owned.hint", "Confirm only the actions and scope above. Group mode and participation are managed separately. Management restrictions and owner permissions are checked at acceptance and again at execution.");
    dict.set("owned.confirm", "Confirm new grant");
    dict.set("owned.grant", "Authorize my Agent");
    dict.set(
        "owned.refresh",
        "Refresh permissions and management restrictions",
    );
    dict.set("owned.withdraw", "Withdraw grant");
    dict.set(
        "owned.withdrawn",
        "Withdrawn. To grant again, confirm and issue a new record.",
    );
    dict.set(
        "owned.records",
        "My Agent grants remain revocable after leaving or deactivation",
    );
    dict.set("owned.reload", "Reload original grants");
    dict.set("owned.withdraw_rejected", "Withdrawal rejected ({reason})");
    dict.set("owned.rejected", "Grant rejected ({reason})");
    dict.set("owned.policy", "Policy {id}, scope {scope}, default {effect}, valid from {start} to {end}, revision {revision}");
    dict.set(
        "owned.rule",
        "{id} ({effect}), operations {ops}, actions {actions}, scope {scope}",
    );
    dict.set("owned.decision", "{action} ({result}), record {used}");
    dict.set("owned.accepted", "Grant {id} accepted. Refreshing status…");
    dict.set("owned.status", "Accepted {id}, status {status}");
    dict.set("owned.actions", "Granted actions {actions}");
    dict.set("owned.resources", "Granted scope {scope}");
    dict.set(
        "owned.effective",
        "Current permissions and management check {effective}",
    );
    dict.set("owned.subject", "Full Agent identity {identity}");
    dict.set("owned.preview", "{action}, owner {owner}, Agent {agent}");
    dict.set("owned.move.pending", "Pending commit");
    dict.set("owned.move.active", "Effective");
    dict.set("owned.move.rejected_move", "Rejected by governance");
    dict.set("owned.move.binding", "Awaiting MLS binding coverage");
    dict.set("attention.full_chat", "Back to full conversation");
    dict.set("attention.inviter", "Invited by");
    dict.set("attention.invites", "Pending invitations");
    dict.set("attention.unread_realms", "Realms with unread activity");
    dict.set("attention.unread_chats", "unread chats");
    dict.set("attention.requests", "Incoming requests");
    dict.set("attention.approvals", "Pending approvals");
    dict.set("attention.actions", "Needs your attention");
    dict.set("attention.join", "Join Realm");
    dict.set("attention.show_all", "Show all");
    dict.set("attention.only_unread", "Only unread");
    dict.set("attention.unread", "Unread activity");
    dict.set("attention.processing", "Waiting for confirmation…");
    dict.set("attention.closed", "This request is no longer pending.");
    dict.set("attention.mark_read", "Mark as read");
    dict.set("app.switch_view", "Switch view");
    dict.set("contacts.my_agent", "My Agent");
    dict.set("contacts.empty", "No contacts yet");
    dict.set("contacts.sign_in", "Sign in to load contacts");
    dict.set("contacts.state.expired", "Expired");
    dict.set("nav.realms", "Realms");
    dict.set("nav.dashboard", "Home");
    dict.set("nav.directory", "Directory");
    dict.set("nav.notifications", "Notifications");
    dict.set("nav.settings", "Settings");
    dict.set("nav.collaboration", "Collaboration");
    dict.set("nav.private_chats", "Chats");
    dict.set("nav.contacts", "Contacts");
    dict.set("search.result_source", "Search result source");
    dict.set("search.source_event", "Event");
    dict.set("search.source_commit", "Covering commit");
    dict.set("search.title", "Search messages");
    dict.set("search.placeholder", "Search across all your Realms...");
    dict.set(
        "search.results.empty",
        "Type a query to search across your Realms.",
    );
    dict.set("search.results.loading", "Searching…");
    dict.set("search.results.error", "Search failed");
    dict.set("search.no_results", "No matches found.");
    dict.set("search.index", "Search index");
    dict.set("search.back", "Back to dashboard");
    dict.set("search.no_body", "<no body>");
    dict.set("search.open_task", "Open task");
    dict.set("search.open_message", "Open message");
    dict.set("search.open", "Open");
    dict.set(
        "search.account_unavailable",
        "The active account is unavailable. Sign in again to search.",
    );
    dict.set("search.kind.message", "Message");
    dict.set("consent.resume_original", "Resume original pending sends");
    dict.set(
        "consent.replace_failed",
        "Permissions replacement is incomplete: {error}",
    );
    dict.set("consent.edit_peer", "Edit permissions");
    dict.set(
        "consent.empty_set",
        "No permissions; a saved revision remains.",
    );
    dict.set("consent.not_before", "Valid from (RFC 3339, optional)");
    dict.set("consent.expires_at", "Expires at (RFC 3339, optional)");
    dict.set("consent.reason", "Reason (optional)");
    dict.set("consent.retained_fields", "Existing constraints and evidence are retained. Unknown constraints do not grant permission.");
    dict.set("consent.confirm", "Confirm and submit replacement");
    dict.set("direct.start_chat", "Start a chat");
    dict.set("direct.first_title", "Your conversations start here");
    dict.set(
        "direct.first_hint",
        "Start a private conversation with a person or agent.",
    );
    dict.set("direct.select_title", "Choose a conversation");
    dict.set("direct.new_chat", "New direct chat");
    dict.set("direct.search_chats", "Search direct chats");
    dict.set("direct.choose_chat", "Select a chat to view its messages.");
    dict.set(
        "direct.choose_recipient",
        "Choose a person or agent to start a direct chat.",
    );
    dict.set("direct.empty_chats", "No direct chats yet.");
    dict.set("direct.no_matches", "No matching chats.");
    dict.set("direct.unavailable", "Direct conversation unavailable");
    dict.set("sidebar.search_realms", "Search Realms");
    dict.set("sidebar.search_contacts", "Search contacts");
    dict.set("sidebar.search", "Search");
    dict.set("sidebar.realms_empty", "No Realms loaded yet");
    dict.set("sidebar.realms_sign_in", "Sign in to load Realms");
    dict.set("sidebar.realms_no_results", "No matching Realms");
    dict.set("workspace.back_to_list", "Back to list");
    dict.set("workspace.back", "Back");
    dict.set("workspace.back_to_account", "Back to account");
    dict.set("workspace.collapse_list", "Collapse list");
    dict.set("workspace.expand_list", "Expand list");
    dict.set("agents.search", "Search agents…");
    dict.set("agents.empty.loading", "Loading agents…");
    dict.set("agents.empty.failed", "Couldn’t load agents");
    dict.set("agents.empty.sign_in", "Sign in to view your agents");
    dict.set("agents.empty.filtered", "No matching agents");
    dict.set("agents.empty.none", "No agents yet");
    dict.set("agents.filter.all", "All");
    dict.set("agents.create", "Create agent");
    dict.set("agents.refresh", "Refresh agents");
    dict.set("agents.lifecycle", "Lifecycle");
    dict.set("agents.key.section", "Runtime key");
    dict.set("agents.key.import_toggle", "+ Import key claim");
    dict.set("agents.key.active_badge", "Active");
    dict.set("agents.key.none", "No authorized runtime key.");
    dict.set("agents.key.fingerprint", "Fingerprint");
    dict.set("agents.key.revoke", "Revoke");
    dict.set("agents.key.confirm_revoke", "Confirm revoke");
    dict.set(
        "agents.secure_messaging.help",
        "Read authorized conversation metadata and encryption settings, manage MLS key packages, verify members, receive encrypted messages and send encrypted presence. During authorized replacement, read the recovery inventory. Only the owner can retrieve signed, encrypted Sidecar recovery data sent by the agent.",
    );
    dict.set(
        "agents.key.choose_scope",
        "Select runtime services for this key. Previous permissions are not copied.",
    );
    dict.set("agents.key.claim_label", "AgentRuntimeKeyClaim JSON");
    dict.set("agents.key.verified", "PoP and target verified");
    dict.set(
        "agents.key.details_toggle",
        "Full identifiers & fingerprint",
    );
    dict.set("agents.key.replaces", "Replaces active key");
    dict.set("agents.key.exchange_instructions", "Send this request to the Agent runtime and paste its signed response before authorizing the key.");
    dict.set("agents.key.response_invalid", "The response is invalid, expired, or for a different request. Check the request and try again.");
    dict.set(
        "agents.key.response_verified",
        "Runtime signature verified for this request",
    );
    dict.set("agents.key.sign_authorize", "Sign & authorize");
    dict.set("agents.key.submitting", "Awaiting acceptance…");
    dict.set("agents.key.accepted", "Authorized");
    dict.set("agents.key.rejected", "Rejected");
    dict.set("agents.content_capabilities", "Content capabilities");
    dict.set("agents.runtime_services", "Runtime services");
    dict.set("agents.enabled", "Agent enabled");
    dict.set("agents.setup_incomplete", "Setup incomplete");
    dict.set("agents.expired", "Expired");
    dict.set(
        "agents.services_required",
        "Choose at least one runtime service.",
    );
    dict.set("agents.slug", "Agent name (slug)");
    dict.set(
        "agents.slug_help",
        "Use up to 64 characters. A name like research-team works.",
    );
    dict.set("agents.created", "Created");
    dict.set("agents.clear_filters", "Clear filters");
    dict.set("content.attachment.full_text", "Read full text");
    dict.set("content.attachment.load_audio", "Load audio: {name}");
    dict.set("content.attachment.load_video", "Load video: {name}");
    dict.set("content.forwarded.snapshot", "Forwarded snapshot");
    dict.set("content.forwarded.by", "Snapshot forwarded by {actor}");
    dict.set(
        "content.forwarded.claim",
        "Claimed source (unverified): {label}",
    );
    dict.set("content.attachment.load_image", "Load image: {name}");
    dict.set(
        "content.attachment.waiting_material",
        "Waiting for recovery keys…",
    );
    dict.set(
        "content.attachment.no_key",
        "The attachment key is unavailable. Shared history may include only the message.",
    );
    dict.set(
        "content.attachment.no_original",
        "Could not verify the original message for this attachment.",
    );
    dict.set(
        "content.attachment.no_blob",
        "Could not retrieve this attachment. Other attachments can still be opened separately.",
    );
    dict.set(
        "content.attachment.access_denied",
        "Access to this attachment was denied.",
    );
    dict.set(
        "content.attachment.failed",
        "Could not load and verify this attachment.",
    );
    dict.set("content.code.copy", "Copy");
    dict.set("content.image.broken", "Image unavailable");
    dict.set(
        "content.video.unsupported",
        "Your browser does not support inline video.",
    );
    dict.set(
        "content.audio.unsupported",
        "Your browser does not support inline audio.",
    );
    dict.set("content.attachment.download", "Download");
    dict.set("common.retry", "Retry");
    dict.set("common.close", "Close");
    dict.set("common.remove", "Remove");
    dict.set("common.cancel", "Cancel");
    dict.set("common.save", "Save");
    dict.set("common.edit", "Edit");
    dict.set("common.refresh", "Refresh");
    dict.set("common.online", "online");
    dict.set("common.offline", "offline");
    dict.set("common.saved", "Saved");
    dict.set("common.search", "Search");
    dict.set("qr_share.scan", "Scan QR code");
    dict.set("qr_share.unavailable", "QR unavailable");
    dict.set("qr_share.use_link", "Or use this link");
    dict.set("qr_share.copy_link", "Copy link");
    dict.set("qr_share.copied", "Copied");
    dict.set(
        "qr_share.private_hint",
        "Keep this link private. It expires automatically; pairing links also stop working once accepted.",
    );
    dict.set("message.actions", "Message actions");
    dict.set("message.copy_link", "Copy link");
    dict.set("message.link_copied", "Link copied");
    dict.set("message.delivery_status", "Delivery status");
    dict.set("message.delivery_local_only", "Local station only");
    dict.set(
        "message.delivery_pending_remote",
        "Awaiting remote station confirmation",
    );
    dict.set(
        "message.delivery_authority_lost",
        "Delivery cancelled (authority lost)",
    );
    dict.set(
        "message.delivery_all_delivered",
        "Delivered to stations (not recipient read)",
    );
    dict.set(
        "message.shared_pins_syncing",
        "Waiting for the shared pin list to sync.",
    );
    dict.set("message.shared_pin", "Pin for everyone");
    dict.set("message.shared_unpin", "Unpin for everyone");
    dict.set(
        "message.pin_note",
        "Pin note (optional, up to 2048 characters)",
    );
    dict.set("message.pin_review", "Share pin");
    dict.set("message.pin_note_unavailable", "Pin note is unavailable.");
    dict.set("message.pin_note_loading", "Loading pin note…");
    dict.set("message.shared_pin_pending", "Sharing pin...");
    dict.set("message.shared_unpin_pending", "Removing shared pin...");
    dict.set("message.shared_pinned", "Shared pin updated.");
    dict.set("message.shared_unpinned", "Shared pin removed.");
    dict.set("message.private_save", "Save for me");
    dict.set("message.private_saved", "Saved for me");
    dict.set("message.blocked_user", "[Blocked user]");
    dict.set("message.show_anyway", "Show anyway");
    dict.set(
        "topbar.search_placeholder",
        "Jump to a Realm, view or action...",
    );
    dict.set("login.continue", "Continue");
    dict.set("login.server_sign_in", "Sign in to this server");
    dict.set("login.working", "Working...");
    dict.set("login.title", "Sign in");
    dict.set("login.completing", "Completing sign in");
    dict.set("login.station", "Account server");
    dict.set("login.station_url", "Account server URL");
    dict.set("login.show_preset_servers", "Show preset servers");
    dict.set("login.preset_servers", "Preset servers");
    dict.set("login.status.signed_out", "signed-out");
    dict.set("login.status.session_expired", "session-expired");
    dict.set("login.status.signed_in", "signed-in");
    dict.set("login.refresh_now", "Refresh now");
    dict.set("login.create_identity", "New here? Create an account");
    dict.set("login.connection.changed", "Server connection changed");
    dict.set(
        "login.connection.identity_changed",
        "Server identity changed",
    );
    dict.set("login.connection.domain_changed", "Trust domain changed");
    dict.set(
        "login.connection.provider_changed",
        "Sign-in provider changed",
    );
    dict.set(
        "login.connection.warning",
        "Check the changes below before continuing to sign in.",
    );
    dict.set("login.connection.details", "Connection details");
    dict.set("login.connection.server", "Server: {url}");
    dict.set("login.connection.previous", "Previous");
    dict.set("login.connection.new", "New");
    dict.set("login.connection.keep", "Keep previous connection");
    dict.set("login.connection.trust", "Trust and continue");
    dict.set("login.retry_verification", "Retry verification");
    dict.set("login.connection.field.identity", "Server identity");
    dict.set("login.connection.field.trust_domain", "Trust domain");
    dict.set("login.connection.field.sign_in_service", "Sign-in service");
    dict.set("login.connection.field.origin", "Origin");
    dict.set("login.connection.field.url", "URL");
    dict.set("login.connection.field.method", "Sign-in method");
    dict.set("login.connection.field.type", "Type");
    dict.set("login.connection.field.issuer", "Issuer");
    dict.set("login.connection.field.provider", "Provider");
    dict.set(
        "login.connection.field.provider_discovery",
        "Provider discovery",
    );
    dict.set("login.connection.field.client", "Client");
    dict.set("login.connection.field.permissions", "Permissions");
    dict.set("login.connection.field.grant_exchange", "Grant exchange");
    dict.set(
        "login.connection.field.identity_binding_methods",
        "Identity binding methods",
    );
    dict.set(
        "login.connection.field.numbered_method",
        "Sign-in method {index} ({method})",
    );
    dict.set("login.station_help", "This Station directs you to its account sign-in service. You can enter a self-hosted Station address.");
    dict.set("register.opening", "Opening the account service…");
    dict.set("register.error.technical_details", "Technical details");
    dict.set(
        "register.error.invalid_server.title",
        "Invalid server address",
    );
    dict.set(
        "register.error.invalid_server.guidance",
        "Check the address and try again.",
    );
    dict.set(
        "register.error.unavailable.title",
        "Account service unavailable",
    );
    dict.set(
        "register.error.unavailable.guidance",
        "Try again in a moment.",
    );
    dict.set("register.error.unexpected.title", "Could not continue");
    dict.set(
        "register.error.unexpected.guidance",
        "Try again. If the problem continues, open the technical details below.",
    );
    dict.set("directory.load_more_realms", "Load More Realms");
    dict.set("directory.title", "Public Realm Directory");
    dict.set(
        "directory.subtitle",
        "Search public Realms, resolve an exact Realm ID, or preview an invitation link.",
    );
    dict.set("directory.address_label", "Directory HTTPS address");
    dict.set("directory.query_label", "Realm ID, link, or keyword");
    dict.set("directory.open_realm", "Open Realm");
    dict.set("directory.preview_badge", "Pre-join preview");
    dict.set("directory.join_from_preview", "Join Realm");
    dict.set(
        "directory.more_hint",
        "More public Realms available; refine your search.",
    );
    dict.set("command_palette.title", "Command palette");
    dict.set("command_palette.realms", "Realms");
    dict.set("command_palette.jump_to", "Jump to");
    dict.set(
        "command_palette.empty",
        "No matching Realms or views. Press Esc to close.",
    );
    dict.set("command_palette.close", "Close (Esc)");
    dict.set("strand.stage.title", "Stage");
    dict.set("strand.stage.unset", "No stage");
    dict.set("strand.stage.draft", "Draft");
    dict.set("strand.stage.proposed", "Proposed");
    dict.set("strand.stage.planned", "Planned");
    dict.set("strand.stage.in_progress", "In progress");
    dict.set("strand.stage.blocked", "Blocked");
    dict.set("strand.stage.done", "Done");
    dict.set("strand.stage.cancelled", "Cancelled");
    dict.set("strand.stage.superseded", "Superseded");
    dict.set("strand.track.title", "Tracks");
    dict.set("strand.track.discussion", "Discussion");
    dict.set("strand.track.synthesis", "Synthesis");
    dict.set("strand.track.make_primary", "Set primary");
    dict.set("strand.relation.title", "Relations");
    dict.set("strand.relation.depends_on", "Depends on");
    dict.set("strand.relation.blocks", "Blocks");
    dict.set("strand.relation.references", "References");
    dict.set("strand.relation.derived_from", "Derived from");
    dict.set("strand.relation.blocked_hint", "Blocked by prerequisite");
    dict.set("strand.relation.add", "Link");
    dict.set("strand.relation.detach_board", "Remove from this board");
    dict.set("strand.track.primary_badge", "Primary");
    dict.set("strand.relation.blocked_by", "Blocked by");
    dict.set("strand.relation.kind_label", "Relation type");
    dict.set("strand.relation.target_placeholder", "Target Strand ID");
    dict.set("pinned_bar.move_up", "Move pin up");
    dict.set("pinned_bar.move_down", "Move pin down");
    dict.set("pinned_bar.title", "Shared pinned messages");
    dict.set("pinned_bar.scroll_to", "Jump to message");
    dict.set(
        "object_link.error.unavailable",
        "This link is invalid or unavailable.",
    );
    dict.set("device_authorization.title", "Authorize this device");
    dict.set(
        "device_authorization.subtitle",
        "Approve from another device",
    );
    dict.set(
        "device_authorization.description",
        "This browser is signed in, but it is not trusted for encrypted data yet. Start an approval request here — a device you already trust will usually show a confirmation prompt.",
    );
    dict.set(
        "device_authorization.approve_step_existing_title",
        "On an existing device",
    );
    dict.set(
        "device_authorization.approve_step_existing_body",
        "Compare the 8-character code in the confirmation prompt, then approve. If no prompt appears, open Settings → Devices → Add a device and refresh requests.",
    );
    dict.set(
        "device_authorization.approve_step_new_title",
        "On this browser",
    );
    dict.set(
        "device_authorization.approve_step_new_body",
        "Keep the approval request open. After approving on the other device, return here and check the status.",
    );
    dict.set(
        "device_authorization.limitation",
        "Until approved, encrypted history and security-sensitive actions remain unavailable. You can continue with limited access and return to this step at any time.",
    );
    dict.set("device_authorization.open_pairing", "Start device approval");
    dict.set(
        "device_authorization.dismiss",
        "Continue with limited access",
    );
    dict.set("device_authorization.reopen", "Authorize this device");
    dict.set("mls_unlock.title", "Restore encryption keys");
    dict.set(
        "mls_unlock.subtitle",
        "Device authorization and key recovery are separate",
    );
    dict.set("mls_unlock.description", "This device is authorized, but its account encryption keys or history material still need recovery. Device approval alone does not restore those secrets.");
    dict.set(
        "mls_unlock.approve_step_existing_title",
        "Device approval is complete",
    );
    dict.set("mls_unlock.approve_step_existing_body", "Do not create another pairing request for this device. Approval allows sign-in; it does not replace account-key recovery or MLS group admission.");
    dict.set("mls_unlock.approve_step_new_title", "On this browser");
    dict.set("mls_unlock.approve_step_new_body", "Use your recovery key below to restore the existing account keys. Current encrypted sending also requires this device’s accepted MLS membership and durable local state.");
    dict.set(
        "mls_unlock.loading_hint",
        "Restoring multiple encrypted Realms can take a few seconds. Keep this tab open.",
    );
    dict.set("mls_unlock.limitation", "You may postpone recovery. If the account encryption root is missing, new encrypted content and MLS initialization are also blocked, not just older history.");
    dict.set("mls_unlock.show_recovery_key", "Use recovery key instead");
    dict.set("mls_unlock.hide_recovery_key", "Hide recovery key");
    dict.set("mls_unlock.recovery_fallback_hint", "Your 24-word recovery key unlocks the existing encrypted account backup after verification. It does not clone another device or bypass MLS admission.");
    dict.set("mls_unlock.placeholder", "24-word recovery key");
    dict.set("mls_unlock.button_idle", "Unlock with key");
    dict.set("mls_unlock.button_busy", "Unlocking...");
    dict.set("mls_unlock.dismiss", "Not now");
    dict.set("mls_unlock.reopen", "Restore encryption keys");
    dict.set(
        "mls_unlock.status.enter_passphrase",
        "Enter your 24-word recovery key to unlock encrypted history.",
    );
    dict.set(
        "mls_unlock.status.invalid_recovery_key",
        "Enter the 24 words exactly as shown on the device that created the backup.",
    );
    dict.set(
        "mls_unlock.status.fetching",
        "Looking up encrypted history backups...",
    );
    dict.set("mls_unlock.status.restoring_prefix", "Restoring");
    dict.set(
        "mls_unlock.status.restoring_suffix",
        "encrypted backup(s). This can take a few seconds.",
    );
    dict.set("mls_unlock.status.checkpoint_unlocked", "Account encryption key unlocked. History recovery and MLS membership are verified separately.");
    dict.set(
        "mls_unlock.history.verified",
        "Personal history verified. Originals recovered:",
    );
    dict.set(
        "mls_unlock.history.pending",
        "Personal history recovery is pending.",
    );
    dict.set(
        "mls_recovery_missing.aria_label",
        "This device does not have the encryption key yet",
    );
    dict.set(
        "mls_recovery_missing.title",
        "This device doesn't have the key yet",
    );
    dict.set(
        "mls_recovery_missing.subtitle",
        "encrypted content can't be opened here right now",
    );
    dict.set(
        "mls_recovery_missing.description",
        "This Realm is end-to-end encrypted, and this device does not have the key yet. If you just joined, the key arrives automatically — reload or wait for sync to finish; messages from before you joined cannot be opened on any device. To restore content from your own earlier devices, set up your recovery key in Settings → Recovery.",
    );
    dict.set("mls_recovery_missing.button_dismiss", "Dismiss");
    dict.set("mls_backup.aria_label", "Back up encrypted history");
    dict.set("mls_backup.title", "Protect your encrypted history");
    dict.set("mls_backup.subtitle", "24 recovery words");
    dict.set(
        "mls_backup.description",
        "You're using encryption, but this account does not have an encrypted-history recovery backup yet. Create a 24-word recovery key so a fresh browser or device can restore the same history.",
    );
    dict.set(
        "mls_backup.description_existing",
        "You're using encryption, but this account does not have an encrypted-history recovery backup yet. Use your existing 24-word Recovery Key to encrypt and upload the backup.",
    );
    dict.set(
        "mls_backup.warning.passphrase_loss",
        "Save the 24 recovery words when they appear. They are shown once and are not stored by Arkret; existing devices keep working if you lose them, but new devices cannot restore this history.",
    );
    dict.set(
        "mls_backup.warning.existing_key",
        "The Recovery Key words are not uploaded. They are used locally to encrypt the backup before it leaves this device.",
    );
    dict.set("mls_backup.button_idle", "Create recovery key");
    dict.set("mls_backup.button_existing", "Back up with Recovery Key");
    dict.set("mls_backup.button_retry", "Retry backup");
    dict.set("mls_backup.button_busy", "Backing up...");
    dict.set("mls_backup.button_dismiss", "Remind me later");
    dict.set("mls_backup.button_confirm_saved", "Confirm saved key");
    dict.set("mls_backup.button_regenerate", "Generate a new key");
    dict.set("mls_backup.button_done", "Done");
    dict.set("mls_backup.copy_key", "Copy");
    dict.set("mls_backup.copy_key_done", "Copied ✓");
    dict.set("mls_backup.download_key", "Download .txt");
    dict.set("mls_backup.existing_key_label", "Recovery Key (24 words)");
    dict.set(
        "mls_backup.existing_key_placeholder",
        "Enter the 24-word Recovery Key you already saved",
    );
    dict.set(
        "mls_backup.existing_key_hint",
        "This verifies you still have the offline key before encrypted-history backup is enabled.",
    );
    dict.set(
        "mls_backup.generated_key_label",
        "Your 24-word recovery key",
    );
    dict.set(
        "mls_backup.generated_key_warning",
        "Store these words now. They will disappear when you close this prompt.",
    );
    dict.set(
        "mls_backup.confirm_key_label",
        "Re-enter the saved Recovery Key",
    );
    dict.set(
        "mls_backup.confirm_key_placeholder",
        "Type or paste the 24 words you saved",
    );
    dict.set(
        "mls_backup.confirm_key_hint",
        "You can finish only after the saved copy matches exactly. If the copy is wrong, generate a new key and save that one instead.",
    );
    dict.set(
        "mls_backup.status.uploading",
        "Encrypting and uploading backup...",
    );
    dict.set(
        "mls_backup.status.created",
        "Backup created. Save the 24 recovery words now.",
    );
    dict.set(
        "mls_backup.status.generate_failed",
        "Recovery key generation failed:",
    );
    dict.set(
        "mls_backup.status.invalid_recovery_key",
        "Enter the full 24-word Recovery Key.",
    );
    dict.set(
        "mls_backup.status.confirm_mismatch",
        "The entered words do not match this Recovery Key. Check your saved copy, or generate a new key and save that one instead.",
    );
    dict.set("moderation.reason.spam", "Spam");
    dict.set("moderation.reason.harassment", "Harassment");
    dict.set("moderation.reason.hate_speech", "Hate speech");
    dict.set("moderation.reason.nsfw", "Sexual content");
    dict.set("moderation.reason.illegal", "Illegal content");
    dict.set("moderation.reason.misinformation", "Misinformation");
    dict.set("moderation.reason.other", "Other");
    dict.set("member.badge.agent", "Agent");
    dict.set("member.block", "Block this user");
    dict.set("member.block_confirm.title", "Block this user?");
    dict.set(
        "member.block_confirm.body",
        "Their messages will be hidden behind a placeholder. You can unblock them anytime from Settings → Privacy.",
    );
    dict.set("member.block_confirm.confirm", "Block");
    dict.set(
        "compose.drop_zone.hint",
        "Drop files here to attach, or click Attach",
    );
    dict.set("compose.upload_progress", "Uploading…");
    dict.set(
        "compose.draft_storage_error",
        "This device could not save the draft. Keep this chat open until storage is available.",
    );
    dict.set("compose.upload_error", "Upload failed");
    dict.set("contact.pin", "Pin Contact");
    dict.set("contact.unpin", "Unpin Contact");
    dict.set("contact.pinned", "Pinned Contact");
    dict.set("contact.unpinned", "Unpinned Contact");
    dict.set(
        "notifications.runtime_approval.title",
        "Agent runtime approval",
    );
    dict.set(
        "notifications.runtime_approval.body",
        "Review the pending Agent runtime key request.",
    );
    dict.set("notifications.default_body", "Notification");
    dict.set(
        "notifications.invite_body",
        "You were invited to join {realm}.",
    );
    dict.set("notifications.default_title.invite", "Realm invite");
    dict.set("notifications.default_title.reaction", "New reaction");
    dict.set("notifications.default_title.mention", "You were mentioned");
    dict.set(
        "notifications.default_title.assignment",
        "You were assigned",
    );
    dict.set("notifications.default_title.schedule", "Schedule updated");
    dict.set("notifications.default_title.message", "New message");
    dict.set("shortcuts.title", "Keyboard shortcuts");
    dict.set("shortcuts.list.help", "Show this shortcut help");
    dict.set("shortcuts.list.dismiss", "Close the current dialog or menu");
    dict.set("shortcuts.or", "or");
    dict.set(
        "shortcuts.context_note",
        "Shortcuts follow the focused area. Text entry and input-method composition take priority.",
    );
    dict.set("shortcuts.group.general", "General");
    dict.set("shortcuts.group.navigation", "Navigation");
    dict.set("shortcuts.group.messages", "Writing messages");
    dict.set("shortcuts.group.menus", "Menus and mention suggestions");
    dict.set(
        "shortcuts.group.formatting",
        "Message formatting · selected text",
    );
    dict.set("shortcuts.list.focus_next", "Focus the next control");
    dict.set(
        "shortcuts.list.focus_previous",
        "Focus the previous control",
    );
    dict.set(
        "shortcuts.list.activate",
        "Activate a focused button or link",
    );
    dict.set("shortcuts.list.newline", "Insert a new line");
    dict.set("shortcuts.list.options", "Move between options");
    dict.set("shortcuts.list.choose", "Choose the highlighted option");
    dict.set("shortcuts.list.cancel", "Dismiss suggestions or cancel");
    dict.set(
        "shortcuts.list.search_typing",
        "Search all messages, including while typing",
    );
    dict.set("shortcuts.list.bold", "Bold");
    dict.set("shortcuts.list.italic", "Italic");
    dict.set("shortcuts.list.code", "Inline code or a code block");
    dict.set("shortcuts.list.palette", "Open command palette");
    dict.set("shortcuts.list.palette_mac", "Open command palette (macOS)");
    dict.set("shortcuts.list.send", "Send the current message");
    dict.set(
        "shortcuts.list.send_alias",
        "Send the current message (alternate binding)",
    );
    dict.set("shortcuts.list.search", "Open global message search");
    dict.set("realm_search.title", "Search this Realm");
    dict.set("realm_search.results", "Search results");
    dict.set("realm_search.board", "Board");
    dict.set("realm_search.chat", "Chat");
    dict.set("realm_search.more", "Show more results");
    dict.set("realm_search.all_messages", "Search messages across Realms");
    dict.set("realm_search.back", "Back to this Realm");
    dict.set(
        "friendly.identifier.show_technical",
        "Show technical details",
    );
    dict.set(
        "friendly.identifier.hide_technical",
        "Hide technical details",
    );
    dict.set("friendly.realm", "Realm");
    dict.set(
        "friendly.realm.description",
        "A Realm owns membership, rules, sharing between servers, and encryption for everything inside it.",
    );
    dict.set("friendly.space", "Space");
    dict.set(
        "friendly.space.description",
        "A space groups boards, lists, and sections inside a Realm.",
    );
    dict.set("feature_gate.loading", "Checking server capabilities");
    dict.set(
        "feature_gate.loading_body",
        "Waiting for the server capability description.",
    );
    dict.set(
        "feature_gate.missing",
        "Missing operations or transport bindings:",
    );
    dict.set("profile_gate.title", "Feature not available on this server");
    dict.set(
        "profile_gate.body",
        "This server does not yet support the capabilities needed for this view. Try a different server or contact your administrator.",
    );
    dict.set(
        "developer.diagnostics_intro",
        "Use the protocol version and recent events to diagnose communication issues.",
    );
    dict.set("developer.section.events", "Raw event log");
    dict.set("developer.events.empty", "No raw operations recorded yet.");
    dict.set(
        "developer.events.preview",
        "Showing {count} of {total} raw operations, newest first.",
    );
    dict.set("developer.section.protocol_version", "Protocol version");
    dict.set(
        "developer.protocol_version.description",
        "Protocol version advertised by this client.",
    );
    dict.set("diagnostics.intro", "Activity and access audit observed on this device. Expand a record to inspect its details.");
    dict.set("diagnostics.filter", "Show");
    dict.set("diagnostics.filter.all", "All activity");
    dict.set("diagnostics.filter.attention", "Pending & failed");
    dict.set("diagnostics.filter.audit", "Access audit");
    dict.set("diagnostics.search", "Search event type or ID");
    dict.set(
        "diagnostics.count",
        "{shown} of {total} records · newest first",
    );
    dict.set("diagnostics.empty", "No matching activity");
    dict.set(
        "diagnostics.empty_device",
        "Operations and audit events will appear here as this device observes them.",
    );
    dict.set(
        "diagnostics.empty_filter",
        "Try another filter or search term.",
    );
    dict.set("diagnostics.more", "Load more");
    dict.set("diagnostics.observed", "Observed");
    dict.set("diagnostics.unknown", "Unknown event");
    dict.set("diagnostics.operation", "Operation ID");
    dict.set("diagnostics.realm", "Realm");
    dict.set("diagnostics.target", "Target");
    dict.set("diagnostics.received", "Received at");
    dict.set("diagnostics.payload", "Recorded data");
    dict.set("diagnostics.no_signer", "Not configured");
    dict.set(
        "mls.private.sign_compensation",
        "Sign join timeout compensation",
    );
    dict.set(
        "mls.private.publish",
        "Submit membership with signed receipt",
    );
    dict.set(
        "mls.private.escrow",
        "I confirm the governance Station completed private escrow",
    );
    dict.set(
        "mls.private.escrowed",
        "Governance Station accepted the timeout compensation",
    );
    dict.set(
        "mls.private.input_join",
        "Original join commit returned by the successful private escrow command",
    );
    dict.set(
        "mls.private.export_claim",
        "Export the signed claim and candidate tree",
    );
    dict.set("mls.private.accepted", "Membership accepted");
    dict.set(
        "mls.private.settings",
        "Export my committer device and verified group state",
    );
    dict.set("mls.private.realm", "Realm ID");
    dict.set(
        "mls.private.prepare_event",
        "Prepare the next join for private admission",
    );
    dict.set(
        "mls.private.load_event",
        "Load the saved signed membership Event",
    );
    dict.set("mls.private.original_ready","Signed membership Event saved on this device. Open private MLS admission to load the Event and complete the handoff.");
    dict.set(
        "mls.private.sign_leaf",
        "Sign first or replacement leaf allocation",
    );
    dict.set(
        "mls.private.endpoint",
        "Export my authorized device endpoint",
    );
    dict.set(
        "mls.private.successor",
        "Successor device endpoint (optional, defaults to the committer)",
    );
    dict.set(
        "mls.private.compensation_input",
        "Signed claim and candidate tree from the committer (JSON)",
    );
    dict.set("mls.private.end", "End local preparation");
    dict.set(
        "mls.private.end_original",
        "Previously exported membership event (leave blank if still awaiting an event)",
    );
    dict.set("mls.private.exported", "JSON original exported");
    dict.set(
        "mls.private.export_failed",
        "Export failed. Choose a destination and try again.",
    );
    dict.set("mls.private.operation", "Admission step");
    dict.set("mls.private.open_json", "Open JSON file");
    dict.set(
        "mls.private.input_settings",
        "Group and endpoint settings from the committer",
    );
    dict.set(
        "mls.private.replaced",
        "Original leaf to replace (leave empty for the first leaf)",
    );
    dict.set(
        "mls.private.input_reservation",
        "Reservation signed by the target",
    );
    dict.set(
        "mls.private.input_receipt",
        "Admission receipt signed by the Station",
    );
    dict.set(
        "mls.private.input_submission",
        "Signed membership submission",
    );
    dict.set(
        "mls.private.input_leaf",
        "First or replacement leaf allocation",
    );
    dict.set(
        "mls.private.renew",
        "Request another claim after confirmed zero allocation",
    );
    dict.set("mls.private.title", "Private MLS admission");
    dict.set(
        "mls.private.event",
        "Original signed membership Event (JSON)",
    );
    dict.set("mls.private.sign", "Sign reservation with this device");
    dict.set(
        "mls.private.issue",
        "Import reservation and request Station receipt",
    );
    dict.set("mls.private.leaf", "Import leaf allocation");
    dict.set("mls.private.export", "Export signed JSON");
    dict.set("mls.private.saved", "Saved to private device storage");
    dict.set(
        "mls.private.failed",
        "Request failed. Check the Realm, active device, original JSON and Station status.",
    );
    dict.set("sidecar.action.attach_strand", "Attach thread");
    dict.set("sidecar.action.attached", "Thread attached");
    dict.set("sidecar.action.attach_failed", "Could not attach thread");
    dict.set("sidecar.action.solo_begin", "Switch to solo");
    dict.set(
        "sidecar.action.solo_pending",
        "Solo started (awaiting rekey)",
    );
    dict.set("sidecar.action.solo_failed", "Could not switch to solo");
    dict.set("sidecar.action.resume_review", "Review project access");
    dict.set(
        "sidecar.action.resume_confirm",
        "Resume collaboration with this roster",
    );
    dict.set("sidecar.action.resume_cancel", "Cancel review");
    dict.set("sidecar.action.resume_protection", "Private Realm {private} will resume collaboration with {project} under MLS encryption. Agent permissions start disabled. Solo history stays private.");
    dict.set(
        "sidecar.action.resume_empty",
        "No Agents will be added. The group key will still rotate.",
    );
    dict.set(
        "sidecar.action.resume_recipient",
        "{agent} · {station} · Admission generation {generation}",
    );
    dict.set(
        "sidecar.action.resume_pending",
        "Confirmation submitted. Waiting for key rotation and device admission.",
    );
    dict.set(
        "sidecar.action.resume_accepted",
        "The Station confirmed the project audience. Checking this device’s keys.",
    );
    dict.set(
        "sidecar.note.placeholder",
        "Private note · only your devices · MLS",
    );
    dict.set("sidecar.note.send", "Save private note");
    dict.set("sidecar.note.saved", "Note saved privately.");
    dict.set(
        "sidecar.note.refresh",
        "Note accepted. Waiting for private history.",
    );
    dict.set("sidecar.action.pin", "Pin");
    dict.set("sidecar.action.unpin", "Unpin");
    dict.set("onboarding.stage.identity", "Prepare identity");
    dict.set("onboarding.stage.material", "Save recovery material");
    dict.set("onboarding.stage.ready", "Start using Arkret");
    dict.set(
        "onboarding.refresh_failed_help",
        "Try loading this step again. If it still won’t load, sign in again.",
    );
    dict.set("onboarding.device.instructions", "To finish signing in, approve this browser from an authorized device. Scan the pairing QR code or open the pairing link on that device.");
    dict.set("onboarding.device.generate", "Generate pairing QR code");
    dict.set("onboarding.device.preparing", "Preparing…");
    dict.set("onboarding.device.sign_in", "Sign in again after approval");
    dict.set(
        "onboarding.device.no_device",
        "No authorized device available?",
    );
    dict.set("onboarding.device.use_key", "Use Recovery Key instead");
    dict.set(
        "onboarding.device.incomplete",
        "Sign in again to restart device authorization.",
    );
    dict.set(
        "onboarding.device.help_title",
        "How device authorization works",
    );
    dict.set("onboarding.device.help_pairing", "Your other device won’t receive a notification. Open the link or scan the QR code there, then check that the codes match before approving.");
    dict.set("onboarding.device.help_recovery", "Your password or passkey verifies your account. If you can’t use an authorized device, your 24-word Recovery Key can authorize this browser when your account’s recovery policy allows it.");
    dict.set("onboarding.device.help_history", "Encrypted conversations have their own keys. Recovering your identity alone does not restore past messages or grant access to other conversations.");
    dict.set(
        "onboarding.refresh_failed_title",
        "Couldn’t load identity setup",
    );
    dict.set("onboarding.sign_in_again", "Sign in again");
    dict.set("onboarding.retry_current", "Try again");
    dict.set("onboarding.technical_details", "Technical details");
    dict.set(
        "onboarding.material.title",
        "What each recovery method restores",
    );
    dict.set(
        "onboarding.material.sign_in",
        "Password or Passkey: signs you in to the Coauth account.",
    );
    dict.set("onboarding.material.identity", "Identity recovery material: continues recovery of the same identity under the account’s current policy and eligibility checks.");
    dict.set("onboarding.material.history", "Content keys: read encrypted content in its original conversation scope. Identity recovery does not automatically supply historical keys or new access.");
}
