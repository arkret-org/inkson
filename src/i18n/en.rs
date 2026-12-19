//! English (`en`) translation dictionary plus its private helper
//! string sets. `english_translations` is the authoritative reference
//! locale; helpers live alongside it so all `dict.set` calls stay in one
//! module.

use super::{BuiltinTranslationDict, TranslationDict, UiLocale};

/// Build the default English translation dictionary.
pub fn english_translations() -> TranslationDict {
    let mut dict = BuiltinTranslationDict::new(UiLocale::En);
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
    dict.set("nav.realms", "Realms");
    dict.set("realm.review.title", "Agent management review");
    dict.set("realm.review.help", "Prepare a signed proposal before requesting review. Requesting review does not apply the change. An administrator checks the proposal and approves it with their recovery key. The original requester then submits the same proposal. Pending review does not change membership, public access or encryption.");
    dict.set("realm.review.principal", "Agent principal ID");
    dict.set("realm.review.station", "Agent account Station ID");
    dict.set("realm.review.operation", "Requested change");
    dict.set("realm.review.join", "Join this Realm");
    dict.set(
        "realm.review.publish",
        "Publish Agent interaction for this Realm",
    );
    dict.set("realm.review.request", "Request review");
    dict.set("realm.review.request_json", "Review request");
    dict.set("realm.review.load", "Load review");
    dict.set("realm.review.retry", "Retry original decision");
    dict.set(
        "realm.review.recovery_key",
        "Recovery key (used only for this signature)",
    );
    dict.set("realm.review.root_generation", "Identity root generation");
    dict.set("realm.review.approve", "Approve proposal");
    dict.set("realm.review.reject", "Reject proposal");
    dict.set("realm.review.proposal", "Signed proposal");
    dict.set("realm.review.producer", "Requester / producer");
    dict.set("realm.review.ghost", "External Ghost identity");
    dict.set("realm.review.agent_account", "Agent account");
    dict.set("realm.review.target_digest", "Target digest");
    dict.set("realm.review.status_expiry", "Status / expiry");
    dict.set("realm.review.share_request", "Review request to share");
    dict.set("realm.review.confirm", "I checked this Realm, the full producer and Agent accounts, and the exact signed proposal. Approval applies only to these frozen bytes.");
    dict.set("realm.review.refresh", "Refresh review status");
    dict.set("realm.review.cancel", "Cancel review");
    dict.set("realm.review.submit", "Submit approved proposal");
    dict.set(
        "realm.review.sign_in",
        "Sign in before reviewing this request.",
    );
    dict.set(
        "realm.review.checking",
        "Checking the proposal and review status…",
    );
    dict.set(
        "realm.review.submitted",
        "Proposal submitted: {event} / {commit}",
    );
    dict.set(
        "realm.review.outcome",
        "Review status: {status}. The change takes effect only after its commit is accepted.",
    );
    dict.set("realm.review.unavailable", "The request was denied or could not be verified. Keep the original request and refresh its status.");
    dict.set(
        "realm.review.invalid_account",
        "Enter a valid Agent account and Station.",
    );
    dict.set(
        "realm.review.invalid_request",
        "Paste the complete review request for this Realm.",
    );
    dict.set(
        "realm.review.invalid_generation",
        "Root generation must be a nonnegative integer.",
    );
    dict.set("realm.review.pending", "Pending");
    dict.set("realm.review.approved", "Approved");
    dict.set("realm.review.rejected", "Rejected");
    dict.set("realm.review.cancelled", "Cancelled");
    dict.set("realm.review.expired", "Expired");
    dict.set("realm.review.consumed", "Applied");
    dict.set("realm.review.superseded", "Superseded");
    dict.set("search.result_source", "Search result source");
    dict.set("search.source_event", "Event");
    dict.set("search.source_commit", "Covering commit");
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
    dict.set("kanban.ui.members_loading", "Loading member identities…");
    dict.set(
        "kanban.ui.members_unavailable",
        "Member identities are temporarily unavailable.",
    );
    dict.set("kanban.ui.actions", "Actions");
    dict.set(
        "kanban.ui.add_a_card_to_this_list",
        "Add a card to this list",
    );
    dict.set(
        "kanban.ui.add_a_list_to_this_board",
        "Add a list to this board",
    );
    dict.set("kanban.ui.add_a_location", "Add a location");
    dict.set("kanban.ui.add_assignees", "Add assignees");
    dict.set("kanban.ui.add_due_date", "Add due date");
    dict.set(
        "kanban.ui.add_or_remove_assignees",
        "Add or remove assignees",
    );
    dict.set("kanban.ui.add_schedule", "Add schedule");
    dict.set(
        "kanban.ui.advanced_calendar_settings",
        "Advanced calendar settings",
    );
    dict.set(
        "kanban.ui.agenda_unavailable",
        "Agenda unavailable: {error}",
    );
    dict.set("kanban.ui.all_day", "All day");
    dict.set("kanban.ui.archive_card", "Archive card");
    dict.set("kanban.ui.archived_cards", "{count} card(s)");
    dict.set("kanban.ui.archived_lists", "{count} list(s)");
    dict.set("kanban.ui.asia_shanghai", "Asia/Shanghai");
    dict.set("kanban.ui.assignees", "Assignees");
    dict.set("kanban.ui.move_board", "Move board");
    dict.set("kanban.ui.board_options", "Board options");
    dict.set("chat.composer.retry_attachments", "Retry uploads");
    dict.set("kanban.ui.board_title", "Board title");
    dict.set("kanban.ui.boards", "Boards");
    dict.set("kanban.ui.call_id", "Linked call");
    dict.set("kanban.ui.edit_this_occurrence", "Edit this occurrence");
    dict.set(
        "kanban.ui.only_this_occurrence",
        "Only this occurrence will change. Other RSVPs are retained.",
    );
    dict.set(
        "kanban.ui.reschedule_this_occurrence",
        "Reschedule this occurrence",
    );
    dict.set("kanban.ui.cancel_this_occurrence", "Cancel this occurrence");
    dict.set(
        "kanban.ui.restore_series_occurrence",
        "Restore the series schedule",
    );
    dict.set("kanban.ui.calendar", "Calendar");
    dict.set("kanban.ui.calendar_status", "Calendar status");
    dict.set("kanban.ui.cancel_card", "Cancel card");
    dict.set("kanban.ui.cancelled", "Cancelled");
    dict.set(
        "kanban.ui.canonical_lifecycle_state_is_unavailable",
        "Canonical lifecycle state is unavailable",
    );
    dict.set(
        "kanban.ui.canonical_position_is_unavailable",
        "Canonical position is unavailable",
    );
    dict.set(
        "kanban.ui.canonical_space_state_is_unavailable_refresh_to_retry",
        "Canonical Space state is unavailable; refresh to retry.",
    );
    dict.set("kanban.ui.card_pages", "Card pages");
    dict.set("kanban.editor.formatting", "Markdown formatting");
    dict.set("kanban.editor.bold", "Bold");
    dict.set("kanban.editor.italic", "Italic");
    dict.set("kanban.editor.strikethrough", "Strikethrough");
    dict.set("kanban.editor.inline_code", "Inline code");
    dict.set("kanban.editor.undo", "Undo");
    dict.set("kanban.editor.redo", "Redo");
    dict.set("kanban.editor.insert_markdown", "Insert Markdown");
    dict.set("kanban.editor.insert", "Insert");
    dict.set("kanban.editor.heading_1", "Heading 1");
    dict.set("kanban.editor.heading_2", "Heading 2");
    dict.set("kanban.editor.heading_3", "Heading 3");
    dict.set("kanban.editor.paragraph", "Paragraph");
    dict.set("kanban.editor.quote", "Quote");
    dict.set("kanban.editor.bullet_list", "Bullet list");
    dict.set("kanban.editor.numbered_list", "Numbered list");
    dict.set("kanban.editor.task_list", "Task list");
    dict.set("kanban.editor.table", "Table");
    dict.set("kanban.editor.code_block", "Code block");
    dict.set("kanban.editor.horizontal_rule", "Horizontal rule");
    dict.set("kanban.editor.link", "Link");
    dict.set("kanban.editor.image", "Image");
    dict.set("kanban.editor.indent", "Indent");
    dict.set("kanban.editor.outdent", "Outdent");
    dict.set("kanban.editor.insert_link", "Insert link");
    dict.set("kanban.editor.insert_image", "Insert image");
    dict.set("kanban.editor.url", "URL");
    dict.set(
        "kanban.editor.source_changed",
        "Document changed. Reopen insert.",
    );
    dict.set("kanban.editor.source", "Source");
    dict.set("kanban.editor.live", "Live preview");
    dict.set("kanban.editor.preview", "Preview");
    dict.set("kanban.editor.placeholder", "Write in Markdown…");
    dict.set("kanban.editor.upload_image", "Upload image");
    dict.set("kanban.ui.card_title", "Card title");
    dict.set(
        "kanban.ui.choose_a_date_for_this_card",
        "Choose a date for this card.",
    );
    dict.set("kanban.ui.clear", "Clear");
    dict.set("kanban.ui.clear_assignees", "Clear assignees");
    dict.set("kanban.ui.clear_due_date", "Clear due date");
    dict.set(
        "kanban.ui.close_calendar_schedule_dialog",
        "Close calendar schedule dialog",
    );
    dict.set("kanban.ui.close_card_detail", "Close card detail");
    dict.set("kanban.ui.close_due_date_dialog", "Close due date dialog");
    dict.set("kanban.ui.confirmed", "Confirmed");
    dict.set("kanban.ui.copy_strand_link", "Copy strand link");
    dict.set("kanban.ui.create_board", "Create Board");
    dict.set("kanban.create.preparing", "creating");
    dict.set("kanban.create.waiting", "awaiting confirmation");
    dict.set("kanban.create.interrupted", "creation interrupted");
    dict.set("kanban.create.failed", "create failed");
    dict.set("kanban.create.unconfirmed", "submission unconfirmed");
    dict.set("kanban.create.retry", "Retry creation");
    dict.set(
        "kanban.create.preparing_hint",
        "Preparing your Board for submission…",
    );
    dict.set(
        "kanban.create.waiting_hint",
        "You can add lists once the server confirms this Board.",
    );
    dict.set(
        "kanban.create.interrupted_hint",
        "Creation stopped before the request was sent. Your Board title is saved.",
    );
    dict.set(
        "kanban.create.unconfirmed_hint",
        "The original submission could not be confirmed.",
    );
    dict.set(
        "kanban.ui.custom_repeat_rules_are_configured",
        "Custom repeat rules are configured",
    );
    dict.set("kanban.ui.customize_recurrence", "Customize recurrence");
    dict.set("kanban.ui.daily", "Daily");
    dict.set("kanban.ui.days_of_month", "Days of month");
    dict.set("kanban.ui.days_of_week", "Days of week");
    dict.set("kanban.ui.description", "Description");
    dict.set("kanban.ui.details", "Details");
    dict.set("kanban.ui.discussion", "Discussion");
    dict.set(
        "kanban.ui.discussion_will_be_available_when_this_card_finishes_syncing",
        "Discussion will be available when this card finishes syncing.",
    );
    dict.set("kanban.ui.dock_to_side", "Dock to side");
    dict.set("kanban.ui.does_not_repeat", "Does not repeat");
    dict.set("kanban.ui.drag_column", "Drag column {title}");
    dict.set("kanban.ui.drop_column", "Drop column before {title}");
    dict.set("kanban.ui.due", "Due");
    dict.set("kanban.ui.due_date", "Due date");
    dict.set("kanban.ui.due_date_calendar", "Due date calendar");
    dict.set("kanban.ui.edit_due_date", "Edit due date");
    dict.set("kanban.ui.edit_schedule", "Edit schedule");
    dict.set("kanban.ui.end", "End");
    dict.set("kanban.ui.end_after_occurrences", "End after occurrences");
    dict.set("kanban.ui.end_on", "End on");
    dict.set("kanban.ui.expand_to_dialog", "Expand to dialog");
    dict.set("kanban.ui.filter_members", "Filter members");
    dict.set("kanban.ui.fri", "Fri");
    dict.set("kanban.ui.source_list", "from list: {title}");
    dict.set("kanban.ui.hide_details", "Hide details");
    dict.set("kanban.ui.historical_version", "historical version");
    dict.set("kanban.ui.history", "History");
    dict.set(
        "kanban.ui.intervals_selected_days_and_an_optional_end",
        "Intervals, selected days, and an optional end",
    );
    dict.set("kanban.ui.labels", "Labels");
    dict.set("kanban.ui.latest", "Latest");
    dict.set("kanban.ui.unavailable_lifecycle_cards", "{count} card(s)");
    dict.set("kanban.ui.lifecycle_unavailable", "Lifecycle unavailable");
    dict.set("kanban.ui.location", "Location");
    dict.set("kanban.ui.member_count", "Members ({count})");
    dict.set("kanban.ui.mention_member", "Mention {name}");
    dict.set("kanban.ui.mo", "MO");
    dict.set("kanban.ui.mo_we_fr", "MO, WE, FR");
    dict.set("kanban.ui.mode", "Mode");
    dict.set("kanban.ui.mon", "Mon");
    dict.set("kanban.ui.monthly", "Monthly");
    dict.set("kanban.ui.months", "Months");
    dict.set("kanban.ui.new", "New");
    dict.set("kanban.ui.new_board", "New Board");
    dict.set("kanban.ui.new_list_title", "New list title");
    dict.set("kanban.ui.next_cards", "Next cards");
    dict.set("kanban.ui.next_month", "Next month");
    dict.set("kanban.ui.no_board_selected", "No board selected");
    dict.set("kanban.ui.no_description", "No description");
    dict.set("kanban.ui.no_lists_yet", "No lists yet");
    dict.set(
        "kanban.ui.choose_realm_hint",
        "Choose a Realm to open its boards.",
    );
    dict.set(
        "kanban.ui.choose_board_hint",
        "Select or create a board above.",
    );
    dict.set(
        "kanban.ui.add_list_hint",
        "Add a list to start adding cards.",
    );
    dict.set("kanban.ui.no_members_match", "No members match");
    dict.set(
        "kanban.ui.no_occurrences_in_the_next_90_days",
        "No occurrences in the next 90 days",
    );
    dict.set("kanban.ui.no_schedule", "No schedule");
    dict.set("kanban.ui.no_summary", "No summary");
    dict.set("kanban.ui.no_synthesis_yet", "No synthesis yet.");
    dict.set("kanban.ui.card_page", "Page {page} / {total}");
    dict.set("kanban.ui.position_in_period", "Position in period");
    dict.set("kanban.ui.position_unavailable", "Position unavailable");
    dict.set("kanban.ui.previous_cards", "Previous cards");
    dict.set("kanban.ui.previous_month", "Previous month");
    dict.set("kanban.ui.list_card_count", "rank {rank} / {count} card(s)");
    dict.set("kanban.ui.recurrence", "Recurrence");
    dict.set("kanban.ui.refresh_to_retry", "Refresh to retry.");
    dict.set("kanban.ui.release_ops", "release, ops");
    dict.set("kanban.ui.repeat", "Repeat");
    dict.set("kanban.ui.repeat_every", "Repeat every");
    dict.set("kanban.ui.sat", "Sat");
    dict.set("kanban.ui.save_card", "Save card");
    dict.set("kanban.ui.select_board", "Select board");
    dict.set("kanban.ui.loading_realm", "Loading Realm…");
    dict.set("kanban.ui.invalid_realm", "Invalid Realm identifier.");
    dict.set("kanban.ui.set_due_date", "Set due date");
    dict.set(
        "kanban.ui.set_the_event_time_recurrence_and_calendar_details",
        "Set the event time, recurrence, and calendar details.",
    );
    dict.set("kanban.ui.show_details", "Show details");
    dict.set("kanban.ui.sidebar_views", "Sidebar views");
    dict.set("kanban.ui.start", "Start");
    dict.set("kanban.ui.status", "Status");
    dict.set(
        "kanban.ui.status_and_timezone_database_version",
        "Status and timezone database version",
    );
    dict.set(
        "kanban.ui.strand_content_sections",
        "Strand content sections",
    );
    dict.set("kanban.ui.strand_id", "Strand ID");
    dict.set("kanban.ui.sun", "Sun");
    dict.set("kanban.sync.pending", "Saving changes");
    dict.set("kanban.sync.placing", "Placing card in list");
    dict.set("kanban.sync.complete", "Changes saved");
    dict.set("kanban.sync.failed", "Changes could not be saved");
    dict.set("kanban.ui.manage_boards", "Manage boards");
    dict.set("kanban.ui.switch_board", "Switch board");
    dict.set("kanban.ui.switch_board_title", "Switch board: {title}");
    dict.set("kanban.ui.synthesis", "Synthesis");
    dict.set("kanban.ui.tentative", "Tentative");
    dict.set("kanban.ui.thu", "Thu");
    dict.set("kanban.ui.timezone", "Timezone");
    dict.set("kanban.ui.tue", "Tue");
    dict.set("kanban.ui.tzdb_version", "TZDB version");
    dict.set("kanban.ui.unavailable_cards", "{count} card(s)");
    dict.set(
        "kanban.ui.unavailable_lists",
        "Unavailable list state ({count})",
    );
    dict.set("kanban.ui.unknown_author", "Unknown author");
    dict.set("kanban.ui.upcoming", "Upcoming");
    dict.set("kanban.ui.waiting_for_realm_sync", "Waiting for Realm sync");
    dict.set(
        "kanban.ui.waiting_for_sync_and_encryption_setup",
        "Waiting for sync and encryption setup",
    );
    dict.set(
        "kanban.ui.waiting_for_the_board_to_be_accepted",
        "Waiting for the board to be accepted",
    );
    dict.set(
        "kanban.ui.waiting_for_the_list_to_be_accepted",
        "Waiting for the list to be accepted",
    );
    dict.set("kanban.ui.wed", "Wed");
    dict.set("kanban.ui.week_starts_on", "Week starts on");
    dict.set("kanban.ui.weekly", "Weekly");
    dict.set("kanban.ui.yearly", "Yearly");
    dict.set("kanban.ui.yyyy_mm_dd", "YYYY-MM-DD");

    // Navigation & Shell
    dict.set("nav.dashboard", "Home");
    dict.set("nav.directory", "Directory");
    dict.set("nav.notifications", "Notifications");
    dict.set("nav.settings", "Settings");
    dict.set("nav.collaboration", "Collaboration");
    dict.set("nav.private_chats", "Chats");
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
    dict.set("nav.contacts", "Contacts");
    dict.set("direct.unavailable", "Direct conversation unavailable");
    dict.set("contacts.empty", "No contacts yet");
    dict.set("contacts.sign_in", "Sign in to load contacts");
    dict.set("sidebar.search_realms", "Search Realms");
    dict.set("sidebar.search_contacts", "Search contacts");
    dict.set("sidebar.search", "Search");
    dict.set("sidebar.realms_empty", "No Realms loaded yet");
    dict.set("sidebar.realms_sign_in", "Sign in to load Realms");
    dict.set("sidebar.realms_no_results", "No matching Realms");

    // Directory

    // Settings navigation — section labels (design/settings-ia-reorg.md §3.1).
    // Terminology humanised: Capabilities → App authorizations, Blocked actors → Block list,
    // Consent → Invites & consent, Diagnostics → Release status.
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
    // Settings navigation — group labels + hints.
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
    // Settings-nav filter (design §3.4).
    dict.set("settings.search.label", "Search settings");
    dict.set("workspace.back_to_list", "Back to list");
    dict.set("workspace.back", "Back");
    dict.set("workspace.back_to_account", "Back to account");
    dict.set("workspace.collapse_list", "Collapse list");
    dict.set("workspace.expand_list", "Expand list");
    dict.set("agents.search", "Search agents…");
    dict.set("settings.search.placeholder", "Search settings…");

    // T1.3 — proof mode (event signing) status. Exposed in the settings
    // panel and the top status bar so the user can confirm at a glance
    // whether outgoing events are placeholder-dev, real-Ed25519, or
    // backed by an external signer (and refused on production targets
    // when no signer is configured).
    dict.set("settings.proof_mode.label", "Event signing");
    dict.set("settings.proof_mode.real_ed25519", "real Ed25519");
    dict.set("settings.proof_mode.external_signer", "external signer");
    dict.set("settings.proof_mode.production", "no signer (production)");

    // T5.2 — signer DID / key id / freshness panel under the proof
    // mode indicator. Exposed in the settings panel so the user can
    // confirm at a glance that the device is signing with the expected
    // identity and how recently a proof has been produced.
    dict.set("settings.signer.label", "Active signer");

    // Settings surfaces wired in the `views/settings/mod.rs` sweep:
    // server information, local stores, storage diagnostics, encryption,
    // MIMI interop, notifications, push, privacy/presence, read receipts,
    // remarks, handle, appearance and session diagnostics.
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

    // Common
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
        "content.attachment.outside_grant",
        "Not included in shared history",
    );
    dict.set("content.attachment.access_revoked", "Access revoked");
    dict.set("common.retry", "Retry");
    dict.set("common.close", "Close");
    dict.set("common.remove", "Remove");
    dict.set("common.cancel", "Cancel");
    dict.set("common.save", "Save");
    dict.set("common.edit", "Edit");
    dict.set("common.refresh", "Refresh");
    dict.set("common.online", "online");
    dict.set("common.offline", "offline");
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

    // R-i18n-002 extra keys for the highest-visibility surfaces.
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
    dict.set("login.refresh_now", "Refresh now");

    dict.set("dashboard.notifications_label", "Notifications");
    dict.set(
        "dashboard.notifications_delta_unread",
        "Unread and approvals",
    );
    dict.set("dashboard.notifications_delta_signin", "Sign in required");
    dict.set(
        "dashboard.no_session_help",
        "The client is not showing placeholder Realms.",
    );
    // F-I18N-CLEAN-1: en strings previously hard-coded in dashboard / chat /
    // kanban / settings / realm_admin views.
    dict.set("dashboard.no_notifications", "No notifications loaded");
    dict.set(
        "dashboard.notifications_signin",
        "Sign in to load notifications",
    );
    dict.set(
        "dashboard.notifications_empty_sub",
        "Unread items, approvals, and alerts appear here",
    );
    dict.set("chat.empty_discussions", "No discussion tracks available.");
    dict.set(
        "chat.empty_messages_hint",
        "Messages in this conversation will appear here.",
    );
    dict.set("chat.empty_messages", "No messages yet.");
    dict.set("chat.loading_messages", "Loading discussion...");
    // F-CHAT-DEAD-UI-1: discussion settings panel.
    dict.set("chat.settings.read_receipts", "Read receipts");
    dict.set(
        "chat.settings.show_others_read_receipts",
        "Show others' read receipts",
    );
    dict.set("chat.settings.send_read_receipts", "Send read receipts");
    dict.set("chat.settings.receipts_help", "These preferences apply to this chat. Use defaults removes its overrides and follows your Realm preferences, then account defaults. The Realm can require or disable read receipts. Hiding receipts does not change your private reading progress.");
    dict.set("chat.settings.use_defaults", "Use defaults");
    dict.set("chat.settings.receipts_required", "Required by this Realm");
    dict.set("chat.settings.receipts_disabled", "Disabled by this Realm");
    dict.set("chat.settings.receipts_checking", "Checking Realm policy…");
    dict.set("realm_admin.no_members_loaded", "No members yet.");
    dict.set(
        "realm_admin.members_empty_hint",
        "Invite your first member with the + button above.",
    );
    dict.set(
        "realm_admin.members_no_match",
        "No members match your search.",
    );
    dict.set(
        "realm_admin.invite_hint",
        "Paste the recipient's personal invitation link or complete invitation address (JSON). A username, handle or DID alone is not enough. The recipient must accept to join the Realm.",
    );
    dict.set(
        "realm_admin.invite_invalid_target",
        "Use the recipient's personal invitation link or a complete invitation address (JSON).",
    );

    dict.set("directory.load_more_realms", "Load More Realms");

    dict.set("command_palette.title", "Command palette");
    dict.set("command_palette.realms", "Realms");
    dict.set("command_palette.jump_to", "Jump to");
    dict.set(
        "command_palette.empty",
        "No matching Realms or views. Press Esc to close.",
    );
    dict.set("command_palette.close", "Close (Esc)");

    // Kanban / Board view (header + section labels)
    dict.set("kanban.board_header", "Board");
    dict.set("chat.send", "Send");
    dict.set("chat.send_secure", "Send Secure");
    dict.set(
        "chat.sidecar.open_and_send",
        "Open Private Sidecar and send",
    );
    dict.set("chat.scheduled_send.send_at", "Send at");
    dict.set("chat.scheduled_send.create", "Schedule message");
    dict.set(
        "chat.scheduled_send.needs_body",
        "Type a message and pick a time before scheduling",
    );
    dict.set(
        "chat.scheduled_send.empty",
        "No scheduled messages for this discussion.",
    );
    dict.set("chat.scheduled_send.message", "Message");
    dict.set("chat.scheduled_send.pending", "Syncing scheduled message…");
    dict.set(
        "chat.scheduled_send.failed",
        "Scheduled message change not confirmed.",
    );
    dict.set(
        "chat.scheduled_send.frozen",
        "This message is already queued and cannot be changed.",
    );
    dict.set(
        "chat.scheduled_send.changed",
        "The schedule changed. Review the latest version.",
    );
    dict.set("chat.scheduled_send.created", "Message scheduled.");
    dict.set("chat.scheduled_send.updated", "Scheduled message updated.");
    dict.set(
        "chat.scheduled_send.cancelled",
        "Scheduled message cancelled.",
    );
    dict.set("chat.scheduled_send.edit", "Edit");
    dict.set("chat.scheduled_send.save", "Save");
    dict.set("chat.scheduled_send.dismiss_edit", "Cancel");
    dict.set("chat.scheduled_send.cancel_plan", "Delete");
    dict.set("realm_admin.save_profile", "Save Profile");
    dict.set("realm_admin.destroy_realm", "Destroy Realm");
    dict.set("realm_admin.archive_realm", "Archive Realm");
    dict.set("realm_admin.restore_realm", "Restore Realm");
    dict.set("realm_admin.freeze_realm", "Freeze Realm");
    dict.set("realm_admin.unfreeze_realm", "Unfreeze Realm");
    dict.set("realm_admin.tombstone_realm", "Tombstone Realm");
    dict.set("realm_admin.transfer_ownership", "Transfer ownership");
    dict.set("realm_admin.reset_authority", "Reset authority generation");
    dict.set("realm_admin.handoff_station", "Governance station handoff");
    dict.set("realm_admin.lifecycle_card", "Lifecycle");
    dict.set("realm_admin.ownership_card", "Ownership & governance");
    dict.set("kanban.add_card", "Add Card");
    dict.set("kanban.add_list", "Add List");
    dict.set("kanban.save_card", "Save");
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
    dict.set("common.saved", "Saved");
    dict.set(
        "realm_admin.policy.uneditable",
        "This policy is not fully loaded or contains settings this editor cannot preserve.",
    );
    dict.set("realm_admin.policy.preview_title", "Join preview policy");
    dict.set("realm_admin.policy.preview_disabled", "Disabled");
    dict.set("realm_admin.policy.preview_metadata", "Metadata only");
    dict.set("realm_admin.policy.preview_summary", "Summary");
    dict.set(
        "realm_admin.policy.asset_privacy_title",
        "Asset privacy policy",
    );
    dict.set("realm_admin.policy.asset_direct", "Direct");
    dict.set("realm_admin.policy.asset_proxy", "Provider proxy");
    dict.set("realm_admin.policy.asset_ohttp", "OHTTP relay");
    dict.set(
        "realm_admin.policy.asset_direct_allowed",
        "Allow direct download",
    );
    dict.set(
        "realm_admin.policy.asset_digest_check",
        "Require client digest check",
    );
    dict.set("realm_admin.policy.search_title", "Search policy");
    dict.set(
        "realm_admin.policy.search_client_index",
        "Encrypted client index",
    );
    dict.set("realm_admin.policy.search_blind_index", "Blind index");
    dict.set("realm_admin.policy.media_service_title", "Media service");
    dict.set("realm_admin.policy.media_service_id", "Service DID");
    dict.set("realm_admin.policy.media_token_url", "Token URL (https)");
    dict.set(
        "realm_admin.policy.media_connect_url",
        "Connect URL (https/wss)",
    );
    dict.set("realm_admin.policy.media_recording", "Recording supported");
    dict.set(
        "realm_admin.policy.media_transcription",
        "Transcription supported",
    );
    dict.set(
        "realm_admin.policy.read_receipts_title",
        "Read receipt policy",
    );
    dict.set("realm_admin.policy.receipts_optional", "Optional");
    dict.set("realm_admin.policy.receipts_required", "Required");
    dict.set("realm_admin.policy.receipts_disabled", "Disabled");
    dict.set("realm_admin.policy.receipts_vis_members", "Members");
    dict.set("realm_admin.policy.receipts_vis_public", "Public");
    dict.set("realm_admin.policy.receipts_vis_private", "Private");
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
    dict.set("common.search", "Search");
    dict.set("strand.track.primary_badge", "Primary");
    dict.set("strand.relation.blocked_by", "Blocked by");
    dict.set("strand.relation.kind_label", "Relation type");
    dict.set("strand.relation.target_placeholder", "Target Strand ID");
    dict.set("realm_admin.policy.receipts_disclosure_label", "Disclosure");
    dict.set("realm_admin.policy.receipts_visibility_label", "Visibility");
    dict.set("realm_admin.roster.keyless_ghost", "Bridged Ghost");
    dict.set("realm_admin.transfer_successor_actor", "Successor ActorId");
    dict.set(
        "realm_admin.transfer_acceptance_proof",
        "Successor acceptance proof (JSON)",
    );
    dict.set(
        "realm_admin.confirm_realm_id",
        "Type the Realm ID to confirm",
    );
    dict.set(
        "realm_admin.handoff_new_station",
        "New governance Station DID",
    );
    dict.set(
        "realm_admin.handoff_expected_gen",
        "Expected governance generation",
    );
    dict.set(
        "realm_admin.handoff_expected_commit",
        "Expected Realm stream head commit ID",
    );
    dict.set(
        "realm_admin.tombstone_notice",
        "Irreversible terminal state. Existing distributed copies are not physically erased.",
    );
    dict.set("realm_admin.tombstone_successor", "Successor Realm ID");
    dict.set("realm_admin.tombstone_reason", "Reason");
    dict.set(
        "settings.security.revoke_all_sessions",
        "Revoke all sessions",
    );
    dict.set("settings.security.sessions_revoked", "Sessions revoked");
    dict.set("pinned_bar.move_up", "Move pin up");
    dict.set("pinned_bar.move_down", "Move pin down");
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
        "object_link.error.unavailable",
        "This link is invalid or unavailable.",
    );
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
    dict.set("kanban.cancel_card", "Cancel");
    dict.set("kanban.rename_list_hint", "Double-click to rename");
    dict.set("realm_admin.apply_policy", "Apply Policy");
    dict.set("realm_admin.grant_capability_move", "Grant capability");
    dict.set("realm_admin.allowed_write_fields", "Allowed write fields");
    dict.set("realm_admin.description_only", "Description only");
    dict.set("realm_admin.synthesis_only", "Synthesis only");
    dict.set("realm_admin.write_fields_hint", "Choose a preset or enter one exact field path per line. Description and Synthesis permissions are independent. This grant covers the selected fields across this Realm.");
    dict.set(
        "realm_admin.write_fields_required",
        "Select the fields this person may edit before granting permission.",
    );
    dict.set("realm_admin.revoke_capability_move", "Revoke capability");
    dict.set(
        "realm_admin.grant_capability_pending",
        "Granting permission…",
    );
    dict.set(
        "realm_admin.capability_granted",
        "Permission granted. Grant ID:",
    );
    dict.set("realm_admin.admin_grant_title", "Realm administrators");
    dict.set(
        "realm_admin.admin_grant_hint",
        "Grant or revoke admin rights for this Realm. The change is signed and takes effect once the server processes it.",
    );
    dict.set("realm_admin.admin_subject_label", "Admin subject id");
    dict.set("realm_admin.admin_grant_id_label", "Grant ID");
    dict.set(
        "realm_admin.admin_subject_required",
        "enter the subject DID to make an admin",
    );
    dict.set("realm_admin.admin_grant_button", "Make admin");
    dict.set("realm_admin.admin_revoke_button", "Revoke admin");
    dict.set("realm_admin.refresh_members", "Refresh");
    dict.set("realm_admin.kick_member", "Kick");
    dict.set("realm_admin.ban_member", "Ban");
    dict.set("realm_admin.leave_realm", "Leave");
    dict.set("realm_admin.leave_confirm_title", "Leave this Realm?");
    dict.set(
        "realm_admin.leave_confirm_body",
        "After leaving you will need a new invitation to rejoin this Realm, and its local cache on this device will be cleared.",
    );
    dict.set("realm_admin.leave_confirm_target", "Realm to leave");
    dict.set("realm_admin.leave_confirm_button", "Leave Realm");
    dict.set("realm_admin.leave_confirm_cancel", "Cancel");
    dict.set("settings.register_push", "Register Push");
    dict.set("settings.unregister_push", "Unregister Push");
    dict.set("kanban.remove_from_board", "Remove from board");
    dict.set("kanban.archive_action", "Archive");
    dict.set("kanban.title_pending", "Title pending sync");
    dict.set(
        "kanban.title_before_join",
        "Title unavailable (encrypted before you joined)",
    );
    dict.set("kanban.card.draft", "draft");
    dict.set(
        "kanban.card.draft_hint",
        "Queued locally; waiting for the server to confirm this card.",
    );
    dict.set(
        "kanban.archive_draft_blocked",
        "This card is still a local draft; wait for it to sync before archiving.",
    );
    dict.set("kanban.archive_board_action", "Archive board");
    dict.set("kanban.direct_conversation_unavailable", "Direct conversations do not support boards or lists. Create them in a collaboration Realm.");
    dict.set(
        "kanban.archive_board_pending",
        "Archiving board and all its cards...",
    );
    dict.set(
        "kanban.archive_board_done",
        "Board archived; cards cascaded to archived.",
    );
    dict.set("kanban.archive_board_confirm_title", "Archive this board?");
    dict.set(
        "kanban.archive_board_confirm_scope",
        "This archives the board plus {lists} active list(s) and {cards} active card(s) on it.",
    );
    dict.set(
        "kanban.archive_board_confirm_recover",
        "Archived lists and cards can be restored later from the Archived panels.",
    );
    dict.set("kanban.archive_board_confirm_confirm", "Archive board");
    dict.set("kanban.archive_board_confirm_cancel", "Cancel");
    dict.set("kanban.archive_list_confirm_title", "Archive this list?");
    dict.set(
        "kanban.archive_list_confirm_body",
        "Archiving \"{title}\" hides the list and its {cards} active card(s) from the board. You can restore it from the Archived lists panel.",
    );
    dict.set("kanban.archive_list_confirm_confirm", "Archive list");
    dict.set("kanban.archive_list_confirm_cancel", "Cancel");
    dict.set("kanban.restore_action", "Restore");
    dict.set("kanban.archived_lists_header", "Archived lists");
    dict.set("kanban.archived_lists_empty", "No archived lists.");
    dict.set("kanban.archived_cards_header", "Archived cards");
    dict.set("kanban.archived_cards_empty", "No archived cards.");
    dict.set("kanban.list_actions", "List actions");
    dict.set("realm.content_actions", "Actions for {title}");
    dict.set("realm.move_up_personal", "Move up in my list");
    dict.set("realm.move_down_personal", "Move down in my list");
    dict.set("kanban.board_actions", "Board actions");
    dict.set("realm.navigation.switch_content", "Switch board or chat");
    dict.set("realm.navigation.choose_content", "Choose a board or chat");
    dict.set("realm.navigation.previous_page", "Previous page");
    dict.set("realm.navigation.next_page", "Next page");
    dict.set("kanban.archive.menu", "Archive");
    dict.set("kanban.cleared_cards", "Removed from this board");
    dict.set("kanban.place_here", "Place here");
    dict.set("kanban.archive.open", "Archived items");
    dict.set(
        "kanban.archive.empty",
        "No archived cards or lists in this board.",
    );
    // Directory view (tabs share the existing `directory.tab.*` keys).

    // Recovery view (top-level section headers)
    dict.set("recovery.recovery_key_section", "Recovery Key (24 words)");

    // Custody-confirmed Recovery Key upload status (`views/recovery/upload.rs`).
    dict.set(
        "recovery.upload.publishing",
        "Recovery key confirmed — publishing the recovery policy and encrypted backup…",
    );
    dict.set(
        "recovery.upload.backed_up",
        "Recovery key created; the recovery policy and encrypted account backup are stored. Write the 24 words down — they are the only way to restore on a new device.",
    );
    dict.set(
        "recovery.upload.device_unauthorized",
        "This device isn't authorized to set up the account recovery key. Authorize it from a device you already use, or restore with your existing 24-word recovery key.",
    );
    dict.set(
        "recovery.upload.unreachable",
        "Couldn't reach the server to set up recovery (nothing was changed): {error}. Try again.",
    );

    // Recovery panel (`views/recovery/panel.rs`) — headers, buttons,
    // status lines, and backup-history copy.
    dict.set("recovery.panel.aria_label", "Recovery and key backup");
    dict.set("recovery.panel.options", "Recovery options");
    dict.set(
        "recovery.panel.overview_help",
        "The Recovery Key (24 words) is the only recovery credential. Arkret never stores it on the server; backups are encrypted on this device before upload. A new device is authorized only after your recovery policy accepts its proof.",
    );
    dict.set(
        "recovery.panel.status.publishing",
        "publishing the confirmed recovery key…",
    );
    dict.set(
        "recovery.panel.status.write_down",
        "write the words down now",
    );
    dict.set("recovery.panel.status.accepted", "recovery key accepted ✓");
    dict.set(
        "recovery.panel.status.unconfirmed",
        "backup on server — unconfirmed here",
    );
    dict.set("recovery.panel.status.not_set", "not set ⚠");
    dict.set(
        "recovery.panel.detail.publishing",
        "Your offline copy is confirmed; the recovery policy and first encrypted backup are being saved.",
    );
    dict.set(
        "recovery.panel.detail.custody",
        "Write the words down, then re-enter them before anything is published.",
    );
    dict.set(
        "recovery.panel.detail.confirmed",
        "Recovery Key confirmed on this device",
    );
    dict.set("recovery.panel.detail.accepted_at", "Accepted {when}");
    dict.set(
        "recovery.panel.detail.material_elsewhere",
        "A confirmed recovery key exists, but this device does not keep the words.",
    );
    dict.set(
        "recovery.panel.detail.generate_cta",
        "Generate one to enable cross-device recovery",
    );
    dict.set("recovery.panel.protects_title", "What it protects");
    dict.set("recovery.panel.protects_value", "Encrypted history");
    dict.set(
        "recovery.panel.protects_hint",
        "your encryption keys and your own content, backed up automatically",
    );
    dict.set("recovery.panel.keep_offline", "keep offline");
    dict.set("recovery.panel.badge_not_backed_up", "Not backed up yet");
    dict.set("recovery.panel.badge_backed_up", "Backed up");
    dict.set(
        "recovery.panel.key_help",
        "This is your account's only recovery credential. Generating it protects your encryption keys behind these 24 words and uploads an encrypted backup; your own content is then backed up automatically. The words themselves never leave this device (only a fingerprint is kept locally); Arkret cannot recover them for you, so write them down. Losing them means your encrypted history cannot be restored.",
    );
    dict.set(
        "recovery.panel.publishing_title",
        "Publishing the recovery policy and encrypted backup…",
    );
    dict.set(
        "recovery.panel.publishing_hint",
        "The confirmed words stay only in memory until this write succeeds or you retry.",
    );
    dict.set("recovery.panel.not_generated", "Not generated yet");
    dict.set(
        "recovery.panel.not_generated_hint",
        "Generate one so a new device can unlock your encrypted backups.",
    );
    dict.set(
        "recovery.panel.write_down_title",
        "Write these 24 words down now.",
    );
    dict.set(
        "recovery.panel.write_down_body",
        "Re-enter the saved words below before clearing them from this screen.",
    );
    dict.set(
        "recovery.panel.confirm_label",
        "Re-enter the saved Recovery Key",
    );
    dict.set(
        "recovery.panel.confirm_placeholder",
        "Type or paste the 24 words you saved",
    );
    dict.set(
        "recovery.panel.confirm_hint",
        "The words must match before the plaintext is cleared. If a word is wrong, the check tells you which position to fix — no need to regenerate.",
    );
    dict.set(
        "recovery.panel.plaintext_cleared",
        "The words are no longer in memory. Replacing the recovery key requires the staged handoff workflow.",
    );
    dict.set(
        "recovery.panel.rotation_guard_title",
        "Direct replacement is disabled.",
    );
    dict.set(
        "recovery.panel.rotation_guard_body",
        "A new Recovery Key must be activated through the two-step handoff, and all protected backups must be re-encrypted before the old key is revoked.",
    );
    dict.set("recovery.panel.last_accepted", "Last accepted");
    dict.set(
        "recovery.panel.rotate_hint",
        "Rotate only through the staged handoff workflow",
    );
    dict.set("recovery.panel.fingerprint", "Fingerprint");
    dict.set(
        "recovery.panel.fingerprint_hint",
        "stored locally, never uploaded",
    );
    dict.set(
        "recovery.panel.goto_devices_title",
        "Authorize this device from one you already use, then come back and generate the key.",
    );
    dict.set("recovery.panel.goto_devices", "Open device settings");
    dict.set(
        "recovery.panel.regenerate_title_fresh",
        "Discard the displayed words and prepare a fresh recovery secret.",
    );
    dict.set(
        "recovery.panel.regenerate_title_guard",
        "Direct replacement is unsafe; use the staged handoff.",
    );
    dict.set(
        "recovery.panel.regenerate_title_default",
        "Generate the words locally; nothing is published until you re-enter them.",
    );
    dict.set("recovery.panel.generate_failed", "Generate failed: {error}");
    dict.set(
        "recovery.panel.generated_status",
        "Write the words down offline and re-enter them. No recovery key has been published yet.",
    );
    dict.set("recovery.panel.publishing_button", "Publishing…");
    dict.set("recovery.panel.start_over", "Start over with a new key");
    dict.set("recovery.panel.generate", "Generate");
    dict.set("recovery.panel.handoff_required", "Staged handoff required");
    dict.set(
        "recovery.panel.copy_title",
        "Copy the 24-word Recovery Key to the clipboard.",
    );
    dict.set("recovery.panel.copied", "✓ Copied!");
    dict.set("recovery.panel.copy", "Copy");
    dict.set(
        "recovery.panel.retry_title",
        "Clear the entry and type the saved words again.",
    );
    dict.set("recovery.panel.retry", "Clear and retry");
    dict.set(
        "recovery.panel.clear_live_title",
        "Confirm the offline copy before publishing the recovery key.",
    );
    dict.set(
        "recovery.panel.custody_confirmed",
        "Offline copy confirmed. Publishing the recovery policy and first encrypted backup…",
    );
    dict.set(
        "recovery.panel.metadata_save_failed",
        "The recovery key was accepted, but saving local metadata failed.",
    );
    dict.set(
        "recovery.panel.accepted_done",
        "Recovery key accepted; the words were cleared from memory. Keep your offline copy safe.",
    );
    dict.set(
        "recovery.panel.retry_extra",
        " If your saved copy keeps failing, start over with a new key.",
    );
    dict.set(
        "recovery.panel.word_count",
        "You entered {entered} of 24 words. Complete the phrase, then confirm again.{extra}",
    );
    dict.set(
        "recovery.panel.word_mismatch",
        "Word {index} does not match the displayed key. Fix it and confirm again.{extra}",
    );
    dict.set(
        "recovery.panel.confirm_publish",
        "Confirm custody and publish",
    );
    dict.set("recovery.panel.history_title", "Advanced · Backup history");
    dict.set(
        "recovery.panel.history_subtitle",
        "encrypted server copies only",
    );
    dict.set(
        "recovery.panel.history_help",
        "Shows when encrypted backups were created on the server. Backup contents stay encrypted and are not shown here.",
    );
    dict.set("recovery.panel.fetching", "Fetching backup times…");
    dict.set("recovery.panel.fetch_failed", "Backup times: {error}");
    dict.set("recovery.panel.loading", "Loading…");
    dict.set("recovery.panel.next_page", "Next page");
    dict.set("recovery.panel.partial_page", "Only this backup page is shown; more pages are available. Clear the list to restart from the first page.");
    dict.set("recovery.panel.refresh", "Refresh backup times");
    dict.set(
        "recovery.panel.clear_title",
        "Only clears this local panel. It does not delete server backups.",
    );
    dict.set(
        "recovery.panel.cleared",
        "Cleared local backup history state. Server backups were not deleted.",
    );
    dict.set("recovery.panel.clear", "Clear panel");
    dict.set(
        "recovery.panel.no_backups",
        "No encrypted server backups found. Recovery policy status is checked separately.",
    );
    dict.set("recovery.panel.not_loaded", "No backup times loaded yet.");
    dict.set(
        "recovery.panel.inventory_empty",
        "Loaded 0 backup timestamps from the server. Recovery policy status is checked separately from encrypted backup inventory.",
    );
    dict.set(
        "recovery.panel.inventory_loaded",
        "Loaded {count} backup timestamp(s). Last backup: {latest}",
    );
    dict.set("recovery.panel.last_backup", "Last backup");
    dict.set("recovery.panel.backups_found", "Backups found");
    dict.set("recovery.panel.snapshots", "encrypted snapshots");
    dict.set("recovery.panel.backup_times", "Backup times");
    dict.set("recovery.panel.total", "{total} total");
    dict.set("recovery.panel.latest", "latest");
    dict.set(
        "recovery.panel.older_hidden",
        "{count} older backup time(s) hidden",
    );
    dict.set(
        "recovery.panel.writeback_title",
        "Advanced · What happens when recovery succeeds",
    );
    dict.set(
        "recovery.panel.writeback_subtitle",
        "method-specific evidence",
    );
    dict.set(
        "recovery.panel.writeback_body",
        "A complete recovery makes the new device create its own keys, prove them against your active recovery policy, record a recovery receipt, authorize itself, and then unlock your encrypted history backups. Backup history stays visible above; the proof and device authorization are separate follow-up steps.",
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
    dict.set(
        "chat.roster_history.progress",
        "Verifying historical roster ({verified}/{total} originals)",
    );
    dict.set("chat.roster_history.frozen", "Roster evidence is unconfirmed or conflicting. Sending and disputed content are paused until security repair is verified.");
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

    // One-time account-MLS-secret BACKUP prompt (mirror of mls_unlock).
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

    // X11.1 — persistent MLS recovery-key settings section.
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

    // Space-admin view (section labels)
    dict.set("realm_admin.members", "Members");
    dict.set("realm_admin.access", "Access");

    // Chat / Discussion view (panel headers + key buttons; reuse common.* for
    // generic verbs like Save/Cancel/Retry/Edit/Confirm).
    dict.set("chat.users_header", "Users");
    dict.set("chat.settings_header", "Settings");
    dict.set("chat.create_matching_card", "Create matching Card");
    dict.set("kanban.ui.no_boards", "No boards yet");
    dict.set("chat.move", "Move Chat");
    dict.set("chat.chats", "Chats");
    dict.set("chat.no_chats", "No chats yet");
    dict.set(
        "chat.personal_order",
        "Drag to arrange your sidebar chats. Only your account uses this order.",
    );
    dict.set(
        "realm.navigation_order_pending",
        "Order saved on this device. Reopen navigation to retry syncing to your account Station.",
    );
    dict.set("realm.navigation_order_reset", "Use Realm default");
    dict.set("realm.navigation_order_personal", "My order");
    dict.set("realm.navigation_order_default", "Realm default order");
    dict.set("chat.new_chat", "New Chat");
    dict.set("chat.label.title", "Title");
    dict.set("chat.label.summary", "Summary");
    dict.set("chat.call.voice", "Start Realm voice call");
    dict.set("chat.call.video", "Start Realm video call");
    // T7.2 watch level fast switcher.
    dict.set(
        "chat.watch_level.tooltip",
        "Choose when this conversation notifies you.",
    );
    dict.set("chat.watch_level.prefix", "Notifications");
    dict.set(
        "chat.watch_level.title",
        "Notifications for this conversation",
    );
    dict.set("chat.watch_level.default", "Default · mentions only");
    dict.set("chat.watch_level.pending_short", "Loading…");
    dict.set("chat.watch_level.unavailable_short", "Unavailable");
    dict.set(
        "chat.watch_level.mentions_only_description",
        "Only notify when you are mentioned or assigned an item.",
    );
    dict.set("chat.watch_level.participating_description", "Also notify about new replies in threads you have joined and reply updates connected to you.");
    dict.set(
        "chat.watch_level.all_description",
        "Notify about all new messages, reactions and conversation details updates.",
    );
    dict.set(
        "chat.watch_level.muted_description",
        "Never notify from this conversation, including mentions and assignments.",
    );
    dict.set(
        "chat.watch_level.clear_description",
        "Clear this conversation's override and return to mentions and assignments only.",
    );
    dict.set(
        "chat.watch_level.unavailable",
        "Unavailable until current watch state is confirmed",
    );
    dict.set("chat.watch_level.mentions_only", "Mentions only");
    dict.set(
        "chat.watch_level.participating",
        "Participating and @mentions",
    );
    dict.set("chat.watch_level.all", "All activity");
    dict.set("chat.watch_level.clear", "Use default (mentions only)");
    dict.set(
        "chat.watch_level.queued",
        "Watch change queued; awaiting authority acceptance",
    );
    dict.set("chat.watch_level.muted", "Muted");
    dict.set(
        "chat.watch_level.pending",
        "Fetching or updating notification settings…",
    );
    dict.set("chat.watch_level.saved", "Notification settings updated.");
    dict.set(
        "chat.watch_level.failed",
        "Notification settings update failed; confirming the current settings again.",
    );
    // T7.3 handle reassigned context.
    dict.set("chat.binding_context.details", "Show service binding");
    // T7.4 E2EE status indicators.
    dict.set("chat.crypto.decrypting", "Decrypting…");
    dict.set("chat.crypto.key_missing", "Key not yet received");
    dict.set(
        "chat.crypto.key_missing_hint",
        "Awaiting a Welcome message or an authorized history source response.",
    );
    dict.set(
        "chat.crypto.needs_verification",
        "Verifying sender identity…",
    );
    // T6: human-readable copy for late-recovery rejections; the raw
    // protocol reason code is only surfaced via the element tooltip.
    // T7.5 layout polish.
    dict.set("chat.tabs.settings", "Settings");
    dict.set("chat.tabs.members", "Members");
    dict.set("chat.button.create", "Create");
    dict.set("chat.button.reply", "Reply");
    dict.set("moderation.reason.spam", "Spam");
    dict.set("moderation.reason.harassment", "Harassment");
    dict.set("moderation.reason.hate_speech", "Hate speech");
    dict.set("moderation.reason.nsfw", "Sexual content");
    dict.set("moderation.reason.illegal", "Illegal content");
    dict.set("moderation.reason.misinformation", "Misinformation");
    dict.set("moderation.reason.other", "Other");
    dict.set("chat.button.react", "React");
    dict.set("chat.reaction.review_remove", "Review reaction removal");
    dict.set("chat.reaction.confirm_remove", "Remove this exact reaction");
    dict.set("chat.button.redact", "Redact");
    // Member visual indicators surfaced wherever a principal DID is
    // rendered (realm-admin member list, @mention picker, chat sender
    // attribution).
    dict.set("member.badge.agent", "Agent");
    // Compose drop-zone + attachment upload (A6.2).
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
    // Message write-status revision counter (edit history).
    dict.set("chat.message.revised", "revised");
    dict.set("chat.message.write_status", "This message has been edited");
    dict.set("chat.message.private_sidecar.label", "Private Sidecar");
    dict.set(
        "chat.message.private_sidecar.tooltip",
        "Only you and the eligible Agents in this sidecar can see this message.",
    );
    // Offline send outbox.
    dict.set(
        "chat.outbox.queued_offline",
        "Offline - queued, will send when you reconnect.",
    );
    dict.set(
        "chat.outbox.offline_banner",
        "You're offline. Messages are queued and will send on reconnect.",
    );
    dict.set("chat.outbox.flushing", "Sending queued messages...");
    // Ordinary message send outcomes, one line per registered reason.
    dict.set(
        "chat.send.not_ready.authorization",
        "Not sendable yet - the current governance Station has not made your authorization effective. This clears on its own; try again shortly.",
    );
    dict.set(
        "chat.send.not_ready.dependency",
        "Not sendable yet - a security dependency for this conversation is unavailable. Try again shortly.",
    );
    dict.set(
        "chat.send.failed.e2ee_required",
        "This conversation requires end-to-end encryption. Use Send Secure; plaintext was refused.",
    );
    dict.set(
        "chat.send.failed.encryption_context",
        "Encryption state moved while sending. The message was not sent; send it again to encrypt under the current group state.",
    );
    dict.set(
        "chat.send.not_ready.epoch_commit",
        "A group key change still needs an MLS Commit. Wait for or complete the Commit, then send again.",
    );
    dict.set(
        "chat.send.failed.duplicate",
        "This send already exists with different content. Send the message again as a new one.",
    );
    dict.set(
        "chat.send.pending.unknown",
        "The send result is not confirmed yet. It stays queued and will be resolved without creating a duplicate.",
    );
    dict.set(
        "chat.send.failed.revision",
        "The message target changed. Refresh it before sending again.",
    );
    dict.set(
        "chat.send.failed.permission",
        "Your permission to send this message was revoked.",
    );
    dict.set(
        "chat.send.failed.precondition",
        "This message no longer meets the target requirements.",
    );
    dict.set(
        "chat.send.failed.refused",
        "This message was refused by the conversation's rules and was not sent.",
    );
    // Message shared pin and holder-private saved item actions.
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
    dict.set("pinned_bar.title", "Shared pinned messages");
    dict.set("pinned_bar.scroll_to", "Jump to message");
    // Actor-private Realm list pinning.
    dict.set("realm.pin", "Pin Realm");
    dict.set("realm.unpin", "Unpin Realm");
    dict.set("realm.pinned", "Pinned Realm");
    dict.set("realm.unpinned", "Unpinned Realm");
    dict.set("realm.pin_failed", "Realm pin account-data save failed");
    // Actor-private contact list pinning.
    dict.set("contact.pin", "Pin Contact");
    dict.set("contact.unpin", "Unpin Contact");
    dict.set("contact.pinned", "Pinned Contact");
    dict.set("contact.unpinned", "Unpinned Contact");
    dict.set("realm.add_member", "Add Member");
    dict.set("realm.settings", "Settings");
    dict.set("realm.security_encrypted_title", "Encrypted Realm");
    dict.set("realm.content_board_fallback", "Board");
    dict.set("realm.security_encrypted", "Encrypted");
    dict.set("realm.security_unencrypted", "Unencrypted");
    dict.set("realm.security_unknown_short", "Unknown");
    dict.set("realm.security_plaintext_title", "Unencrypted Realm");
    dict.set("realm.security_unknown", "Encryption status unknown");
    dict.set(
        "realm.security_unknown_title",
        "Realm encryption status has not been verified.",
    );
    dict.set("chat.empty.title", "No discussion track available");
    dict.set(
        "chat.empty.description",
        "This Space should expose a default Strand discussion track.",
    );
    dict.set("chat.empty.create_button", "Create Strand");

    // Notification preview text
    dict.set("contacts.state.expired", "Expired");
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
    // Default titles / actions per notification kind (the model stores these
    // keys; render translates via tr()).
    dict.set("notifications.default_title.invite", "Realm invite");
    dict.set("notifications.default_title.reaction", "New reaction");
    dict.set("notifications.default_title.mention", "You were mentioned");
    dict.set(
        "notifications.default_title.assignment",
        "You were assigned",
    );
    dict.set("notifications.default_title.schedule", "Schedule updated");
    dict.set("notifications.default_title.message", "New message");
    // Watch-level suppression hints (T4.4).
    // Dashboard projection collection labels (helpers return these keys;
    // render translates via tr()).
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
    dict.set(
        "dashboard.collection.empty_realms_and_spaces",
        "No Realms or Spaces loaded",
    );
    dict.set("dashboard.collection.empty_spaces", "No Spaces loaded");
    dict.set("dashboard.collection.empty_realms", "No Realms loaded");
    dict.set(
        "dashboard.collection.empty_help_realms_and_spaces",
        "The connected server did not return Realms or Spaces yet.",
    );
    dict.set(
        "dashboard.collection.empty_help_spaces",
        "The connected server did not return Spaces yet.",
    );
    dict.set(
        "dashboard.collection.empty_help_realms",
        "The connected server did not return Realms yet.",
    );

    // Verify Device (device-lifecycle.md §10 Verification Strands: SAS / QR)
    // SAS flow — plain-language rewrite: no SAS / X25519 jargon in
    // user-facing copy. This panel has no "technical details" affordance,
    // so the jargon is dropped rather than tucked behind one.

    // A6.4 — keyboard shortcut help overlay.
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
    // Personal blocklist — every visible string in the settings card is
    // localized; wire values remain untranslated Select values.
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
    // A4b — avatar upload UI keys.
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
    // A6.1 — global cross-Realm message search.
    dict.set("realm_search.title", "Search this Realm");
    dict.set("realm_search.results", "Search results");
    dict.set("realm_search.board", "Board");
    dict.set("realm_search.chat", "Chat");
    dict.set("realm_search.more", "Show more results");
    dict.set("realm_search.all_messages", "Search messages across Realms");
    dict.set("realm_search.back", "Back to this Realm");
    dict.set("search.title", "Search messages");
    dict.set("search.placeholder", "Search across all your Realms...");
    dict.set(
        "search.results.empty",
        "Type a query to search across your Realms.",
    );
    dict.set("search.results.loading", "Searching…");
    dict.set("search.results.error", "Search failed");
    dict.set("search.no_results", "No matches found.");
    dict.set("shortcuts.list.search", "Open global message search");
    dict.set("member.block", "Block this user");
    dict.set("member.block_confirm.title", "Block this user?");
    dict.set(
        "member.block_confirm.body",
        "Their messages will be hidden behind a placeholder. You can unblock them anytime from Settings → Privacy.",
    );
    dict.set("member.block_confirm.confirm", "Block");
    dict.set("message.blocked_user", "[Blocked user]");
    dict.set("message.show_anyway", "Show anyway");

    // A3 (round 28): rich content renderer (markdown / image / video /
    // audio / code / generic attachment).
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

    // T7.1 — friendly product-language terms surfaced in the main flow.
    // Raw protocol identifiers (did:webvh:, ak.*, schema ids, profile ids)
    // are only shown inside Developer Tools / Diagnostics surfaces.
    dict.set(
        "friendly.identifier.show_technical",
        "Show technical details",
    );
    dict.set(
        "friendly.identifier.hide_technical",
        "Hide technical details",
    );

    // Friendly labels for the security-boundary Realm and container Space split.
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

    // Feature availability notice.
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

    // Developer Tools / Diagnostics entry points used to expose the
    // protocol-level details that used to leak into the main flow.
    dict.set(
        "developer.diagnostics_intro",
        "Use the protocol version and recent events to diagnose communication issues.",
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

    // R3 spec sync (b47ff6ec) — new error toast strings surfaced by the
    // arkret error code expansion (media binding,
    // agent FSM, handle homograph wire-level enforce, recovery
    // policy). The HTTP error reply carries a stable
    // `code` / `reason` field that the toast layer maps via these
    // keys. zh translations follow in `chinese_translations()`.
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
    dict.set("dashboard.onboarding", "Onboarding");
    dict.set("dashboard.onboarding_steps", "4 steps");
    dict.set(
        "dashboard.onboarding_help",
        "Identity, device, and recovery setup",
    );
    dict.set("dashboard.recent_strands", "Recent Strands");
    dict.set("dashboard.strand_title", "Title");
    dict.set("dashboard.strand_space", "Space");
    dict.set("dashboard.strand_state", "State");
    dict.set("dashboard.strand_updated", "Updated");
    dict.set("dashboard.strands_empty", "No recent strands loaded");
    dict.set("dashboard.strands_signin", "Sign in to load recent strands");
    dict.set("dashboard.current_board", "Current Board");
    dict.set("dashboard.recent_activity", "Recent Activity");
    dict.set("dashboard.activity_empty", "empty");
    dict.set("dashboard.no_activity", "No activity loaded");
    dict.set("dashboard.no_session_activity", "No session activity");
    dict.set(
        "dashboard.activity_sync_help",
        "Sync has not returned recent events.",
    );
    dict.set(
        "dashboard.activity_signin_help",
        "Activity appears after authenticated sync.",
    );
    dict.set("dashboard.client_status", "Client Status");
    dict.set("dashboard.sync_frontier", "Sync frontier");
    dict.set("dashboard.loaded", "loaded");
    dict.set("dashboard.not_connected", "not connected");
    dict.set("dashboard.event_frontier", "Event frontier");
    dict.set("dashboard.station_reported", "Station reported");
    dict.set("dashboard.not_loaded", "Not loaded");
    dict.set("dashboard.queued_writes", "Queued writes");
    dict.set("dashboard.local_replay_queue", "local replay queue");
    dict.set("dashboard.advanced_diagnostics", "Advanced Diagnostics");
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
    dict.set("dashboard.health.identity", "Identity");
    dict.set("dashboard.health.api", "API");
    dict.set("dashboard.health.service", "{service} v{version}");
    dict.set("dashboard.health.profiles", "{count} profiles");
    dict.set("dashboard.health.error", "Error: {error}");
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
    dict.set("applets.audit.operation", "Revoke operation");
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
    dict.set("chat.composer.sending", "Sending…");
    dict.set("chat.composer.opening", "Opening…");
    dict.set(
        "chat.composer.realm_scope",
        "Send to this Realm discussion; visible to authorized readers of this scope",
    );
    dict.set(
        "chat.composer.direct_scope",
        "Visible to the two participants in this direct conversation",
    );
    dict.set(
        "chat.composer.private_scope",
        "Private · You and your authorized agents",
    );
    dict.set("chat.composer.mixed_targets", "Agent modes are unknown or these targets cannot share a scope. Edit the mentions to continue.");
    dict.set(
        "chat.composer.private_not_ready",
        "Private Sidecar not ready",
    );
    dict.set("chat.composer.reply_missing", "Replying to a message");
    dict.set("chat.composer.no_matches", "No matches");
    dict.set("chat.composer.poll", "Poll");
    dict.set("chat.composer.create_poll", "Create poll");
    dict.set("chat.composer.add_option", "Add option");
    dict.set("chat.composer.send_poll", "Send poll");
    dict.set("chat.composer.you", "You");
    dict.set("chat.composer.more_actions", "More actions");
    dict.set("chat.composer.markdown_preview", "Markdown preview");
    dict.set("chat.composer.format_bold", "Bold");
    dict.set("chat.composer.format_italic", "Italic");
    dict.set("chat.composer.format_code", "Code");
    dict.set("chat.composer.search_members", "Search members");
    dict.set("chat.composer.mention_member", "Mention member");
    dict.set("chat.composer.add_attachment", "Add attachment");
    dict.set("chat.composer.placeholder", "Write a message…");
    dict.set("chat.composer.drop_attachment", "Attach files");
    dict.set("chat.composer.choose_files", "Choose files");
    dict.set("chat.composer.schedule_message", "Schedule message");
    dict.set("chat.composer.poll_question", "Question");
    dict.set("chat.composer.poll_option", "Option {number}");
    dict.set("chat.composer.remove_mention", "Remove mention @{member}");
    dict.set(
        "chat.composer.private_keys_pending",
        "Waiting for this device's private Sidecar encryption keys.",
    );
    dict.set(
        "chat.composer.private_target_missing",
        "Select an Agent with @ before sending this private message",
    );
    dict.set(
        "chat.composer.private_state_pending",
        "Waiting for this device's verified private encryption state.",
    );

    dict.set("chat.direct_structure.reply_hint", "Reply preference applies only to the selected Chat. Other permissions and encryption readiness are checked separately.");
    dict.set(
        "chat.sidecar.readers",
        "Agents with access include {readers}. Mentions select who should respond.",
    );
    dict.set(
        "chat.sidecar.no_readers",
        "No Agent endpoint currently has confirmed access.",
    );
    dict.set(
        "chat.sidecar.pending_readers",
        "Awaiting an admitted endpoint for {readers}.",
    );
    dict.set("chat.sidecar.agent_paused", "{agent} is paused.");
    dict.set("chat.sidecar.agent_deactivated", "{agent} is deactivated.");
    dict.set(
        "chat.sidecar.agent_key",
        "{agent} has no authorized runtime key.",
    );
    dict.set(
        "chat.sidecar.agent_read",
        "Project policy restricts reading by {agent}.",
    );
    dict.set(
        "chat.sidecar.agent_delivery",
        "Project policy restricts delivery to {agent}.",
    );
    dict.set(
        "chat.sidecar.reason_unverified",
        "The reason {agent} has no access is unverified.",
    );
    dict.set("chat.sidecar.access", "Review private access");
    dict.set(
        "chat.sidecar.upgrade",
        "Permanently enable end-to-end encryption",
    );
    dict.set(
        "chat.sidecar.choose_plaintext",
        "Allow my Station to read this private conversation",
    );
    dict.set(
        "chat.sidecar.undo_plaintext",
        "Station-readable selected · Switch to end-to-end encryption",
    );
    dict.set("chat.sidecar.reply", "Reply");
    dict.set("chat.sidecar.call", "Start calls");
    dict.set("chat.sidecar.audio", "Audio");
    dict.set("chat.sidecar.video", "Video");
    dict.set("chat.sidecar.screen", "Screen sharing");
    dict.set("chat.sidecar.recording", "Recording");
    dict.set("chat.sidecar.transcript", "Transcription");
    dict.set("chat.sidecar.cancel", "Cancel");
    dict.set(
        "chat.sidecar.enable_private_reply",
        "Confirm encrypted recipients {audience} and save permissions for {agents}",
    );
    dict.set("chat.sidecar.enable_private_reply_plaintext","My Station can read this conversation. Confirm recipients {audience} and save permissions for {agents}");
    dict.set(
        "chat.direct_structure.allow_agent_reply",
        "Allow Agent replies in this Chat",
    );
    dict.set("chat.direct_structure.chat", "Chat");
    dict.set("chat.direct_structure.manage", "Manage chats and topics");
    dict.set("chat.direct_structure.action", "Action");
    dict.set("chat.direct_structure.topic", "Topic");
    dict.set("chat.direct_structure.select_topic", "Select Topic");
    dict.set("chat.direct_structure.new_chat", "New Chat");
    dict.set("chat.direct_structure.new_topic", "New Topic");
    dict.set("chat.direct_structure.rename_chat", "Rename Chat");
    dict.set("chat.direct_structure.archive_chat", "Archive Chat");
    dict.set("chat.direct_structure.restore_chat", "Restore Chat");
    dict.set("chat.direct_structure.place", "Move Chat to Topic");
    dict.set("chat.direct_structure.unplace", "Remove Chat from Topic");
    dict.set("chat.direct_structure.reorder", "Move Chat to end of Topic");
    dict.set("chat.direct_structure.rename_topic_target", "Rename Topic");
    dict.set("chat.direct_structure.reorder_topic", "Move Topic to end");
    dict.set(
        "chat.direct_structure.archive_topic_target",
        "Archive Topic",
    );
    dict.set(
        "chat.direct_structure.restore_topic_target",
        "Restore Topic",
    );
    dict.set(
        "chat.direct_structure.delete_topic_target",
        "Delete empty Topic",
    );
    dict.set("chat.direct_structure.unread_suffix", " ({count} unread)");
    dict.set("chat.direct_structure.archived_suffix", " (archived)");
    dict.set("realm_admin.roster.pending_badge", "Pending invite");
    dict.set("realm_admin.roster.member_state", "Member state");
    dict.set("realm_admin.roster.display", "Display");
    dict.set("realm_admin.roster.subject", "Subject");
    dict.set("realm_admin.roster.add_agent", "Add agent to Realm");
    dict.set("realm_admin.roster.add_agent_hint", "Choose one of your active agents. It joins immediately under your control and does not receive an invitation.");
    dict.set("realm_admin.roster.adding_agent", "Adding agent to Realm…");
    dict.set(
        "realm_admin.roster.no_available_agents",
        "No agents available to add.",
    );
    dict.set("realm_admin.roster.no_available_agents_hint", "Create or activate an agent in Settings, or remove an existing agent from this Realm first.");
    dict.set("realm_admin.roster.adding", "Adding…");
    dict.set("realm_admin.roster.add", "Add");
    dict.set("realm_admin.roster.invite_member", "Invite member");
    dict.set(
        "realm_admin.roster.invite_target_placeholder",
        "Paste a personal invitation link",
    );
    dict.set("realm_admin.roster.send_invite", "Send Invite");
    dict.set("realm_admin.roster.pending_count", "{total} pending");
    dict.set("realm_admin.roster.add_my_agent", "Add one of my agents");
    dict.set("realm_admin.roster.add_agent_short", "Add agent");
    dict.set(
        "realm_admin.roster.actions_unavailable",
        "Member-management actions are not available for this account.",
    );
    dict.set("realm_admin.roster.search", "Search members…");
    dict.set("realm_admin.roster.sections", "Member sections");
    dict.set("realm_admin.roster.owners", "Owners");
    dict.set("realm_admin.roster.admins", "Admins");
    dict.set("realm_admin.roster.my_agents", "My agents");
    dict.set("realm_admin.roster.pending_invites", "Pending invites");
    dict.set("realm_admin.roster.shown", "{total} shown");
    dict.set(
        "realm_admin.roster.pending_no_match",
        "No pending invites match your search.",
    );
    dict.set("realm_admin.roster.owner", "Owner");
    dict.set("realm_admin.roster.admin", "Admin");
    dict.set("realm_admin.roster.agent_count", "{total} AI");
    dict.set("realm_admin.roster.my_name", "My name");
    dict.set("realm_admin.roster.note", "Note");
    dict.set("realm_admin.roster.agents", "AI agents");
    dict.set("realm_admin.roster.agents_colon", "AI agents:");
    dict.set(
        "realm_admin.roster.my_agents_hint",
        "Your agents that are members of this Realm.",
    );
    dict.set("realm_admin.roster.total", "{total} total");
    dict.set(
        "realm_admin.roster.no_realm_agents",
        "No agents in this Realm.",
    );
    dict.set(
        "realm_admin.roster.no_realm_agents_hint",
        "Add one of your existing active agents. No invitation or agent approval is required.",
    );
    dict.set("realm_admin.roster.remove", "Remove");
    dict.set("realm_admin.roster.interaction", "Group interaction");
    dict.set("realm_admin.roster.private", "Private");
    dict.set("realm_admin.roster.public", "Public");
    dict.set("realm_admin.roster.reply", "Reply as agent");
    dict.set("realm_admin.roster.mention", "Accept @mentions");
    dict.set(
        "realm_admin.roster.acting_on_behalf_allowed",
        "Act on my behalf",
    );
    dict.set(
        "mls.private.delegate",
        "Sign author compensation delegation",
    );
    dict.set(
        "mls.private.custody",
        "Take executor custody and prepare acknowledgement",
    );
    dict.set(
        "mls.private.publish",
        "Publish membership with Station and executor acknowledgements",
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
        "mls.private.executor",
        "Compensation executor endpoint (optional, defaults to the committer)",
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
        "mls.private.input_delegation",
        "Private delegation file from the original author",
    );
    dict.set(
        "mls.private.station_ack",
        "Custody acknowledgement received from the issuing Station",
    );
    dict.set(
        "mls.private.executor_ack",
        "Custody acknowledgement received from the designated executor",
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
    dict.set(
        "realm_admin.roster.load_more",
        "Load more — showing {visible} of {total} groups",
    );
    dict.set(
        "realm_admin.roster.cancel_direct",
        "Cancel pending direct invite",
    );
    dict.set(
        "realm_admin.roster.revoke_token",
        "Revoke pending token or 3PID invite",
    );
    dict.set(
        "realm_admin.roster.invite_id_unavailable",
        "Invite id is not available yet",
    );
    dict.set("realm_admin.roster.pending", "Pending");
    dict.set("realm_admin.roster.invitation_sent", "Invitation sent");
    dict.set("realm_admin.roster.cancel_invite", "Cancel invite");
    dict.set("realm_admin.roster.revoke_invite", "Revoke invite");
    dict.set(
        "realm_admin.roster.members_description",
        "Active Realm members without owner or admin authority.",
    );
    dict.set(
        "realm_admin.roster.owners_description",
        "Realm owners with top-level governance authority.",
    );
    dict.set(
        "realm_admin.roster.admins_description",
        "Realm admins with management authority.",
    );
    dict.set(
        "realm_admin.roster.my_agents_description",
        "Manage your agents and their behavior in this Realm.",
    );
    dict.set(
        "realm_admin.roster.pending_invites_description",
        "Invitations sent for this Realm that have not been accepted yet.",
    );
    dict.set("realm_admin.roster.realm_owner", "Realm owner");
    dict.set("realm_admin.roster.realm_admin", "Realm admin");
    dict.set("realm_admin.roster.realm_member", "Realm member");
    dict.set("realm_admin.roster.handles", "Handles");
    dict.set("realm_admin.roster.other_handles", "Other handles");
    dict.set("realm_admin.roster.mention_allowed", "Members can @");
    dict.set("realm_admin.roster.mention_owner_only", "Controller only");
    dict.set("realm_admin.roster.mention_unknown", "@ policy unknown");
    dict.set("realm_admin.roster.agent_awaiting", "Awaiting runtime");
    dict.set("realm_admin.roster.agent_ready", "Ready");
    dict.set(
        "realm_admin.roster.agent_replacing",
        "Awaiting replacement runtime",
    );
    dict.set("realm_admin.roster.agent_active", "Active");
    dict.set("realm_admin.roster.agent_expired", "Pairing expired");
    dict.set("realm_admin.roster.agent_paused", "Paused");
    dict.set("realm_admin.roster.agent_deactivated", "Deactivated");
    dict.set("realm_admin.roster.in_realm", "in Realm");

    add_r3_error_keys(&mut dict);
    add_generic_error_keys(&mut dict);

    // Contacts UI, invite-receive policy, and the realm "invite from
    // contacts" picker. English is the authoritative default; zh follows
    // in `chinese_translations()`.
    add_contacts_keys(&mut dict);

    // Unified feedback system (toast host + app banner), Wave 0.
    add_feedback_keys(&mut dict);

    // Setup surface (Realm wizard / Space form / overview) and the
    // breadcrumb route labels. zh follows in `chinese_translations()`.
    setup_strings(&mut dict);
    route_label_strings(&mut dict);
    prompt_copy_strings(&mut dict);

    dict.set("login.station_help", "This Station directs you to its account sign-in service. You can enter a self-hosted Station address.");
    dict.set("settings.theme.effective", "Currently using: {theme}");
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
    dict.set("sidecar.action.attach_strand", "Attach thread");
    dict.set("sidecar.action.attached", "Thread attached");
    dict.set("sidecar.action.attach_failed", "Could not attach thread");
    dict.set("sidecar.action.solo_begin", "Switch to solo");
    dict.set(
        "sidecar.action.solo_pending",
        "Solo started (awaiting rekey)",
    );
    dict.set("sidecar.action.solo_failed", "Could not switch to solo");
    dict.set("sidecar.action.pin", "Pin");
    dict.set("sidecar.action.unpin", "Unpin");
    dict.set("agents.content_capabilities", "Content capabilities");
    dict.set("agents.runtime_services", "Runtime services");
    dict.set("agents.enabled", "Agent enabled");
    dict.set("agents.setup_incomplete", "Setup incomplete");
    dict.set("agents.expired", "Expired");
    dict.set(
        "agents.pairing_expired_help",
        "Pair again to get a new code and QR link.",
    );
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

/// English strings for the contacts surfaces (contact-request panel, contact
/// rows, contacts list), the invite-receive policy settings card, and the
/// realm-admin "invite from contacts" block. zh follows in
/// [`add_contacts_keys_zh`].
fn add_contacts_keys(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "contacts.dm.rejoin_pending",
        "Rejoining the direct chat was accepted. Waiting for the encrypted session to be ready.",
    );
    dict.set(
        "contacts.dm.rejoin_failed",
        "Could not rejoin the direct chat: {error}",
    );
    dict.set(
        "contacts.dm.locally_blocked",
        "This direct chat is blocked on this device: {blockers}",
    );
    dict.set(
        "contacts.dm.create_failed",
        "Could not create the direct chat: {error}",
    );
    dict.set(
        "contacts.lineage_unavailable",
        "This action is unavailable until the contact relationship can be verified.",
    );
    // ── ContactsPanel ─────────────────────────────────────────────────
    dict.set("contacts.title", "Contacts");
    dict.set("contacts.add_button", "Add contact");
    dict.set("contacts.load_error", "Couldn't load contacts: {error}");
    dict.set("contacts.retry", "Retry");
    dict.set("contacts.loading", "Loading contacts…");
    dict.set("contacts.first_title", "Build your contact list");
    dict.set(
        "contacts.first_hint",
        "Add someone to view their profile and start a conversation.",
    );
    dict.set(
        "kanban.ui.first_list_hint",
        "Add your first list to organize cards on this board.",
    );
    dict.set("contacts.empty_title", "No contacts yet");
    dict.set("contacts.empty_add", "Add a contact");

    dict.set("settings.section.contacts", "Contact permissions");
    dict.set(
        "contacts.settings.empty",
        "After a contact request is accepted, you can adjust their permissions here.",
    );
    // ── ContactNewPanel ───────────────────────────────────────────────
    dict.set("contacts.new.title", "Add contact");
    dict.set("contacts.new.subtitle", "Needs their approval");
    dict.set(
        "contacts.new.intro",
        "Enter the other person's invite link or complete account selector to send a friend request. All contact permissions are allowed by default. You can change them later in Settings.",
    );
    dict.set(
        "contacts.new.target_label",
        "Their invite link or complete account selector",
    );
    dict.set(
        "contacts.new.target_placeholder",
        "Paste an invite link or complete account selector",
    );
    dict.set("contacts.new.message_label", "Note (optional)");
    dict.set("contacts.new.message_placeholder", "Say hello…");
    dict.set("contacts.new.sending", "Sending request…");
    dict.set(
        "contacts.new.sent",
        "Request sent — waiting for them to accept.",
    );
    dict.set("contacts.new.send_failed", "Failed to send: {error}");
    dict.set("contacts.new.submit", "Send request");
    dict.set("contacts.new.submit_busy", "Sending…");

    // ── scope_label ───────────────────────────────────────────────────
    dict.set(
        "contacts.scope.direct_message",
        "Direct messages (can DM me)",
    );
    dict.set("contacts.scope.invite", "Can invite me to groups");
    dict.set("contacts.scope.voice_call", "Voice calls");
    dict.set("contacts.scope.video_call", "Video calls");
    dict.set("contacts.scope.presence", "Presence");
    dict.set("contacts.shared_scopes", "Shared permissions: ");
    dict.set(
        "contacts.scope_update.label",
        "Permissions you grant this contact",
    );
    dict.set("contacts.scope_update.save", "Save permissions");
    dict.set("contacts.scope_update.saving", "Saving permissions…");
    dict.set(
        "contacts.scope_update.empty_hint",
        "Saving an empty set suspends this contact without removing it.",
    );

    // ── ContactRow ────────────────────────────────────────────────────
    dict.set("contacts.state.pending_incoming", "Waiting on you");
    dict.set("contacts.state.pending_outgoing", "Waiting for them");
    dict.set("contacts.compare.instructions", "Use an independent trusted channel or meet in person. Check both accounts, Stations, devices, public keys, authorization events and challenges. Ask your contact to share their device details, paste them here and start within five minutes.");
    dict.set(
        "contacts.compare.exchange",
        "Comparison data (copy out, then paste the reply)",
    );
    dict.set("contacts.compare.device", "Show my device");
    dict.set("contacts.compare.start", "Start comparison");
    dict.set(
        "contacts.compare.confirm",
        "I checked independently. Continue",
    );
    dict.set("contacts.compare.share_device", "Share these public device details. Check both identities, then paste the request and continue.");
    dict.set("contacts.compare.share_request", "Share this request. Check that the request is unchanged and independently compare both challenges before pasting the reply.");
    dict.set("contacts.compare.share_core", "Share this comparison. Independently check every field and both challenges, then paste the reader signature and continue.");
    dict.set(
        "contacts.compare.share_signature",
        "Send the signature exactly as shown. Paste the countersigned record and continue.",
    );
    dict.set("contacts.compare.return_proof", "Saved on this device. Return this countersigned record to the reader. It does not verify any specific message.");
    dict.set("contacts.compare.recorded", "Saved on this device. Earlier messages stay unmarked and device permissions are unchanged.");
    dict.set("contacts.compare.revision", "Check this text revision");
    dict.set(
        "contacts.compare.revision_checked",
        "This revision was signed by the device you independently compared.",
    );
    dict.set(
        "contacts.compare.revision_review",
        "Check the device again before relying on this revision.",
    );
    dict.set(
        "contacts.compare.retry",
        "Comparison incomplete. Check the contact and both devices, then start a fresh exchange.",
    );
    dict.set("contacts.state.accepted", "Contact");
    dict.set("contacts.state.rejected", "Declined");
    dict.set("contacts.state.tombstoned", "Removed");
    dict.set("contacts.action.accept", "Accept");
    dict.set("contacts.action.reject", "Decline");
    dict.set("contacts.action.withdraw", "Withdraw");
    dict.set("contacts.action.message", "Message");
    dict.set("contacts.action.call_voice", "Voice call");
    dict.set("contacts.action.call_video", "Video call");
    dict.set("contacts.action.block", "Block");
    dict.set("contacts.action.accepting", "Accepting…");
    dict.set("contacts.action.rejecting", "Declining…");
    dict.set("contacts.action.withdrawing", "Withdrawing…");
    dict.set("contacts.action.blocking", "Blocking…");
    dict.set("contacts.petname.placeholder", "Petname (private)");
    dict.set("contacts.petname.save", "Save petname");
    dict.set("contacts.petname.saved", "Petname saved");
    dict.set("contacts.remark.saving", "Saving…");
    dict.set("contacts.petname.cleared", "Petname cleared");
    dict.set("contacts.petname.badge", "Petname");
    dict.set("contacts.petname.invalid", "Invalid petname: {error}");
    dict.set(
        "contacts.petname.invalid_principal",
        "Invalid Contact principal",
    );
    dict.set(
        "contacts.petname.confusable_warning",
        "Possible Contact impersonation",
    );
    dict.set(
        "contacts.confirmed_name.changed_title",
        "This Contact's global display name changed",
    );
    dict.set(
        "contacts.confirmed_name.changed_body",
        "You last confirmed “{confirmed}”; it is now “{current}”. Check before confirming the new name.",
    );
    dict.set(
        "contacts.confirmed_name.confirm",
        "Confirm the new display name",
    );
    dict.set(
        "contacts.confirmed_name.confirm_identity",
        "Confirm this is {current}",
    );
    dict.set(
        "contacts.confirmed_name.confirmed",
        "Confirmed display name updated",
    );
    dict.set("contacts.dm.opening", "Opening direct chat…");
    dict.set(
        "contacts.dm.awaiting_founder",
        "Waiting for the other person to set up this chat. It will open automatically.",
    );
    dict.set("contacts.dm.creating", "Setting up the encrypted chat…");
    dict.set(
        "contacts.dm.not_ready",
        "Direct chat isn't ready yet, try again shortly.",
    );
    dict.set(
        "contacts.dm.open_failed",
        "Couldn't open direct chat: {error}",
    );
    dict.set("contacts.block.confirm_title", "Block this contact?");
    dict.set(
        "contacts.block.confirm_body",
        "Blocking removes this contact and stops them from sending you requests or invites again.",
    );
    dict.set("contacts.block.confirm_button", "Confirm block");
    dict.set("contacts.block.cancel", "Cancel");
    dict.set("contacts.action_failed", "Action failed: {error}");

    // ── InvitePolicySettingsCard ──────────────────────────────────────
    dict.set(
        "settings.capabilities.row_changed",
        "The grant changed. Reload and confirm relinquishing it again.",
    );
    dict.set("settings.capabilities.title", "Capabilities");
    dict.set("settings.capabilities.empty_title", "No capabilities");
    dict.set("settings.capabilities.empty_hint", "No grants found for this actor. Either the projection is still warming up, or no grants have been issued yet.");
    dict.set("settings.capabilities.detail", "Detail");
    dict.set("settings.capabilities.relinquish", "Relinquish");
    dict.set(
        "settings.capabilities.relinquish_title",
        "Relinquish capability",
    );
    dict.set(
        "settings.capabilities.close_relinquish",
        "Close relinquish confirmation",
    );
    dict.set(
        "settings.capabilities.reason",
        "Reason (optional, audit trail)",
    );
    dict.set(
        "settings.capabilities.reason_placeholder",
        "no longer needed",
    );
    dict.set("settings.capabilities.confirm", "Relinquish grant");
    dict.set("settings.capabilities.audit", "Authority audit");
    dict.set(
        "settings.capabilities.close_detail",
        "Close capability detail",
    );
    dict.set(
        "settings.capabilities.authority_empty",
        "Issuer authority is not available in this projection.",
    );
    dict.set("settings.capabilities.impact", "This permanently gives up the grant for yourself via `ak.capability.relinquish`. It is subject-only: no revoke authority is required or attached, and nobody else can use this path on your behalf. The issuer can re-grant later if needed.");
    dict.set("settings.capabilities.expires", "expires {time}");
    dict.set(
        "settings.capabilities.issued",
        "issued by {issuer} → {subject}",
    );
    dict.set("settings.capabilities.scope", "scope {scope}");
    dict.set(
        "settings.capabilities.authority_agent",
        "owned Agent controller {account}",
    );
    dict.set("settings.capabilities.authority_grant", "grant {grant}");
    dict.set(
        "settings.capabilities.authority_root",
        "realm root {realm} generation {generation}",
    );
    dict.set(
        "settings.capabilities.loaded",
        "Loaded {count} capabilities",
    );
    dict.set(
        "settings.capabilities.no_account",
        "Failed to load capabilities: no authenticated account",
    );
    dict.set(
        "settings.capabilities.load_failed",
        "Failed to load capabilities: {error}",
    );
    dict.set(
        "settings.capabilities.disconnected",
        "relinquish failed: account is not connected",
    );
    dict.set(
        "settings.capabilities.invalid_realm",
        "relinquish build failed: invalid realm id: {error}",
    );
    dict.set(
        "settings.capabilities.build_failed",
        "relinquish build failed: {error}",
    );
    dict.set("settings.capabilities.submitted", "relinquish submitted for {grant}: event_id={event} — the grant is void once the control move seals");
    dict.set(
        "settings.capabilities.failed",
        "relinquish failed: {error}{hint}",
    );
    dict.set("settings.capabilities.hint_subject", "the server rejected this because the signer is not the grant's subject — only the subject may relinquish a grant; ask the issuer (or Realm owner) to revoke it instead");
    dict.set("settings.capabilities.hint_pending", "the grant is not yet resolved in the server projection — the relinquish stays pending until the grant row lands; retry after sync if it does not settle");
    dict.set("consent.never_written", "No previous decision for this peer. Saving an empty set explicitly closes all permissions.");
    dict.set("consent.existing", "An existing decision will be replaced. The current permissions stay in effect until your change is accepted.");
    dict.set("consent.edit_intro", "Edit one peer's complete permissions. Read the current value, review the change, then confirm.");
    dict.set("consent.closed", "All permissions closed");
    dict.set("consent.edit_select", "Select peer");
    dict.set("consent.grantee_station_label", "Peer Station identity");
    dict.set("consent.read_complete", "Read complete permissions");
    dict.set("consent.edit_preserve", "Expired, future and constrained permissions remain visible. Unchanged entries are preserved. Read again if the confirmation expires.");
    dict.set(
        "consent.complete_permissions",
        "Complete permissions and conditions",
    );
    dict.set("consent.preview", "Review changes");
    dict.set("consent.before", "Current permissions");
    dict.set("consent.after", "Replacement permissions");
    dict.set("consent.confirm_replace", "Confirm replacement");
    dict.set("consent.replace_success", "Permissions replaced");
    dict.set("consent.recover_original", "Recover original pending write");
    dict.set(
        "consent.recovery_complete",
        "Recovery checked. Read the current permissions again before editing.",
    );
    dict.set("consent.title", "Consent");
    dict.set("consent.grant", "Grant consent");
    dict.set("consent.request", "Request consent");
    dict.set("consent.empty", "No consent decisions yet");
    dict.set(
        "consent.empty_hint",
        "Grant consent directly, or ask someone for consent.",
    );
    dict.set("consent.scope", "Scope");
    dict.set("consent.scope.invite", "Group invites");
    dict.set("consent.scope.voice_call", "Voice calls");
    dict.set("consent.scope.video_call", "Video calls");
    dict.set("consent.scope.presence", "Presence");
    dict.set("consent.scope.unknown", "Unknown scope");
    dict.set(
        "consent.grantee",
        "Peer Actor JSON or Account principal DID",
    );
    dict.set("consent.ttl", "Valid for (e.g. 30d)");
    dict.set("consent.grant_submit", "Grant");
    dict.set("consent.holder", "Holder DID");
    dict.set("consent.request_submit", "Send request");
    dict.set("consent.granted", "Granted");
    dict.set("consent.revoked", "Revoked");
    dict.set("consent.expired", "Expired");
    dict.set("consent.revoke", "Revoke");
    dict.set("consent.peer_service", "service {service}");
    dict.set("consent.intro", "Decide who may invite, call, or observe your presence. Consent is a private decision — it does not grant any group membership.");
    dict.set("consent.load_failed", "Couldn't load consent: {error}");
    dict.set("consent.expires", "Expires: {time}");
    dict.set("consent.account_example", "Account DID");
    dict.set("consent.station_example", "Station DID");
    dict.set("consent.ttl_example", "30d");
    dict.set("consent.station_core_example", "Station identity");
    dict.set("consent.grant_busy", "granting…");
    dict.set("consent.grant_success", "consent granted");
    dict.set("consent.grant_failed", "grant failed: {error}");
    dict.set("consent.request_busy", "requesting…");
    dict.set(
        "consent.request_success",
        "consent request accepted for processing",
    );
    dict.set("consent.request_failed", "request failed: {error}");
    dict.set("consent.revoke_busy", "revoking…");
    dict.set("consent.revoke_success", "consent revoked");
    dict.set("consent.revoke_failed", "revoke failed: {error}");
    dict.set("invite_policy.no_account", "No active account");
    dict.set(
        "invite_policy.allowed_domains_example",
        "example.com, team.example",
    );
    dict.set("invite_policy.blocked_domains_example", "spam.example");
    dict.set("invite_policy.constraints.permitted", "permitted: {values}");
    dict.set("invite_policy.constraints.forbidden", "forbidden: {values}");
    dict.set(
        "invite_policy.constraints.handle_cap",
        "handle cap: {values}",
    );
    dict.set(
        "invite_policy.constraints.explicit_cap",
        "explicit cap: {values}",
    );
    dict.set(
        "invite_policy.constraints.domains",
        "handle domains: {values}",
    );
    dict.set(
        "invite_policy.constraints.directories",
        "directory services: {values}",
    );
    dict.set("invite_policy.title", "Who can invite me");
    dict.set("invite_policy.loading", "Loading…");
    dict.set(
        "invite_policy.intro",
        "Choose which sources can invite you to groups. Invites outside the allowed range are dropped or held for review per the rules below.",
    );
    dict.set(
        "invite_policy.load_failed",
        "Couldn't read your current policy from the server (using defaults): {error}",
    );
    dict.set("invite_policy.kinds_title", "Allowed invite sources");
    dict.set(
        "invite_policy.kind.consent_grant",
        "Peers with my invite permission",
    );
    dict.set("invite_policy.kind.locator_ref", "Invite links");
    dict.set("invite_policy.kind.shared_realm", "Members of my groups");
    dict.set(
        "invite_policy.kind.handle_claim",
        "People who know my handle",
    );
    dict.set("invite_policy.kind.same_station", "Users on my server");
    dict.set(
        "invite_policy.kind.explicit_address",
        "Anyone who knows my address",
    );
    dict.set(
        "invite_policy.explicit_label",
        "How to handle \"anyone who knows my address\"",
    );
    dict.set(
        "invite_policy.handle_label",
        "How to handle invites by handle",
    );
    dict.set(
        "invite_policy.handle_allowed_domains",
        "Allowed handle domains",
    );
    dict.set(
        "invite_policy.handle_blocked_domains",
        "Blocked handle domains",
    );
    dict.set(
        "invite_policy.handle_hint",
        "Publishing your handle makes you discoverable. Empty domain lists mean no extra user-level domain filter; the server may still enforce stricter caps.",
    );
    dict.set("invite_policy.explicit.drop", "Drop");
    dict.set("invite_policy.explicit.quarantine", "Hold for review");
    dict.set("invite_policy.explicit.notify", "Notify me");
    dict.set(
        "invite_policy.unknown_prefix",
        "Invites from unknown sources will be ",
    );
    dict.set("invite_policy.unknown_drop", "dropped");
    dict.set("invite_policy.unknown_quarantine", "held for review");
    dict.set("invite_policy.unknown_suffix", ".");
    dict.set(
        "invite_policy.disclosure_toggle",
        "Let approved contacts see the invite outcome",
    );
    dict.set(
        "invite_policy.discovery_disclosure_toggle",
        "Let discovery-trust sources see the invite outcome",
    );
    dict.set("invite_policy.disclosure_title", "Receipts");
    dict.set(
        "invite_policy.disclosure_hint",
        "Strangers (low-trust sources) never get a receipt, so you don't reveal whether you're online or accepted the invite.",
    );
    dict.set("invite_policy.server_caps_title", "Server minimums");
    dict.set("invite_policy.server_caps_empty", "No advertised caps.");
    dict.set("invite_policy.blocked_title", "Blocked inviters");
    dict.set("invite_policy.blocked_empty", "No blocked inviters.");
    dict.set("invite_policy.unblock", "Remove");
    dict.set(
        "invite_policy.unblocked_hint",
        "Removed from the block list — remember to save.",
    );
    dict.set("invite_policy.saving", "Saving…");
    dict.set("invite_policy.saved", "Saved.");
    dict.set("invite_policy.save_failed", "Save failed: {error}");
    dict.set("invite_policy.save", "Save");
    dict.set("invite_policy.save_busy", "Saving…");

    // ── realm-admin: invite from contacts ─────────────────────────────
    dict.set("realm_admin.invite_from_contacts", "Add from contacts");
    dict.set("realm_admin.invite_recommended", "Recommended");
    dict.set("realm_admin.invite_loading_contacts", "Loading contacts…");
    dict.set(
        "realm_admin.invite_contacts_failed",
        "Couldn't load contacts: {error}",
    );
    dict.set(
        "realm_admin.invite_unauthorized",
        "Hasn't authorized invites",
    );
    dict.set(
        "realm_admin.invite_none_eligible",
        "No contacts have authorized invitations.",
    );
    dict.set("realm_admin.invite_sending", "Inviting {total} contact(s)…");
    dict.set(
        "realm_admin.invite_sent",
        "Invited {ok} contact(s) (pending acceptance).",
    );
    dict.set(
        "realm_admin.invite_partial",
        "Invited {ok}/{total} contact(s); some failed: {error}",
    );
    dict.set("realm_admin.invite_selected", "Invite selected contacts");
    dict.set("realm_admin.invite_target_label", "Invitation address");
    dict.set(
        "realm_admin.invite_bad_server",
        "Invalid server address: {error}",
    );
}

/// R3 spec sync (b47ff6ec) — English toast / inline-error strings for
/// the new error codes. Sub-grouped into agent FSM, media binding,
/// handle wire-level enforce, and recovery proof.
fn add_r3_error_keys(dict: &mut BuiltinTranslationDict) {
    // Agent FSM + pairing.
    dict.set(
        "error.agent.pairing_request_expired",
        "Pairing request expired — start a fresh pairing flow and re-scan.",
    );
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

/// Setup surface: the `ak.realm.create` wizard, the `ak.space.create` form,
/// and the surface-map overview. Split out of [`english_translations`] only
/// to keep that function readable — the keys share the flat `setup.*`
/// namespace like every other dictionary section.
fn setup_strings(dict: &mut BuiltinTranslationDict) {
    // Realm wizard shell.
    dict.set("setup.new_realm", "New Realm");
    dict.set("setup.create_steps", "Create steps");
    dict.set("setup.step_progress", "{current} / {total}");
    dict.set("setup.state.draft", "Draft not created yet");
    dict.set("setup.state.bootstrap", "Bootstrap state");

    // Wizard steps.
    dict.set("setup.step.basics.label", "Basics");
    dict.set("setup.step.basics.subtitle", "name and intent");
    dict.set("setup.step.boundary.label", "Boundary");
    dict.set("setup.step.boundary.subtitle", "three policy axes");
    dict.set("setup.step.create.label", "Create");
    dict.set("setup.step.create.subtitle", "review and create");
    dict.set("setup.step.done.label", "Done");
    dict.set("setup.step.done.subtitle", "open created Realm");

    // Basics step.
    dict.set("setup.field.realm_title", "Realm title");
    dict.set(
        "setup.field.realm_title_placeholder",
        "Engineering, Research, Design system...",
    );
    dict.set("setup.field.summary", "Summary");
    dict.set(
        "setup.field.realm_summary_placeholder",
        "What this Realm is for.",
    );
    dict.set("setup.field.realm_alias", "Realm alias");
    dict.set("setup.field.realm_alias_placeholder", "engineering");

    // Boundary step.
    dict.set("setup.axis.discoverability", "Discoverability");
    dict.set(
        "setup.axis.discoverability.question",
        "Who can discover that this Realm exists?",
    );
    dict.set(
        "setup.axis.discoverability.unset",
        "Discovery posture is not set.",
    );
    dict.set("setup.axis.join_rule", "Join rule");
    dict.set(
        "setup.axis.join_rule.question",
        "How does a principal become a member?",
    );
    dict.set("setup.axis.join_rule.unset", "Join path is not set.");
    dict.set("setup.axis.history_access", "History access");
    dict.set(
        "setup.axis.history_access.question",
        "What history can new members read?",
    );
    dict.set(
        "setup.axis.history_access.unset",
        "History access is not set.",
    );
    dict.set("setup.axis.encryption", "Encryption");
    dict.set("setup.axis.mls_activation", "Initialize MLS after creation");
    dict.set(
        "setup.axis.mls_activation.question",
        "Should this device start MLS after the Realm is accepted?",
    );
    dict.set(
        "setup.axis.mls_activation.unset",
        "MLS start choice is not set.",
    );
    dict.set(
        "setup.axis.mls_activation.separate",
        "Realm creation stays plaintext until a separate MLS Genesis is accepted.",
    );
    dict.set("setup.axis.security_class", "Security class");
    dict.set(
        "setup.axis.security_class.question",
        "Posture for federation and audit defaults.",
    );
    dict.set(
        "setup.axis.security_class.unset",
        "Security class is not set.",
    );
    dict.set("setup.axis.federation_policy", "Federation policy");
    dict.set(
        "setup.axis.federation_policy.question",
        "How does this Realm interoperate with other deployments?",
    );
    dict.set(
        "setup.axis.federation_policy.unset",
        "Federation policy is not set.",
    );
    dict.set(
        "setup.axis.federation_policy.high_assurance",
        "High assurance allows only restricted, closed, or quarantine federation.",
    );
    dict.set("setup.axis.hash_profile", "Hash profile");
    dict.set(
        "setup.axis.hash_profile.question",
        "Digest algorithm for canonical hashing.",
    );
    dict.set("setup.axis.hash_profile.unset", "Hash profile is not set.");
    dict.set(
        "setup.boundary.advanced_summary",
        "Advanced (federation policy / hash profile)",
    );

    // Create blockers / progress.
    dict.set(
        "setup.blocker.already_created",
        "Realm created. Continue from the Done step.",
    );
    dict.set("setup.blocker.sign_in", "Sign in before creating a Realm.");
    dict.set(
        "setup.blocker.secure_store",
        "Device signing storage is still starting. Try again in a moment.",
    );
    dict.set(
        "setup.blocker.account_context_unavailable",
        "Active account context is unavailable.",
    );
    dict.set("setup.blocker.creating", "Creating Realm...");
    dict.set(
        "setup.error.session_expired",
        "Session expired. Refresh or sign in again before creating a Realm.",
    );

    // Bootstrap progress breadcrumbs, joined with " · " into the
    // "Bootstrap state" line after a successful create.
    dict.set(
        "setup.progress.accepted",
        "Realm {id} accepted; finishing setup",
    );
    dict.set("setup.progress.created", "Created {id}");
    dict.set(
        "setup.progress.canonical_policy",
        "canonical policy {discoverability} / {join_rule} / {history_access}",
    );
    dict.set(
        "setup.progress.plaintext_services",
        "Unencrypted services: {count}",
    );
    dict.set(
        "setup.progress.mls_ready_local",
        "MLS Genesis accepted; encryption active on this device",
    );
    dict.set(
        "setup.error.signer_not_ready",
        "Your signing key is not ready yet, so the Realm could not be created. Try again in a moment. Details: {error}",
    );
    dict.set("setup.error.create_failed", "create failed: {error}");
    dict.set(
        "setup.error.non_genesis_commit",
        "Realm founding returned a non-genesis StreamCommit {commit}",
    );
    dict.set("setup.error.created_then_failed", "created {id}; {error}");
    dict.set(
        "setup.error.mls_activation_failed",
        "Realm {id} was created, but MLS activation was not confirmed on this device. Do not send until it is verified: {error}",
    );
    dict.set(
        "setup.error.invalid_server_url",
        "invalid server URL: {error}",
    );
    dict.set(
        "setup.error.invalid_default_strand_id",
        "The server accepted an invalid default Strand identifier: {error}",
    );

    // Done step.
    dict.set("setup.done.created_realm", "Created Realm");
    dict.set(
        "setup.done.empty",
        "Create a Realm before opening the next context.",
    );

    // Recovery gate for the explicit post-create MLS start.
    dict.set(
        "setup.recovery_gate.aria",
        "Set up recovery before starting MLS for this Realm",
    );
    dict.set("setup.recovery_gate.title", "Set up recovery first");
    dict.set("setup.recovery_gate.badge", "MLS initialization");
    dict.set(
        "setup.recovery_gate.body",
        "MLS will be started only after the Realm is created. If you lose this device without a Recovery Key or backup, encrypted content may be unrecoverable. Configure recovery before requesting MLS Genesis.",
    );
    dict.set(
        "setup.recovery_gate.checking",
        "Checking your recovery setup. Please try again in a moment.",
    );

    // Actions.
    dict.set("setup.action.back", "Back");
    dict.set("setup.action.next_boundary", "Next: Boundary");
    dict.set("setup.action.next_create", "Next: Create");
    dict.set("setup.action.create_realm", "Create Realm");
    dict.set("setup.action.finishing", "Finishing setup...");
    dict.set("setup.progress.mls_quarantined", "Encrypted activation stopped because local recovery data is inconsistent. The original data is retained; automatic retry is disabled.");
    dict.set("setup.action.retry_mls", "Retry encryption setup");
    dict.set("setup.action.open_realm", "Open Realm");
    dict.set("setup.action.setup_recovery_key", "Set up Recovery Key");

    setup_option_strings(dict);
    setup_policy_hint_strings(dict);
    setup_space_strings(dict);
    setup_overview_strings(dict);
}

/// Labels + hints for the create-form option tables in
/// `views::setup::data`. Key shape is `setup.opt.<axis>.<value>[.hint]`.
fn setup_option_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.opt.discoverability.public", "Public");
    dict.set(
        "setup.opt.discoverability.public.hint",
        "Findable in Search. Existence and join surface can be broadly disclosed.",
    );
    dict.set("setup.opt.discoverability.listed", "Listed");
    dict.set(
        "setup.opt.discoverability.listed.hint",
        "Visible in Search, but still separate from how people join or what history they see.",
    );
    dict.set("setup.opt.discoverability.restricted", "Restricted");
    dict.set(
        "setup.opt.discoverability.restricted.hint",
        "Directory presence is limited to principals that already satisfy server-side policy.",
    );
    dict.set("setup.opt.discoverability.unlisted", "Unlisted");
    dict.set(
        "setup.opt.discoverability.unlisted.hint",
        "Not browseable in Search. Entry depends on a direct link or explicit reference.",
    );
    dict.set("setup.opt.discoverability.invite_only", "Invite only");
    dict.set(
        "setup.opt.discoverability.invite_only.hint",
        "Existence is disclosed only to specifically invited principals.",
    );
    dict.set("setup.opt.discoverability.secret", "Secret");
    dict.set(
        "setup.opt.discoverability.secret.hint",
        "The Realm should not disclose that it exists to unauthorized viewers.",
    );

    dict.set("setup.opt.join_rule.public", "Public");
    dict.set(
        "setup.opt.join_rule.public.hint",
        "Anyone who can see the Realm can join without a separate approval step.",
    );
    dict.set("setup.opt.join_rule.invite", "Invite");
    dict.set(
        "setup.opt.join_rule.invite.hint",
        "Joining requires a member or admin to grant admission explicitly.",
    );
    dict.set("setup.opt.join_rule.knock", "Knock");
    dict.set(
        "setup.opt.join_rule.knock.hint",
        "Applicants can request entry and wait for review.",
    );
    dict.set("setup.opt.join_rule.restricted", "Restricted");
    dict.set(
        "setup.opt.join_rule.restricted.hint",
        "Joining depends on policy or claims, even if the Realm is discoverable.",
    );

    dict.set("setup.opt.history_access.since_join", "Since joining");
    dict.set(
        "setup.opt.history_access.since_join.hint",
        "A member can recover only history from the start of its current membership incarnation. This terminal value cannot be widened.",
    );
    dict.set(
        "setup.opt.history_access.all_history_for_current_members",
        "All history for current members",
    );
    dict.set(
        "setup.opt.history_access.all_history_for_current_members.hint",
        "Every current member can recover all retained Realm history. The policy may later tighten only to since_join.",
    );

    dict.set(
        "setup.opt.mls_activation.after_create",
        "Start MLS after creation",
    );
    dict.set(
        "setup.opt.mls_activation.after_create.hint",
        "Requires since-join history and recovery setup. Encryption starts only when Genesis is accepted.",
    );
    dict.set("setup.opt.mls_activation.not_now", "Not now");
    dict.set(
        "setup.opt.mls_activation.not_now.hint",
        "Create a plaintext Realm. A separate MLS Genesis can activate encryption later.",
    );

    dict.set("setup.opt.security_class.standard", "Standard");
    dict.set(
        "setup.opt.security_class.standard.hint",
        "Default posture. Federation policy can be open or restricted per Realm settings.",
    );
    dict.set("setup.opt.security_class.high_assurance", "High assurance");
    dict.set(
        "setup.opt.security_class.high_assurance.hint",
        "Tightened defaults: federation is forced to restricted/closed/quarantine, audit signals are recorded.",
    );

    dict.set("setup.opt.federation_policy.open", "Open");
    dict.set(
        "setup.opt.federation_policy.open.hint",
        "Any peer can interact. Not allowed when security_class=high_assurance.",
    );
    dict.set("setup.opt.federation_policy.restricted", "Restricted");
    dict.set(
        "setup.opt.federation_policy.restricted.hint",
        "Allow-list of peers (governance / org-vetted). Default for high_assurance.",
    );
    dict.set("setup.opt.federation_policy.closed", "Closed");
    dict.set(
        "setup.opt.federation_policy.closed.hint",
        "No federation at all. Use for fully internal Realms.",
    );
    dict.set("setup.opt.federation_policy.quarantine", "Quarantine");
    dict.set(
        "setup.opt.federation_policy.quarantine.hint",
        "Inbound is accepted but held for review. Outbound is blocked.",
    );

    dict.set("setup.opt.hash_profile.sha256", "SHA-256");
    dict.set(
        "setup.opt.hash_profile.sha256.hint",
        "Default. Interoperable everywhere.",
    );
    dict.set("setup.opt.hash_profile.sha512", "SHA-512");
    dict.set(
        "setup.opt.hash_profile.sha512.hint",
        "Wider digest. Choose only if your deployment policy requires it.",
    );
    dict.set("setup.opt.hash_profile.sha3_256", "SHA3-256");
    dict.set(
        "setup.opt.hash_profile.sha3_256.hint",
        "Keccak family. Use for FIPS-compatible deployments that mandate SHA-3.",
    );
    dict.set("setup.opt.hash_profile.blake3", "BLAKE3");
    dict.set(
        "setup.opt.hash_profile.blake3.hint",
        "Faster on modern CPUs. Use only when all peers support BLAKE3.",
    );

    dict.set("setup.opt.space_kind.space", "Space (generic)");
    dict.set("setup.opt.space_kind.space.hint", "");
    dict.set("setup.opt.space_kind.project", "Project");
    dict.set(
        "setup.opt.space_kind.project.hint",
        "Top-level scope for a piece of work; usually contains boards / lists.",
    );
    dict.set("setup.opt.space_kind.folder", "Folder");
    dict.set(
        "setup.opt.space_kind.folder.hint",
        "Pure navigation container. Holds child Spaces / Strands but isn't a workflow.",
    );
    dict.set("setup.opt.space_kind.board", "Board");
    dict.set(
        "setup.opt.space_kind.board.hint",
        "Kanban / pipeline view. Cells track strand placement (causal register).",
    );
    dict.set("setup.opt.space_kind.list", "List");
    dict.set(
        "setup.opt.space_kind.list.hint",
        "Ordered list view. Useful for backlog / triage / queue surfaces.",
    );
}

/// Cross-axis policy warnings emitted by `views::setup::helpers`.
fn setup_policy_hint_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.policy_hint.secret_conflict", "Combination invalid");
    dict.set(
        "setup.policy_hint.secret_conflict.body",
        "A secret Space cannot also advertise public admission or world-readable history.",
    );
    dict.set(
        "setup.policy_hint.invite_public",
        "Combination is contradictory",
    );
    dict.set(
        "setup.policy_hint.invite_public.body",
        "Invite-only discovery paired with public join usually means the discovery model is underspecified.",
    );
    dict.set(
        "setup.mls_activation.requires_registered_history",
        "Choose a valid history access policy before starting MLS encryption.",
    );
}

/// `ak.space.create` form + Space lifecycle actions.
fn setup_space_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.space.new_space", "New Space");
    dict.set("setup.space.parent.root", "(root — no parent)");
    dict.set("setup.space.not_created", "not created yet");
    dict.set(
        "setup.space.wire_shape.body",
        "ak.space.create event + optional parent_space_id. Lifecycle actions below dispatch ak.space.archive / restore / tombstone.",
    );
    dict.set(
        "setup.space.lifecycle.hint",
        "archive / restore / tombstone",
    );
    dict.set(
        "setup.space.error.create_failed",
        "create_space failed: {error}",
    );
    dict.set(
        "setup.space.error.archive_failed",
        "archive failed: {error}",
    );
    dict.set(
        "setup.space.error.restore_failed",
        "restore failed: {error}",
    );
    dict.set(
        "setup.space.error.tombstone_failed",
        "tombstone failed: {error}",
    );
    dict.set(
        "setup.space.error.invalid_base_url",
        "invalid base URL: {error}",
    );
    dict.set("setup.space.field.title", "Space title");
    dict.set(
        "setup.space.field.title_placeholder",
        "Backlog, Roadmap, Onboarding...",
    );
    dict.set("setup.space.field.kind", "Kind");
    dict.set(
        "setup.space.field.summary_placeholder",
        "Optional description.",
    );
    dict.set("setup.space.field.parent", "Parent Space (optional)");
    dict.set(
        "setup.space.parent.no_realm",
        "Choose New Space from a Realm or Space row in the sidebar to set the home Realm.",
    );
    dict.set(
        "setup.space.parent.no_siblings",
        "No sibling Spaces in this Realm yet — leave at root.",
    );
    dict.set("setup.space.action.create", "Create Space");
    dict.set("setup.space.outcome", "Outcome");
    dict.set("setup.space.outcome.hint", "Space create");
    dict.set("setup.space.created", "Created Space");
    dict.set("setup.space.status", "Status");
    dict.set("setup.space.wire_shape", "Wire shape");
    dict.set("setup.space.lifecycle", "Lifecycle actions");
    dict.set(
        "setup.space.lifecycle.empty",
        "Create a Space above to enable lifecycle actions on it.",
    );
    dict.set("setup.space.action.archive", "Archive");
    dict.set(
        "setup.space.action.archive.title",
        "Set state to archived; server doesn't cascade.",
    );
    dict.set("setup.space.action.restore", "Restore");
    dict.set(
        "setup.space.action.restore.title",
        "Move archived → active; only valid from archived.",
    );
    dict.set("setup.space.action.tombstone", "Tombstone");
    dict.set(
        "setup.space.action.tombstone.title",
        "Irreversible. Server rejects if live child Spaces / placement Strands exist.",
    );
    dict.set(
        "setup.space.tombstone_warning",
        "Tombstone is irreversible — server rejects with space_has_live_dependents if any child Space or placement Strand is still live (spec §3.4).",
    );
    dict.set(
        "setup.space.state.submitting_create",
        "Submitting ak.space.create...",
    );
    dict.set(
        "setup.space.state.submitting_archive",
        "Submitting ak.space.archive...",
    );
    dict.set(
        "setup.space.state.submitting_restore",
        "Submitting ak.space.restore...",
    );
    dict.set(
        "setup.space.state.submitting_tombstone",
        "Submitting ak.space.tombstone...",
    );
    dict.set(
        "setup.space.state.created",
        "Created Space {id} (kind={kind}) inside {realm}{parent}",
    );
    dict.set("setup.space.state.archived", "Archived {id}");
    dict.set("setup.space.state.restored", "Restored {id}");
    dict.set(
        "setup.space.state.tombstoned",
        "Tombstoned {id} (irreversible)",
    );
}

/// Setup surface map (the overview section).
fn setup_overview_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.overview.surfaces", "Setup Surfaces");
    dict.set("setup.overview.surfaces.hint", "single-purpose entrypoints");
    dict.set("setup.overview.realm.hint", "security-boundary bootstrap");
    dict.set("setup.overview.realm.open", "Open New Realm");
    dict.set(
        "setup.overview.space.hint",
        "navigation container inside a Realm",
    );
    dict.set(
        "setup.overview.space.body",
        "Hover a Realm or Space in the left sidebar and click the inline + — that's the canonical entry, because it pre-fills the parent context for you. The link below opens the form blank (you'll have to pick a Realm manually).",
    );
    dict.set("setup.overview.space.open", "Open blank form");
    dict.set("setup.overview.onboarding", "Onboarding");
    dict.set("setup.overview.onboarding.hint", "identity bootstrap");
    dict.set("setup.overview.onboarding.open", "Open Onboarding");
    dict.set("setup.overview.search", "Search");
    dict.set("setup.overview.search.hint", "actors / handles / Realms");
    dict.set("setup.overview.search.open", "Open Search");
    dict.set("setup.overview.board", "Board");
    dict.set("setup.overview.board.hint", "after bootstrap");
    dict.set("setup.overview.board.open_current", "Open Current Realm");
    dict.set("setup.overview.board.open", "Open Board");
    dict.set("setup.overview.moved", "What Moved");
    dict.set("setup.overview.moved.hint", "IA cleanup");
    dict.set(
        "setup.overview.badge.onboarding",
        "Onboarding = identity bootstrap",
    );
    dict.set(
        "setup.overview.badge.search",
        "Search = discovery and people",
    );
    dict.set(
        "setup.overview.badge.realm",
        "New Realm = security-boundary bootstrap",
    );
    dict.set(
        "setup.overview.badge.settings",
        "Settings = recovery and operations",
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

/// Plain-language copy for the inline prompts, banners, and manage
/// pages migrated off hardcoded literals. Keep both locales in this
/// same list shape: every key gets an en value here and a zh value in
/// `zh.rs`'s `prompt_copy_strings`, and the parity test enforces it.
fn prompt_copy_strings(dict: &mut BuiltinTranslationDict) {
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
    dict.set(
        "agent_runtime.aria_label",
        "An agent runtime is requesting access to your account",
    );
    dict.set("agent_runtime.title", "Connect agent");
    dict.set("agent_runtime.subtitle", "Agent pairing");
    dict.set(
        "agent_runtime.body",
        "Confirm the eight-digit code matches the agent app, then approve this connection.",
    );
    dict.set(
        "agent_runtime.replacement_warning",
        "This replaces the runtime key of an active or paused agent.",
    );
    dict.set("agent_runtime.slug", "Slug: {slug}");
    dict.set(
        "agent_runtime.compare_code",
        "Compare this code before approving",
    );
    dict.set("agent_runtime.permissions", "Requested permissions");
    dict.set("agent_runtime.scope_ceiling", "Access is limited to conversations and content you separately authorize. Any resource restrictions are listed in details.");
    dict.set(
        "agent_runtime.until_revoked",
        "This connection stays authorized until you revoke it.",
    );
    dict.set("agent_runtime.technical_details", "Technical details");
    dict.set("agent_runtime.error_details", "Error details");
    dict.set("agent_runtime.agent_id", "Agent identity");
    dict.set("agent_runtime.station", "Server identity");
    dict.set("agent_runtime.verification_method", "Key identifier");
    dict.set("agent_runtime.requested_scope", "Complete permission scope");
    dict.set(
        "agent_runtime.replaced_authorizations",
        "Replaced connections",
    );
    dict.set("agent_runtime.permission_read", "Read authorized content");
    dict.set(
        "agent_runtime.permission_metadata",
        "Read authorized object metadata",
    );
    dict.set(
        "agent_runtime.permission_post",
        "Send messages in authorized conversations",
    );
    dict.set("agent_runtime.permission_react", "React to messages");
    dict.set(
        "agent_runtime.permission_draft",
        "Propose drafts and actions for your approval",
    );
    dict.set(
        "agent_runtime.permission_organize",
        "Organize conversations and relationships",
    );
    dict.set(
        "agent_runtime.permission_discover_realms",
        "See which Realms this Agent has joined",
    );
    dict.set(
        "agent_runtime.permission_sync",
        "Receive updates and catch up after reconnecting",
    );
    dict.set(
        "agent_runtime.permission_submit",
        "Submit authorized events",
    );
    dict.set(
        "agent_runtime.permission_encrypted",
        "Exchange encrypted messages and manage messaging keys",
    );
    dict.set(
        "agent_runtime.permission_presence",
        "Send live activity signals",
    );
    dict.set(
        "agent_runtime.permission_resources",
        "Fetch resources attached to authorized content",
    );
    dict.set(
        "agent_runtime.permission_other",
        "Additional permission: {action}",
    );
    dict.set(
        "agent_runtime.error_network",
        "Couldn't reach the pairing service. Check the connection and retry.",
    );
    dict.set("agent_runtime.error_pending", "Approval was submitted and activation is still pending. Wait for the agent to connect before starting a new pairing.");
    dict.set("agent_runtime.error_failed", "Couldn't complete pairing. Open error details for the service's response before starting a new pairing.");
    dict.set(
        "agent_runtime.permission_review",
        "Actions on your behalf require your approval",
    );
    dict.set("agent_runtime.runtime_key", "Runtime key");
    dict.set("agent_runtime.pairing_expires", "Code expires at {time}");
    dict.set(
        "agent_runtime.rejecting",
        "Rejecting request and rotating the pairing code…",
    );
    dict.set(
        "agent_runtime.rejected",
        "Request rejected and pairing code rotated.",
    );
    dict.set(
        "agent_runtime.err_rotate_failed",
        "Couldn't rotate the pairing code. {error}",
    );
    dict.set("agent_runtime.reject_rotate", "Reject and rotate code");
    dict.set("agent_runtime.dismiss", "Dismiss");
    dict.set("agent_runtime.err_no_account", "Sign in before approving.");
    dict.set(
        "agent_runtime.err_invalid_request",
        "The runtime key request is invalid. {error}",
    );
    dict.set("agent_runtime.approving", "Approving agent runtime…");
    dict.set(
        "agent_runtime.approved_current",
        "Runtime key approved ({id}).",
    );
    dict.set(
        "agent_runtime.err_approval_failed",
        "Couldn't approve the runtime key. {error}",
    );
    dict.set("agent_runtime.approving_button", "Approving…");
    dict.set("agent_runtime.approve", "Approve");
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
