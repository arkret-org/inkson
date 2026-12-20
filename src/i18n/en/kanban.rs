use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("kanban.board_header", "Board");
    dict.set("kanban.add_card", "Add Card");
    dict.set("kanban.add_list", "Add List");
    dict.set("kanban.save_card", "Save");
    dict.set("kanban.cancel_card", "Cancel");
    dict.set("kanban.rename_list_hint", "Double-click to rename");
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
    dict.set("kanban.board_actions", "Board actions");
    dict.set("kanban.archive.menu", "Archive");
    dict.set("kanban.cleared_cards", "Removed from this board");
    dict.set("kanban.place_here", "Place here");
    dict.set("kanban.archive.open", "Archived items");
    dict.set(
        "kanban.archive.empty",
        "No archived cards or lists in this board.",
    );
    dict.set("kanban.ui.no_boards", "No boards yet");
}
