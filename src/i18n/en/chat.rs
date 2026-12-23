use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("chat.composer.retry_attachments", "Retry uploads");
    dict.set("chat.empty_discussions", "No discussion tracks available.");
    dict.set(
        "chat.empty_messages_hint",
        "Messages in this conversation will appear here.",
    );
    dict.set("chat.empty_messages", "No messages yet.");
    dict.set("chat.loading_messages", "Loading discussion...");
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
        "chat.scheduled_send.rejected",
        "A scheduled message was rejected. Check the conversation before sending again.",
    );
    dict.set(
        "chat.scheduled_send.unknown",
        "Send outcome unknown. Check message history before sending another copy.",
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
    dict.set("chat.roster_history.frozen", "Roster evidence is unconfirmed or conflicting. Sending and disputed content are paused until security repair is verified.");
    dict.set("chat.users_header", "Users");
    dict.set("chat.settings_header", "Settings");
    dict.set("chat.create_matching_card", "Create matching Card");
    dict.set("chat.move", "Move Chat");
    dict.set("chat.chats", "Chats");
    dict.set("chat.no_chats", "No chats yet");
    dict.set(
        "chat.personal_order",
        "Drag to arrange your sidebar chats. Only your account uses this order.",
    );
    dict.set("chat.new_chat", "New Chat");
    dict.set("chat.label.title", "Title");
    dict.set("chat.label.summary", "Summary");
    dict.set("chat.call.voice", "Start Realm voice call");
    dict.set("chat.call.video", "Start Realm video call");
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
    dict.set("chat.binding_context.details", "Show service binding");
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
    dict.set("chat.tabs.settings", "Settings");
    dict.set("chat.tabs.members", "Members");
    dict.set("chat.button.create", "Create");
    dict.set("chat.button.reply", "Reply");
    dict.set("chat.button.react", "React");
    dict.set("chat.reaction.review_self_remove", "Review my reaction");
    dict.set("chat.reaction.confirm_self_remove", "Remove my reaction");
    dict.set("chat.reaction.review_remove", "Review reaction removal");
    dict.set("chat.reaction.confirm_remove", "Remove this exact reaction");
    dict.set("chat.button.redact", "Redact");
    dict.set("chat.message.revised", "revised");
    dict.set("chat.message.write_status", "This message has been edited");
    dict.set("chat.message.private_sidecar.label", "Private Sidecar");
    dict.set(
        "chat.message.private_sidecar.tooltip",
        "Only you and the eligible Agents in this sidecar can see this message.",
    );
    dict.set(
        "chat.outbox.queued_offline",
        "Offline - queued, will send when you reconnect.",
    );
    dict.set(
        "chat.outbox.offline_banner",
        "You're offline. Messages are queued and will send on reconnect.",
    );
    dict.set("chat.outbox.flushing", "Sending queued messages...");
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
    dict.set("chat.empty.title", "No discussion track available");
    dict.set(
        "chat.empty.description",
        "This Space should expose a default Strand discussion track.",
    );
    dict.set("chat.empty.create_button", "Create Strand");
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
    dict.set("chat.sidecar.approve_and_send", "Approve encrypted recipients {audience} and send to {agents}");
    dict.set("chat.sidecar.approve_and_send_plaintext", "My Station can read this conversation. Approve recipients {audience} and send to {agents}");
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
}
