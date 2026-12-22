use super::BuiltinTranslationDict;

pub(super) fn add_contacts_keys(dict: &mut BuiltinTranslationDict) {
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
    dict.set(
        "contacts.compare.ask",
        "Request replacement from compared device",
    );
    dict.set(
        "contacts.compare.introduce",
        "I approve introducing this new device",
    );
    dict.set(
        "contacts.compare.countersign",
        "I checked this request. Sign on the new device",
    );
    dict.set("contacts.compare.return", "Return countersigned proof");
    dict.set("contacts.compare.receive", "Check encrypted reply");
    dict.set(
        "contacts.compare.wait",
        "Keep this panel open. Check the reply after the old device returns it.",
    );
    dict.set("contacts.compare.scan", "On the new device, scan these details in person. Verify the contact and both devices before signing.");
    dict.set(
        "contacts.compare.scan_back",
        "Scan this reply on the old device and return the proof.",
    );
    dict.set("contacts.compare.sent", "Encrypted reply sent.");
    dict.set("contacts.compare.revision_confirmed", "The signing device for this revision was directly confirmed once. It cannot introduce devices.");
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
