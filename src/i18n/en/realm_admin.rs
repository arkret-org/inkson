use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("realm_admin.members", "Members");
    dict.set("realm_admin.access", "Access");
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
    dict.set("realm_admin.roster.agent_paused", "Paused");
    dict.set("realm_admin.roster.agent_deactivated", "Deactivated");
    dict.set("realm_admin.roster.in_realm", "in Realm");
}
