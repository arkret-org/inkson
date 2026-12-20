use super::BuiltinTranslationDict;

pub(super) fn setup_strings(dict: &mut BuiltinTranslationDict) {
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
