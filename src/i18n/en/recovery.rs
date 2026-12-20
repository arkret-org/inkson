use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("recovery.recovery_key_section", "Recovery Key (24 words)");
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
}
