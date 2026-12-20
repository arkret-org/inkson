use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("realm.content_actions", "Actions for {title}");
    dict.set("realm.move_up_personal", "Move up in my list");
    dict.set("realm.move_down_personal", "Move down in my list");
    dict.set("realm.navigation.switch_content", "Switch board or chat");
    dict.set("realm.navigation.choose_content", "Choose a board or chat");
    dict.set("realm.navigation.previous_page", "Previous page");
    dict.set("realm.navigation.next_page", "Next page");
    dict.set(
        "realm.navigation_order_pending",
        "Order saved on this device. Reopen navigation to retry syncing to your account Station.",
    );
    dict.set("realm.navigation_order_reset", "Use Realm default");
    dict.set("realm.navigation_order_personal", "My order");
    dict.set("realm.navigation_order_default", "Realm default order");
    dict.set("realm.pin", "Pin Realm");
    dict.set("realm.unpin", "Unpin Realm");
    dict.set("realm.pinned", "Pinned Realm");
    dict.set("realm.unpinned", "Unpinned Realm");
    dict.set("realm.pin_failed", "Realm pin account-data save failed");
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
}
