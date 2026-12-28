use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("realm.review.ghost", "External Ghost identity");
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
