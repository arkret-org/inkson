use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("realm.review.ghost", "外部映射标识");
    dict.set("realm.content_actions", "「{title}」的操作");
    dict.set("realm.move_up_personal", "在我的列表中上移");
    dict.set("realm.move_down_personal", "在我的列表中下移");
    dict.set("realm.start.title", "开始使用这个 Realm");
    dict.set("realm.start.chat", "创建聊天");
    dict.set("realm.start.chat_hint", "围绕一个话题或项目展开交流。");
    dict.set("realm.start.board", "创建看板");
    dict.set("realm.start.board_hint", "用列表整理任务，跟踪工作进度。");
    dict.set("realm.start.invite", "邀请成员");
    dict.set(
        "realm.start.invite_hint",
        "邀请其他人加入这个 Realm，一起协作。",
    );
    dict.set("realm.start.load_failed", "无法加载聊天和看板。");
    dict.set("realm.navigation.switch_content", "切换看板或聊天");
    dict.set("realm.navigation.choose_content", "选择看板或聊天");
    dict.set("realm.navigation.previous_page", "上一页");
    dict.set("realm.navigation.next_page", "下一页");
    dict.set(
        "realm.navigation_order_pending",
        "顺序已保存在当前设备，重新打开导航可重试同步到你的账号服务器。",
    );
    dict.set("realm.navigation_order_reset", "使用 Realm 默认顺序");
    dict.set("realm.navigation_order_personal", "我的顺序");
    dict.set("realm.navigation_order_default", "Realm 默认顺序");
    dict.set("realm.pin", "置顶 Realm");
    dict.set("realm.unpin", "取消置顶 Realm");
    dict.set("realm.pinned", "已置顶 Realm");
    dict.set("realm.unpinned", "已取消置顶 Realm");
    dict.set("realm.settings", "设置");
    dict.set("realm.security_encrypted_title", "已加密的 Realm");
    dict.set("realm.content_board_fallback", "看板");
    dict.set("realm.security_encrypted", "已加密");
    dict.set("realm.security_unencrypted", "未加密");
    dict.set("realm.security_unknown_short", "未知");
    dict.set("realm.security_plaintext_title", "未加密的 Realm");
    dict.set(
        "realm.security_unknown_title",
        "尚未验证此 Realm 的加密状态。",
    );
    dict.set("realm.pin_failed", "Realm 置顶 account-data 写入失败");
}
