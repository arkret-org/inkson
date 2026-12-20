use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("realm.review.title", "智能体管理审批");
    dict.set("realm.review.help", "先准备并签名待审批的变更，再请求审批。请求审批不会执行变更。管理员核对原候选后，使用恢复密钥批准，最后由原请求者提交同一份候选。等待审批期间不会改变成员、公开访问或加密状态。");
    dict.set("realm.review.principal", "智能体主体 ID");
    dict.set("realm.review.station", "智能体账号的 Station ID");
    dict.set("realm.review.operation", "申请的变更");
    dict.set("realm.review.join", "加入当前 Realm");
    dict.set("realm.review.publish", "公开当前 Realm 的智能体交互");
    dict.set("realm.review.request", "请求审批");
    dict.set("realm.review.request_json", "审批请求");
    dict.set("realm.review.load", "读取审批请求");
    dict.set("realm.review.retry", "重试原审批决定");
    dict.set("realm.review.recovery_key", "恢复密钥（仅用于本次签名）");
    dict.set("realm.review.root_generation", "身份控制根密钥代数");
    dict.set("realm.review.approve", "批准候选变更");
    dict.set("realm.review.reject", "拒绝候选变更");
    dict.set("realm.review.proposal", "已签名的候选变更");
    dict.set("realm.review.producer", "请求者／实际签署者");
    dict.set("realm.review.ghost", "外部映射标识");
    dict.set("realm.review.agent_account", "智能体账号");
    dict.set("realm.review.target_digest", "目标摘要");
    dict.set("realm.review.status_expiry", "状态／过期时间");
    dict.set("realm.review.share_request", "可分享的审批请求");
    dict.set("realm.review.confirm", "我已核对当前 Realm、签署者和智能体的完整账号，以及这份已签名候选。批准仅适用于这些冻结字节。");
    dict.set("realm.review.refresh", "刷新审批状态");
    dict.set("realm.review.cancel", "撤销审批请求");
    dict.set("realm.review.submit", "提交已批准的候选");
    dict.set("realm.review.sign_in", "请先登录，再查看审批请求。");
    dict.set("realm.review.checking", "正在核对候选变更和审批状态…");
    dict.set(
        "realm.review.submitted",
        "候选变更已提交：{event}／{commit}",
    );
    dict.set(
        "realm.review.outcome",
        "审批状态：{status}。变更仅在提交被接纳后生效。",
    );
    dict.set(
        "realm.review.unavailable",
        "请求被拒绝或无法核验。请保留原请求并刷新状态。",
    );
    dict.set(
        "realm.review.invalid_account",
        "请输入有效的智能体账号和 Station。",
    );
    dict.set(
        "realm.review.invalid_request",
        "请粘贴当前 Realm 的完整审批请求。",
    );
    dict.set(
        "realm.review.invalid_generation",
        "根密钥代数必须是非负整数。",
    );
    dict.set("realm.review.pending", "等待审批");
    dict.set("realm.review.approved", "已批准");
    dict.set("realm.review.rejected", "已拒绝");
    dict.set("realm.review.cancelled", "已撤销");
    dict.set("realm.review.expired", "已过期");
    dict.set("realm.review.consumed", "已执行");
    dict.set("realm.review.superseded", "已被替代");
    dict.set("realm.content_actions", "「{title}」的操作");
    dict.set("realm.move_up_personal", "在我的列表中上移");
    dict.set("realm.move_down_personal", "在我的列表中下移");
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
    dict.set("realm.add_member", "添加成员");
    dict.set("realm.settings", "设置");
    dict.set("realm.security_encrypted_title", "已加密的 Realm");
    dict.set("realm.content_board_fallback", "看板");
    dict.set("realm.security_encrypted", "已加密");
    dict.set("realm.security_unencrypted", "未加密");
    dict.set("realm.security_unknown_short", "未知");
    dict.set("realm.security_plaintext_title", "未加密的 Realm");
    dict.set("realm.security_unknown", "加密状态未知");
    dict.set(
        "realm.security_unknown_title",
        "尚未验证此 Realm 的加密状态。",
    );
    dict.set("realm.pin_failed", "Realm 置顶 account-data 写入失败");
}
