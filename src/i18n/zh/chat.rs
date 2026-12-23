use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("chat.composer.retry_attachments", "重试上传");
    dict.set("chat.empty_discussions", "暂无可用讨论 track。");
    dict.set("chat.empty_messages_hint", "这段对话的消息会显示在这里。");
    dict.set("chat.empty_messages", "尚无消息。");
    dict.set("chat.loading_messages", "正在加载讨论...");
    dict.set("chat.settings.read_receipts", "已读回执");
    dict.set(
        "chat.settings.show_others_read_receipts",
        "显示他人的已读回执",
    );
    dict.set("chat.settings.send_read_receipts", "发送已读回执");
    dict.set("chat.settings.receipts_help", "这些偏好只用于当前聊天。恢复默认会移除当前聊天的覆盖值，依次采用 Realm 偏好和账号默认值。Realm 可以强制启用或禁用已读回执。隐藏回执不会改变你的私有阅读进度。");
    dict.set("chat.settings.use_defaults", "恢复默认");
    dict.set("chat.settings.receipts_required", "此 Realm 要求发送回执");
    dict.set("chat.settings.receipts_disabled", "此 Realm 已禁用回执");
    dict.set("chat.settings.receipts_checking", "正在检查 Realm 策略…");
    dict.set("chat.send", "发送");
    dict.set("chat.send_secure", "加密发送");
    dict.set("chat.sidecar.open_and_send", "开启私密 Sidecar 并发送");
    dict.set("chat.scheduled_send.send_at", "发送时间");
    dict.set("chat.scheduled_send.create", "定时发送");
    dict.set(
        "chat.scheduled_send.needs_body",
        "请先输入消息并选择发送时间",
    );
    dict.set("chat.scheduled_send.empty", "此讨论暂无定时消息。");
    dict.set("chat.scheduled_send.message", "消息");
    dict.set("chat.scheduled_send.pending", "正在同步定时消息…");
    dict.set("chat.scheduled_send.failed", "未确认定时消息更改。");
    dict.set(
        "chat.scheduled_send.rejected",
        "定时消息被拒绝。请核对讨论记录后再发送。",
    );
    dict.set(
        "chat.scheduled_send.unknown",
        "发送结果未知。请先核对消息记录，再决定是否另发。",
    );
    dict.set(
        "chat.scheduled_send.frozen",
        "消息已进入发送队列，无法再更改。",
    );
    dict.set(
        "chat.scheduled_send.changed",
        "计划已变更，请检查最新内容。",
    );
    dict.set("chat.scheduled_send.created", "已创建定时消息。");
    dict.set("chat.scheduled_send.updated", "定时消息已更新。");
    dict.set("chat.scheduled_send.cancelled", "定时消息已取消。");
    dict.set("chat.scheduled_send.edit", "修改");
    dict.set("chat.scheduled_send.save", "保存");
    dict.set("chat.scheduled_send.dismiss_edit", "取消");
    dict.set("chat.scheduled_send.cancel_plan", "删除");
    dict.set(
        "chat.roster_history.frozen",
        "群名册核验未能确认或发现冲突，已暂停本群收发。请完成安全修复后再继续。",
    );
    dict.set("chat.users_header", "用户");
    dict.set("chat.settings_header", "设置");
    dict.set("chat.create_matching_card", "创建关联卡片");
    dict.set("chat.move", "移动聊天");
    dict.set("chat.chats", "聊天");
    dict.set("chat.no_chats", "暂无聊天");
    dict.set(
        "chat.personal_order",
        "拖动排列你的侧栏聊天，顺序仅对你的账号生效。",
    );
    dict.set("chat.new_chat", "新建聊天");
    dict.set("chat.label.title", "标题");
    dict.set("chat.label.summary", "概述");
    dict.set("chat.call.voice", "发起 Realm 语音通话");
    dict.set("chat.call.video", "发起 Realm 视频通话");
    dict.set("chat.watch_level.tooltip", "设置此会话在哪些情况下通知你。");
    dict.set("chat.watch_level.prefix", "通知");
    dict.set("chat.watch_level.title", "此会话的通知设置");
    dict.set("chat.watch_level.default", "默认 · 仅 @ 我");
    dict.set("chat.watch_level.pending_short", "加载中…");
    dict.set("chat.watch_level.unavailable_short", "暂不可用");
    dict.set(
        "chat.watch_level.mentions_only_description",
        "仅在有人 @ 你或将事项分配给你时通知。",
    );
    dict.set(
        "chat.watch_level.participating_description",
        "除 @ 和分配通知外，也接收你参与过的话题的新回复及与你相关的回复更新。",
    );
    dict.set(
        "chat.watch_level.all_description",
        "接收此会话的所有新消息、表情回应和会话信息更新。",
    );
    dict.set(
        "chat.watch_level.muted_description",
        "不接收此会话的任何通知，包括 @ 和分配通知。",
    );
    dict.set(
        "chat.watch_level.clear_description",
        "清除此会话的单独设置，恢复为仅接收 @ 和分配通知。",
    );
    dict.set(
        "chat.watch_level.unavailable",
        "当前关注状态未获确认，暂不可更改",
    );
    dict.set("chat.watch_level.mentions_only", "仅 @ 我");
    dict.set("chat.watch_level.participating", "我参与的讨论和 @");
    dict.set("chat.watch_level.all", "全部动态");
    dict.set("chat.watch_level.clear", "恢复默认（仅提及）");
    dict.set("chat.watch_level.queued", "订阅变更已排队，等待权威接纳");
    dict.set("chat.watch_level.muted", "静音");
    dict.set(
        "chat.watch_level.pending",
        "正在获取或更新此会话的通知设置…",
    );
    dict.set("chat.watch_level.saved", "通知设置已更新。");
    dict.set(
        "chat.watch_level.failed",
        "通知设置更新失败，正在重新确认当前设置。",
    );
    dict.set("chat.binding_context.details", "显示服务绑定");
    dict.set("chat.crypto.decrypting", "解密中…");
    dict.set("chat.crypto.key_missing", "尚未收到密钥");
    dict.set(
        "chat.crypto.key_missing_hint",
        "正在等待 Welcome 消息或已授权的历史密钥源响应。",
    );
    dict.set("chat.crypto.needs_verification", "正在验证发送方身份…");
    dict.set("chat.tabs.settings", "设置");
    dict.set("chat.tabs.members", "成员");
    dict.set("chat.button.create", "创建");
    dict.set("chat.button.reply", "回复");
    dict.set("chat.button.react", "回应");
    dict.set("chat.reaction.review_self_remove", "查看我的表态");
    dict.set("chat.reaction.confirm_self_remove", "撤回我的表态");
    dict.set("chat.reaction.review_remove", "审核移除表态");
    dict.set("chat.reaction.confirm_remove", "移除这条精确表态");
    dict.set("chat.button.redact", "撤回");
    dict.set("chat.message.revised", "已修订");
    dict.set("chat.message.write_status", "这条消息已被编辑");
    dict.set("chat.message.private_sidecar.label", "私密 Sidecar");
    dict.set(
        "chat.message.private_sidecar.tooltip",
        "仅你和此 Sidecar 中符合条件的个人 Agent 可以看到这条消息。",
    );
    dict.set(
        "chat.outbox.queued_offline",
        "离线 - 已排队,重新联网后自动发送。",
    );
    dict.set(
        "chat.outbox.offline_banner",
        "你已离线。消息已排队,重新联网后将自动发送。",
    );
    dict.set("chat.outbox.flushing", "正在发送排队的消息…");
    dict.set(
        "chat.send.not_ready.authorization",
        "暂时还不能发送 - 当前治理 Station 尚未让你的授权生效。该状态会自行恢复，请稍候重试。",
    );
    dict.set(
        "chat.send.not_ready.dependency",
        "暂时还不能发送 - 本会话的一项安全依赖不可用。请稍候重试。",
    );
    dict.set(
        "chat.send.failed.e2ee_required",
        "本会话要求端到端加密，明文发送已被拒绝。请使用加密发送。",
    );
    dict.set(
        "chat.send.failed.encryption_context",
        "发送过程中加密状态已变更，消息未发出。再发一次将按当前群状态重新加密。",
    );
    dict.set(
        "chat.send.not_ready.epoch_commit",
        "群组密钥变更仍待确认，消息未发出。请等待或促成 MLS Commit 完成后重新发送。",
    );
    dict.set(
        "chat.send.failed.duplicate",
        "该发送身份已对应另一份内容。请作为新消息重新发送。",
    );
    dict.set(
        "chat.send.pending.unknown",
        "发送结果尚未确认，消息仍在队列中，不会产生重复副本。",
    );
    dict.set(
        "chat.send.failed.revision",
        "消息目标已更改，请刷新后重新发送。",
    );
    dict.set("chat.send.failed.permission", "你发送此消息的权限已撤销。");
    dict.set(
        "chat.send.failed.precondition",
        "此消息已不满足目标的提交条件。",
    );
    dict.set(
        "chat.send.failed.refused",
        "本条消息被会话规则拒绝，未发送。",
    );
    dict.set("chat.empty.title", "暂无可用讨论 track");
    dict.set(
        "chat.empty.description",
        "该 Space 应该提供默认 Strand 的讨论 track。",
    );
    dict.set("chat.empty.create_button", "创建 Strand");
    dict.set("chat.composer.sending", "发送中…");
    dict.set("chat.composer.opening", "打开中…");
    dict.set(
        "chat.composer.realm_scope",
        "发送到当前 Realm 讨论；仅此范围内获授权的读者可见",
    );
    dict.set(
        "chat.composer.direct_scope",
        "仅此 Direct 对话的两名参与者可见",
    );
    dict.set(
        "chat.composer.private_scope",
        "私密 · 仅你和获授权的 Agent 可见",
    );
    dict.set(
        "chat.composer.mixed_targets",
        "Agent 模式未知，或这些目标无法共用对话范围。请修改提及对象后继续。",
    );
    dict.set("chat.composer.private_not_ready", "私密对话尚未就绪");
    dict.set("chat.composer.reply_missing", "正在回复一条消息");
    dict.set("chat.composer.no_matches", "没有匹配的成员");
    dict.set("chat.composer.poll", "投票");
    dict.set("chat.composer.create_poll", "创建投票");
    dict.set("chat.composer.add_option", "添加选项");
    dict.set("chat.composer.send_poll", "发送投票");
    dict.set("chat.composer.you", "你");
    dict.set("chat.composer.more_actions", "更多操作");
    dict.set("chat.composer.markdown_preview", "Markdown 预览");
    dict.set("chat.composer.format_bold", "加粗");
    dict.set("chat.composer.format_italic", "斜体");
    dict.set("chat.composer.format_code", "代码");
    dict.set("chat.composer.search_members", "搜索成员");
    dict.set("chat.composer.mention_member", "提及成员");
    dict.set("chat.composer.add_attachment", "添加附件");
    dict.set("chat.composer.placeholder", "输入消息…");
    dict.set("chat.composer.drop_attachment", "添加附件");
    dict.set("chat.composer.choose_files", "选择文件");
    dict.set("chat.composer.schedule_message", "定时发送消息");
    dict.set("chat.composer.poll_question", "问题");
    dict.set("chat.composer.poll_option", "选项 {number}");
    dict.set("chat.composer.remove_mention", "移除提及 @{member}");
    dict.set(
        "chat.composer.private_keys_pending",
        "正在等待此设备的私密对话加密密钥。",
    );
    dict.set(
        "chat.composer.private_target_missing",
        "发送这条私密消息前，请先用 @ 选择一个 Agent",
    );
    dict.set(
        "chat.composer.private_state_pending",
        "正在等待验证此设备的私密对话加密状态。",
    );
    dict.set(
        "chat.direct_structure.reply_hint",
        "回复偏好仅适用于所选聊天。其他权限和加密就绪状态会单独检查。",
    );
    dict.set(
        "chat.sidecar.readers",
        "当前可读的 Agent 包括 {readers}。提及只选择回复对象。",
    );
    dict.set(
        "chat.sidecar.no_readers",
        "当前没有已确认可读的 Agent 端点。",
    );
    dict.set(
        "chat.sidecar.pending_readers",
        "等待读取端点就绪的 Agent 包括 {readers}。",
    );
    dict.set("chat.sidecar.agent_paused", "{agent} 已暂停。");
    dict.set("chat.sidecar.agent_deactivated", "{agent} 已停用。");
    dict.set("chat.sidecar.agent_key", "{agent} 尚无有效运行端密钥。");
    dict.set("chat.sidecar.agent_read", "项目策略限制 {agent} 读取。");
    dict.set(
        "chat.sidecar.agent_delivery",
        "项目策略限制向 {agent} 投递。",
    );
    dict.set(
        "chat.sidecar.reason_unverified",
        "{agent} 的访问受限原因尚未核实。",
    );
    dict.set("chat.sidecar.access", "查看私聊权限");
    dict.set("chat.sidecar.upgrade", "永久启用端到端加密");
    dict.set(
        "chat.sidecar.choose_plaintext",
        "允许我的站点读取此私聊内容",
    );
    dict.set(
        "chat.sidecar.undo_plaintext",
        "已选站点可读，改用端到端加密",
    );
    dict.set("chat.sidecar.reply", "回复");
    dict.set("chat.sidecar.call", "发起通话");
    dict.set("chat.sidecar.audio", "音频");
    dict.set("chat.sidecar.video", "视频");
    dict.set("chat.sidecar.screen", "屏幕共享");
    dict.set("chat.sidecar.recording", "录音");
    dict.set("chat.sidecar.transcript", "转写");
    dict.set("chat.sidecar.cancel", "取消");
    dict.set("chat.sidecar.approve_and_send", "批准加密私聊名单 {audience} 并发送给 {agents}");
    dict.set("chat.sidecar.approve_and_send_plaintext", "我的站点可读取此私聊。批准名单 {audience} 并发送给 {agents}");
    dict.set(
        "chat.sidecar.enable_private_reply",
        "确认加密私聊名单 {audience}，保存 {agents} 的权限",
    );
    dict.set(
        "chat.sidecar.enable_private_reply_plaintext",
        "我的站点可以读取此私聊。确认名单 {audience}，保存 {agents} 的权限",
    );
    dict.set(
        "chat.direct_structure.allow_agent_reply",
        "允许 Agent 在此聊天中回复",
    );
    dict.set("chat.direct_structure.chat", "聊天");
    dict.set("chat.direct_structure.manage", "管理聊天和话题");
    dict.set("chat.direct_structure.action", "操作");
    dict.set("chat.direct_structure.topic", "话题");
    dict.set("chat.direct_structure.select_topic", "选择话题");
    dict.set("chat.direct_structure.new_chat", "新建聊天");
    dict.set("chat.direct_structure.new_topic", "新建话题");
    dict.set("chat.direct_structure.rename_chat", "重命名聊天");
    dict.set("chat.direct_structure.archive_chat", "归档聊天");
    dict.set("chat.direct_structure.restore_chat", "恢复聊天");
    dict.set("chat.direct_structure.place", "将聊天移入话题");
    dict.set("chat.direct_structure.unplace", "将聊天移出话题");
    dict.set("chat.direct_structure.reorder", "将聊天移到话题末尾");
    dict.set("chat.direct_structure.rename_topic_target", "重命名话题");
    dict.set("chat.direct_structure.reorder_topic", "将话题移到末尾");
    dict.set("chat.direct_structure.archive_topic_target", "归档话题");
    dict.set("chat.direct_structure.restore_topic_target", "恢复话题");
    dict.set("chat.direct_structure.delete_topic_target", "删除空话题");
    dict.set("chat.direct_structure.unread_suffix", "（{count} 条未读）");
    dict.set("chat.direct_structure.archived_suffix", "（已归档）");
}
