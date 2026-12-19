//! Chinese (`zh`) translation dictionary plus its private helper
//! string sets. The localized string values are intentionally non-ASCII;
//! only identifiers and comments stay in English.

use super::{BuiltinTranslationDict, TranslationDict, UiLocale};

/// R3 spec sync — Chinese error toast strings.
fn add_r3_error_keys_zh(dict: &mut BuiltinTranslationDict) {
    dict.set("app.switch_view", "切换视图");
    dict.set(
        "error.agent.pairing_request_expired",
        "配对请求已过期 — 请重新发起配对并重新扫描。",
    );
    dict.set(
        "error.agent.proof_invalid",
        "证明签名验证失败 — 请重新签名后再试。",
    );
    dict.set(
        "error.agent.paused",
        "Agent 已暂停。请先恢复 Agent 再重试。",
    );
    dict.set(
        "error.agent.deactivated",
        "Agent 已永久停用。请重新配置一个新的 Agent。",
    );
    dict.set(
        "error.agent.accountability_grant_missing",
        "代理的所有者授权缺失或已过期。请重新连接该授权,然后重试。",
    );
    dict.set(
        "error.agent.approval_already_consumed",
        "该 approval nonce 已被消费,请申请新的 approval。",
    );
    dict.set(
        "error.agent.approval_expired",
        "该确认在有效期截止后才到达 Station。请让 Agent 重新发起请求,然后再次确认。",
    );
    dict.set(
        "error.agent.approval_required",
        "该操作的确认已过期。请重新确认后才能发布。",
    );

    dict.set(
        "error.call.focus_unavailable_for_client",
        "此通话的媒体连接在当前应用中不可用。请重试,或退出通话后重新加入。",
    );
    dict.set(
        "error.call.focus_mismatch",
        "通话连接信息与通话状态不同步。请退出并重新加入通话。",
    );
    dict.set(
        "error.call.unknown_focus_type",
        "此通话使用了当前应用不支持的连接方式。请将应用更新到最新版本。",
    );
    dict.set(
        "error.call.token_issuer_unauthorised",
        "通话的访问令牌并非来自此 Realm 当前的媒体服务,连接已被拒绝。",
    );
    dict.set(
        "error.call.participant_binding_invalid",
        "某位参与者的通话凭证未通过校验,无法加入。",
    );
    dict.set(
        "error.call.participant_id_unrecognised",
        "服务器上报了一位不在此通话中的参与者。出于安全考虑,已拒绝连接。",
    );
    dict.set(
        "error.call.e2ee_key_source_unauthorised",
        "通话加密密钥来自不受信任的来源,已被拒绝。密钥只能来自群组自身的加密通道。",
    );
    dict.set(
        "error.call.recording_artifact_pipeline_bypassed",
        "录制目标不是经过验证的 Arkret 存储位置,已拒绝录制。",
    );
    dict.set(
        "error.call.transcription_artifact_pipeline_bypassed",
        "转写目标不是经过验证的 Arkret 存储位置,已拒绝转写。",
    );
    dict.set(
        "error.call.media_service_binding_uncovered",
        "此 Realm 尚未批准该通话使用的媒体服务,已拒绝加入。请联系管理员检查通话设置。",
    );
    dict.set(
        "error.call.media_plaintext_service_not_authorised",
        "此媒体服务无权处理未加密的媒体内容,连接已被拒绝。",
    );
    dict.set(
        "error.call.media_plaintext_warning_required",
        "加入可解密媒体的通话前必须显示安全警告并获得本次明确确认。",
    );
    dict.set(
        "error.call.mls_governance_binding_stale",
        "该通话的授权记录已过期,与当前媒体策略不符,连接已被拒绝。请重新加入通话。",
    );
    dict.set(
        "error.call.desktop_media_unavailable",
        "此版本的桌面端通话功能尚未就绪。请改用网页版发起本次通话。",
    );
    dict.set(
        "error.invite.live_target_occupied",
        "该用户在此 Realm 中已有一条有效邀请，未重复创建。",
    );

    dict.set(
        "error.recovery.policy_mismatch",
        "Recovery policy 不匹配:服务器上的 policy 版本与请求不一致。",
    );
    dict.set(
        "error.recovery.challenge_proof_invalid",
        "Recovery 挑战证明验证失败。请重新采集证明后再试。",
    );

    // Shareable object links.
}

/// Generic API-error copy — zh counterparts of en.rs `add_generic_error_keys`.
fn add_generic_error_keys_zh(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "error.precondition_not_met",
        "服务器拒绝了此操作：所需条件尚未满足。请检查相关设置后重试。",
    );
    dict.set("error.generic", "与服务器通信时出现问题。请重试。");
    dict.set(
        "error.realm_snapshot_capacity_exceeded",
        "此更改会使 Realm 状态超过完整快照容量。请先缩减 Realm 状态再重试。",
    );
    dict.set(
        "error.network_unavailable",
        "无法连接服务器。请检查网络连接,然后重试。",
    );
    dict.set(
        "error.server_format_mismatch",
        "服务器已响应，但当前应用无法读取其数据格式。请刷新或更新应用后重试。",
    );
    dict.set(
        "error.server_unavailable",
        "服务器当前不可用。请检查服务器地址,或稍等片刻后重试。",
    );
    dict.set("error.session_expired", "登录已过期。请重新登录以继续。");
    dict.set(
        "error.device_not_authorized",
        "此设备未获得该操作的授权。请在已登录的设备上授权此设备,然后重试。",
    );
    dict.set("error.rate_limited", "请求过于频繁。请稍等片刻,然后重试。");
    dict.set(
        "error.invite_locator_unavailable",
        "此邀请链接已失效，可能已过期或被撤销。请让对方在设置中重新生成邀请链接，并在 15 分钟内使用。",
    );
    dict.set(
        "error.not_found",
        "服务器找不到你要查看的内容。它可能已被移动或删除。请刷新后重试。",
    );
    dict.set(
        "error.permission_denied",
        "你没有执行此操作的权限。请让 Realm 所有者或管理员检查你的权限。",
    );
    dict.set(
        "error.unsupported_profile",
        "此 Realm 使用了当前应用或服务器不支持的 profile。请更新不支持该 profile 的组件后重试。",
    );
    dict.set(
        "error.unsupported_protocol_data",
        "此操作使用了当前应用或服务器不支持的协议数据类型。请更新不支持该类型的组件后重试。",
    );
    dict.set(
        "error.invalid_protocol_data",
        "服务器拒绝了不符合当前协议的数据。请刷新后重试；如果问题持续，请报告此问题。",
    );
    dict.set(
        "error.realm_state_conflict",
        "此 Realm 存在影响该操作的未解决状态冲突。请先解决或修复冲突的 Realm 状态。",
    );
}

/// Build Chinese translation dictionary.
pub fn chinese_translations() -> TranslationDict {
    let mut dict = BuiltinTranslationDict::new(UiLocale::Zh);
    dict.set("attention.full_chat", "返回完整会话");
    dict.set("attention.inviter", "邀请人");
    dict.set("attention.invites", "待处理邀请");
    dict.set("attention.unread_realms", "个 Realm 有未读活动");
    dict.set("attention.unread_chats", "个未读会话");
    dict.set("attention.requests", "收到的请求");
    dict.set("attention.approvals", "待审批请求");
    dict.set("attention.actions", "待处理事项");
    dict.set("attention.join", "加入 Realm");
    dict.set("attention.show_all", "查看全部");
    dict.set("attention.only_unread", "只看未读");
    dict.set("attention.unread", "未读动态");
    dict.set("attention.processing", "等待确认…");
    dict.set("attention.closed", "此请求已结束。");
    dict.set("attention.mark_read", "标为已读");
    dict.set("contacts.my_agent", "我的智能体");
    dict.set("nav.realms", "Realm");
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
    dict.set("search.result_source", "搜索结果来源");
    dict.set("search.source_event", "事件");
    dict.set("search.source_commit", "覆盖提交");
    dict.set("consent.resume_original", "恢复已签名的待定提交");
    dict.set("consent.replace_failed", "权限替换未完成：{error}");

    dict.set("consent.edit_peer", "编辑权限");
    dict.set("consent.empty_set", "权限为空，已保存的版本仍保留。");
    dict.set("consent.not_before", "生效时间（RFC 3339，可留空）");
    dict.set("consent.expires_at", "过期时间（RFC 3339，可留空）");
    dict.set("consent.reason", "原因（可留空）");
    dict.set(
        "consent.retained_fields",
        "原有约束和证据会完整保留，无法解释的约束不会授权。",
    );
    dict.set("consent.confirm", "确认并提交替换");

    for (state, label, description) in [
        (
            "unconfirmed",
            "等待确认",
            "正在等待服务器确认原请求的结果。",
        ),
        ("synced", "已同步", "已接受的修改已显示在本地视图中。"),
        ("optimistic", "草稿", "已保存在本地，尚未加入发送队列。"),
        ("queued", "排队中", "已保存在离线队列中，等待网络恢复。"),
        ("submitted", "发送中", "已提交处理，正在等待确认。"),
        (
            "accepted",
            "已接受",
            "服务器已接受此次修改，本地视图正在同步。",
        ),
        (
            "soft_failed",
            "未成功",
            "此次修改未成功，请查看错误后重试。",
        ),
        (
            "cas_conflict",
            "修改冲突",
            "修改所依据的状态已变化，请刷新后重试。",
        ),
        ("quarantined", "审核中", "此次修改正在等待审核。"),
    ] {
        dict.set(format!("write_state.{state}.label"), label);
        dict.set(format!("write_state.{state}.description"), description);
    }
    dict.set("kanban.ui.members_loading", "正在加载成员身份…");
    dict.set("kanban.ui.members_unavailable", "暂时无法读取成员身份。");
    dict.set("kanban.ui.actions", "操作");
    dict.set("kanban.ui.add_a_card_to_this_list", "向此列表添加卡片");
    dict.set("kanban.ui.add_a_list_to_this_board", "向此看板添加列表");
    dict.set("kanban.ui.add_a_location", "添加地点");
    dict.set("kanban.ui.add_assignees", "添加负责人");
    dict.set("kanban.ui.add_due_date", "添加截止日期");
    dict.set("kanban.ui.add_or_remove_assignees", "添加或移除负责人");
    dict.set("kanban.ui.add_schedule", "添加日程");
    dict.set("kanban.ui.advanced_calendar_settings", "高级日程设置");
    dict.set("kanban.ui.agenda_unavailable", "日程不可用：{error}");
    dict.set("kanban.ui.all_day", "全天");
    dict.set("kanban.ui.archive_card", "归档卡片");
    dict.set("kanban.ui.archived_cards", "{count} 张卡片");
    dict.set("kanban.ui.archived_lists", "{count} 个列表");
    dict.set("kanban.ui.asia_shanghai", "例如：Asia/Shanghai");
    dict.set("kanban.ui.assignees", "负责人");
    dict.set("kanban.ui.move_board", "移动看板");
    dict.set("kanban.ui.board_options", "看板选项");
    dict.set("chat.composer.retry_attachments", "重试上传");
    dict.set("kanban.ui.board_title", "看板标题");
    dict.set("kanban.ui.boards", "看板");
    dict.set("kanban.ui.call_id", "关联通话");
    dict.set("kanban.ui.edit_this_occurrence", "编辑本次日程");
    dict.set(
        "kanban.ui.only_this_occurrence",
        "仅修改本次日程，其他实例的 RSVP 保持不变。",
    );
    dict.set("kanban.ui.reschedule_this_occurrence", "本次改期");
    dict.set("kanban.ui.cancel_this_occurrence", "取消本次日程");
    dict.set("kanban.ui.restore_series_occurrence", "恢复系列安排");
    dict.set("kanban.ui.calendar", "日程");
    dict.set("kanban.ui.calendar_status", "日程状态");
    dict.set("kanban.ui.cancel_card", "取消卡片");
    dict.set("kanban.ui.cancelled", "已取消");
    dict.set(
        "kanban.ui.canonical_lifecycle_state_is_unavailable",
        "无法读取生命周期状态",
    );
    dict.set(
        "kanban.ui.canonical_position_is_unavailable",
        "无法读取卡片位置",
    );
    dict.set(
        "kanban.ui.canonical_space_state_is_unavailable_refresh_to_retry",
        "无法读取空间状态，请刷新重试。",
    );
    dict.set("kanban.ui.card_pages", "卡片分页");
    dict.set("kanban.editor.formatting", "Markdown 格式");
    dict.set("kanban.editor.bold", "加粗");
    dict.set("kanban.editor.italic", "斜体");
    dict.set("kanban.editor.strikethrough", "删除线");
    dict.set("kanban.editor.inline_code", "行内代码");
    dict.set("kanban.editor.undo", "撤销");
    dict.set("kanban.editor.redo", "重做");
    dict.set("kanban.editor.insert_markdown", "插入 Markdown");
    dict.set("kanban.editor.insert", "插入");
    dict.set("kanban.editor.heading_1", "一级标题");
    dict.set("kanban.editor.heading_2", "二级标题");
    dict.set("kanban.editor.heading_3", "三级标题");
    dict.set("kanban.editor.paragraph", "正文");
    dict.set("kanban.editor.quote", "引用");
    dict.set("kanban.editor.bullet_list", "无序列表");
    dict.set("kanban.editor.numbered_list", "有序列表");
    dict.set("kanban.editor.task_list", "任务列表");
    dict.set("kanban.editor.table", "表格");
    dict.set("kanban.editor.code_block", "代码块");
    dict.set("kanban.editor.horizontal_rule", "分隔线");
    dict.set("kanban.editor.link", "链接");
    dict.set("kanban.editor.image", "图片");
    dict.set("kanban.editor.indent", "增加缩进");
    dict.set("kanban.editor.outdent", "减少缩进");
    dict.set("kanban.editor.insert_link", "插入链接");
    dict.set("kanban.editor.insert_image", "插入图片");
    dict.set("kanban.editor.url", "网址");
    dict.set(
        "kanban.editor.source_changed",
        "内容已更改，请重新打开插入窗口。",
    );
    dict.set("kanban.editor.source", "源码");
    dict.set("kanban.editor.live", "实时预览");
    dict.set("kanban.editor.preview", "预览");
    dict.set("kanban.editor.placeholder", "使用 Markdown 编写…");
    dict.set("kanban.editor.upload_image", "上传图片");
    dict.set("kanban.ui.card_title", "卡片标题");
    dict.set(
        "kanban.ui.choose_a_date_for_this_card",
        "为此卡片选择日期。",
    );
    dict.set("kanban.ui.clear", "清除");
    dict.set("kanban.ui.clear_assignees", "清除负责人");
    dict.set("kanban.ui.clear_due_date", "清除截止日期");
    dict.set("kanban.ui.close_calendar_schedule_dialog", "关闭日程对话框");
    dict.set("kanban.ui.close_card_detail", "关闭卡片详情");
    dict.set("kanban.ui.close_due_date_dialog", "关闭截止日期对话框");
    dict.set("kanban.ui.confirmed", "已确认");
    dict.set("kanban.ui.copy_strand_link", "复制卡片链接");
    dict.set("kanban.ui.create_board", "创建看板");
    dict.set("kanban.create.preparing", "创建中");
    dict.set("kanban.create.waiting", "等待服务器确认");
    dict.set("kanban.create.interrupted", "创建已中断");
    dict.set("kanban.create.failed", "创建失败");
    dict.set("kanban.create.unconfirmed", "提交状态待核实");
    dict.set("kanban.create.retry", "重试创建");
    dict.set("kanban.create.preparing_hint", "正在准备提交看板…");
    dict.set("kanban.create.waiting_hint", "服务器确认后即可添加列表。");
    dict.set(
        "kanban.create.interrupted_hint",
        "创建请求在发送前中断，看板名称已保留。",
    );
    dict.set(
        "kanban.create.unconfirmed_hint",
        "暂时无法确认原创建请求的结果。",
    );
    dict.set(
        "kanban.ui.custom_repeat_rules_are_configured",
        "已设置自定义重复规则",
    );
    dict.set("kanban.ui.customize_recurrence", "自定义重复规则");
    dict.set("kanban.ui.daily", "每天");
    dict.set("kanban.ui.days_of_month", "每月的日期");
    dict.set("kanban.ui.days_of_week", "每周的星期");
    dict.set("kanban.ui.description", "描述");
    dict.set("kanban.ui.details", "详情");
    dict.set("kanban.ui.discussion", "讨论");
    dict.set(
        "kanban.ui.discussion_will_be_available_when_this_card_finishes_syncing",
        "卡片同步完成后即可参与讨论。",
    );
    dict.set("kanban.ui.dock_to_side", "停靠至侧边");
    dict.set("kanban.ui.does_not_repeat", "不重复");
    dict.set("kanban.ui.drag_column", "拖动列表 {title}");
    dict.set("kanban.ui.drop_column", "将列表放在 {title} 之前");
    dict.set("kanban.ui.due", "截止日期");
    dict.set("kanban.ui.due_date", "截止日期");
    dict.set("kanban.ui.due_date_calendar", "截止日期日历");
    dict.set("kanban.ui.edit_due_date", "编辑截止日期");
    dict.set("kanban.ui.edit_schedule", "编辑日程");
    dict.set("kanban.ui.end", "结束");
    dict.set("kanban.ui.end_after_occurrences", "重复指定次数后结束");
    dict.set("kanban.ui.end_on", "结束日期");
    dict.set("kanban.ui.expand_to_dialog", "展开为对话框");
    dict.set("kanban.ui.filter_members", "筛选成员");
    dict.set("kanban.ui.fri", "周五");
    dict.set("kanban.ui.source_list", "来自列表：{title}");
    dict.set("kanban.ui.hide_details", "隐藏详情");
    dict.set("kanban.ui.historical_version", "历史版本");
    dict.set("kanban.ui.history", "历史");
    dict.set(
        "kanban.ui.intervals_selected_days_and_an_optional_end",
        "设置间隔、重复日期及可选的结束条件",
    );
    dict.set("kanban.ui.labels", "标签");
    dict.set("kanban.ui.latest", "最新");
    dict.set("kanban.ui.unavailable_lifecycle_cards", "{count} 张卡片");
    dict.set("kanban.ui.lifecycle_unavailable", "生命周期状态不可用");
    dict.set("kanban.ui.location", "地点");
    dict.set("kanban.ui.member_count", "成员（{count}）");
    dict.set("kanban.ui.mention_member", "提及 {name}");
    dict.set("kanban.ui.mo", "例如：MO（周一）");
    dict.set("kanban.ui.mo_we_fr", "例如：MO, WE, FR（周一、周三、周五）");
    dict.set("kanban.ui.mode", "模式");
    dict.set("kanban.ui.mon", "周一");
    dict.set("kanban.ui.monthly", "每月");
    dict.set("kanban.ui.months", "月份");
    dict.set("kanban.ui.new", "新建");
    dict.set("kanban.ui.new_board", "新建看板");
    dict.set("kanban.ui.new_list_title", "新列表标题");
    dict.set("kanban.ui.next_cards", "下一页卡片");
    dict.set("kanban.ui.next_month", "下个月");
    dict.set("kanban.ui.no_board_selected", "尚未选择看板");
    dict.set("kanban.ui.no_description", "暂无描述");
    dict.set("kanban.ui.no_lists_yet", "暂无列表");
    dict.set(
        "kanban.ui.choose_realm_hint",
        "选择一个 Realm，查看其中的看板。",
    );
    dict.set("kanban.ui.choose_board_hint", "在上方选择或创建看板。");
    dict.set("kanban.ui.add_list_hint", "添加列表后即可创建卡片。");
    dict.set("kanban.ui.no_members_match", "没有匹配的成员");
    dict.set(
        "kanban.ui.no_occurrences_in_the_next_90_days",
        "未来 90 天内没有日程",
    );
    dict.set("kanban.ui.no_schedule", "暂无日程");
    dict.set("kanban.ui.no_summary", "暂无摘要");
    dict.set("kanban.ui.no_synthesis_yet", "暂无总结。");
    dict.set("kanban.ui.card_page", "第 {page} / {total} 页");
    dict.set("kanban.ui.position_in_period", "周期内的顺序");
    dict.set("kanban.ui.position_unavailable", "位置不可用");
    dict.set("kanban.ui.previous_cards", "上一页卡片");
    dict.set("kanban.ui.previous_month", "上个月");
    dict.set("kanban.ui.list_card_count", "排序 {rank} / {count} 张卡片");
    dict.set("kanban.ui.recurrence", "重复规则");
    dict.set("kanban.ui.refresh_to_retry", "请刷新重试。");
    dict.set("kanban.ui.release_ops", "例如：发布、运维");
    dict.set("kanban.ui.repeat", "重复");
    dict.set("kanban.ui.repeat_every", "重复间隔");
    dict.set("kanban.ui.sat", "周六");
    dict.set("kanban.ui.save_card", "保存卡片");
    dict.set("kanban.ui.select_board", "选择看板");
    dict.set("kanban.ui.loading_realm", "正在加载 Realm…");
    dict.set("kanban.ui.invalid_realm", "Realm 标识无效。");
    dict.set("kanban.ui.set_due_date", "设置截止日期");
    dict.set(
        "kanban.ui.set_the_event_time_recurrence_and_calendar_details",
        "设置日程时间、重复规则及详情。",
    );
    dict.set("kanban.ui.show_details", "显示详情");
    dict.set("kanban.ui.sidebar_views", "侧栏视图");
    dict.set("kanban.ui.start", "开始");
    dict.set("kanban.ui.status", "状态");
    dict.set(
        "kanban.ui.status_and_timezone_database_version",
        "状态与时区数据库版本",
    );
    dict.set("kanban.ui.strand_content_sections", "卡片内容分区");
    dict.set("kanban.ui.strand_id", "Strand ID");
    dict.set("kanban.ui.sun", "周日");
    dict.set("kanban.sync.pending", "正在保存更改");
    dict.set("kanban.sync.placing", "正在将卡片放入列表");
    dict.set("kanban.sync.complete", "更改已保存");
    dict.set("kanban.sync.failed", "更改保存失败");
    dict.set("kanban.ui.manage_boards", "管理看板");
    dict.set("kanban.ui.switch_board", "切换看板");
    dict.set("kanban.ui.switch_board_title", "切换看板：{title}");
    dict.set("kanban.ui.synthesis", "总结");
    dict.set("kanban.ui.tentative", "暂定");
    dict.set("kanban.ui.thu", "周四");
    dict.set("kanban.ui.timezone", "时区");
    dict.set("kanban.ui.tue", "周二");
    dict.set("kanban.ui.tzdb_version", "时区数据库版本");
    dict.set("kanban.ui.unavailable_cards", "{count} 张卡片");
    dict.set("kanban.ui.unavailable_lists", "列表状态不可用（{count}）");
    dict.set("kanban.ui.unknown_author", "未知作者");
    dict.set("kanban.ui.upcoming", "即将到来");
    dict.set("kanban.ui.waiting_for_realm_sync", "正在等待 Realm 同步");
    dict.set(
        "kanban.ui.waiting_for_sync_and_encryption_setup",
        "正在等待同步与加密设置完成",
    );
    dict.set(
        "kanban.ui.waiting_for_the_board_to_be_accepted",
        "正在等待服务器确认看板",
    );
    dict.set(
        "kanban.ui.waiting_for_the_list_to_be_accepted",
        "正在等待服务器确认列表",
    );
    dict.set("kanban.ui.wed", "周三");
    dict.set("kanban.ui.week_starts_on", "一周起始日");
    dict.set("kanban.ui.weekly", "每周");
    dict.set("kanban.ui.yearly", "每年");
    dict.set("kanban.ui.yyyy_mm_dd", "年-月-日（YYYY-MM-DD）");

    dict.set("nav.dashboard", "主页");
    dict.set("nav.directory", "目录");
    dict.set("nav.notifications", "通知");
    dict.set("nav.settings", "设置");
    dict.set("nav.collaboration", "协作");
    dict.set("nav.private_chats", "私聊");
    dict.set("direct.start_chat", "发起私聊");
    dict.set("direct.first_title", "开始你的第一段对话");
    dict.set("direct.first_hint", "选择联系人或智能体，即可开始私聊。");
    dict.set("direct.select_title", "选择一段对话");
    dict.set("direct.new_chat", "发起私聊");
    dict.set("direct.search_chats", "搜索私聊");
    dict.set("direct.choose_chat", "选择一个私聊以查看消息。");
    dict.set("direct.choose_recipient", "选择用户或 Agent 开始私聊。");
    dict.set("direct.empty_chats", "还没有私聊。");
    dict.set("direct.no_matches", "没有匹配的私聊。");
    dict.set("nav.contacts", "联系人");
    dict.set("direct.unavailable", "暂不可发送");
    dict.set("contacts.empty", "暂无联系人");
    dict.set("contacts.sign_in", "登录后加载联系人");
    dict.set("sidebar.search_realms", "搜索 Realm");
    dict.set("sidebar.search_contacts", "搜索联系人");
    dict.set("sidebar.search", "搜索");
    dict.set("sidebar.realms_empty", "尚未加载 Realm");
    dict.set("sidebar.realms_sign_in", "登录后加载 Realm");
    dict.set("sidebar.realms_no_results", "没有匹配的 Realm");

    dict.set("mls_backup.button_confirm_saved", "我已安全保存");
    dict.set("mls_backup.button_regenerate", "重新生成");
    dict.set("mls_backup.confirm_key_label", "确认恢复密钥");
    dict.set("mls_backup.confirm_key_placeholder", "再次输入恢复密钥");
    dict.set(
        "mls_backup.confirm_key_hint",
        "请再次输入以确认恢复密钥已正确保存。",
    );
    dict.set(
        "mls_backup.status.confirm_mismatch",
        "两次输入的恢复密钥不一致",
    );
    dict.set("content.attachment.full_text", "阅读全文");
    dict.set("content.attachment.load_audio", "加载音频：{name}");
    dict.set("content.attachment.load_video", "加载视频：{name}");
    dict.set("content.forwarded.snapshot", "转发快照");
    dict.set("content.forwarded.by", "由 {actor} 转发的快照");
    dict.set("content.forwarded.claim", "标注来源（未经验证）：{label}");
    dict.set("content.attachment.load_image", "加载图片：{name}");
    dict.set("content.attachment.waiting_material", "等待恢复密钥同步…");
    dict.set("content.attachment.outside_grant", "未在历史授权范围内");
    dict.set("content.attachment.access_revoked", "访问权限已撤销");
    dict.set("common.retry", "重试");
    dict.set("common.close", "关闭");
    dict.set("common.remove", "移除");
    dict.set("common.cancel", "取消");
    dict.set("common.save", "保存");
    dict.set("common.edit", "编辑");
    dict.set("common.refresh", "刷新");
    dict.set("common.online", "在线");
    dict.set("common.offline", "离线");
    dict.set("qr_share.scan", "扫描二维码");
    dict.set("qr_share.unavailable", "二维码不可用");
    dict.set("qr_share.use_link", "或使用此链接");
    dict.set("qr_share.copy_link", "复制链接");
    dict.set("qr_share.copied", "已复制");
    dict.set(
        "qr_share.private_hint",
        "请勿公开此链接。链接会自动过期；配对链接被接受后也会立即失效。",
    );
    dict.set("message.actions", "消息操作");

    // R-i18n-002 mirrored keys.
    dict.set("topbar.search_placeholder", "跳转到 Realm、视图或操作...");

    dict.set("login.continue", "继续");
    dict.set("login.server_sign_in", "前往服务器登录");
    dict.set("login.working", "处理中...");
    dict.set("login.title", "登录");
    dict.set("login.completing", "正在完成登录");
    dict.set("login.station", "账号服务器");
    dict.set("login.station_url", "账号服务器地址");
    dict.set("login.show_preset_servers", "显示预设服务器");
    dict.set("login.preset_servers", "预设服务器");
    dict.set("login.status.signed_out", "未登录");
    dict.set("login.status.session_expired", "会话已过期");
    dict.set("login.status.signed_in", "已登录");
    dict.set("register.opening", "正在打开账户服务…");
    dict.set("register.error.technical_details", "技术详情");
    dict.set("register.error.invalid_server.title", "服务器地址无效");
    dict.set(
        "register.error.invalid_server.guidance",
        "请检查地址后重试。",
    );
    dict.set("register.error.unavailable.title", "账户服务暂时不可用");
    dict.set("register.error.unavailable.guidance", "请稍后重试。");
    dict.set("register.error.unexpected.title", "无法继续");
    dict.set(
        "register.error.unexpected.guidance",
        "请重试。如果问题持续，请展开下方技术详情。",
    );
    dict.set("login.refresh_now", "立即刷新");

    dict.set("dashboard.notifications_label", "通知");
    dict.set("dashboard.notifications_delta_unread", "未读与待审批");
    dict.set("dashboard.notifications_delta_signin", "需要登录");
    dict.set("dashboard.no_session_help", "客户端不会展示占位 Realm。");
    // F-I18N-CLEAN-1: new keys synced with the en dict.
    dict.set("dashboard.no_notifications", "暂无通知");
    dict.set("dashboard.notifications_signin", "登录后加载通知");
    dict.set(
        "dashboard.notifications_empty_sub",
        "未读项、审批请求与提醒会显示在此处",
    );
    dict.set("chat.empty_discussions", "暂无可用讨论 track。");
    dict.set("chat.empty_messages_hint", "这段对话的消息会显示在这里。");
    dict.set("chat.empty_messages", "尚无消息。");
    dict.set("chat.loading_messages", "正在加载讨论...");
    // F-CHAT-DEAD-UI-1: discussion settings panel copy synced with the en dict.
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
    dict.set("realm_admin.no_members_loaded", "还没有成员。");
    dict.set(
        "realm_admin.members_empty_hint",
        "用上方的 + 按钮邀请第一位成员。",
    );
    dict.set("realm_admin.members_no_match", "没有匹配的成员。");
    dict.set(
        "realm_admin.invite_hint",
        "粘贴对方分享的个人邀请链接，或完整邀请地址（JSON）。单独的用户名、handle 或 DID 不够。对方接受邀请后才会加入 Realm。",
    );
    dict.set(
        "realm_admin.invite_invalid_target",
        "请使用对方的个人邀请链接或完整邀请地址（JSON）。",
    );

    // F-NOTIF-VLIST-1: pagination button copy synced with the en dict.
    dict.set("directory.load_more_realms", "加载更多 Realm");

    dict.set("command_palette.title", "命令面板");
    dict.set("command_palette.realms", "Realm");
    dict.set("command_palette.jump_to", "跳转到");
    dict.set(
        "command_palette.empty",
        "未找到匹配的 Realm 或视图。按 Esc 关闭。",
    );
    dict.set("command_palette.close", "关闭 (Esc)");

    // Kanban / Board view
    dict.set("kanban.board_header", "看板");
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
    dict.set("realm_admin.save_profile", "保存资料");
    dict.set("realm_admin.destroy_realm", "销毁 Realm");
    dict.set("realm_admin.archive_realm", "归档 Realm");
    dict.set("realm_admin.restore_realm", "恢复 Realm");
    dict.set("realm_admin.freeze_realm", "冻结 Realm");
    dict.set("realm_admin.unfreeze_realm", "解冻 Realm");
    dict.set("realm_admin.tombstone_realm", "墓碑终止 Realm");
    dict.set("realm_admin.transfer_ownership", "转移所有权");
    dict.set("realm_admin.reset_authority", "重置权威代际");
    dict.set("realm_admin.handoff_station", "治理站迁移交接");
    dict.set("realm_admin.lifecycle_card", "生命周期");
    dict.set("realm_admin.ownership_card", "所有权与治理站");
    dict.set("kanban.add_card", "添加卡片");
    dict.set("kanban.add_list", "添加列表");
    dict.set("kanban.save_card", "保存");
    dict.set("strand.stage.title", "阶段");
    dict.set("strand.stage.unset", "未设置阶段");
    dict.set("strand.stage.draft", "草稿");
    dict.set("strand.stage.proposed", "提议中");
    dict.set("strand.stage.planned", "已排期");
    dict.set("strand.stage.in_progress", "进行中");
    dict.set("strand.stage.blocked", "受阻");
    dict.set("strand.stage.done", "已完成");
    dict.set("strand.stage.cancelled", "已取消");
    dict.set("strand.stage.superseded", "已替代");
    dict.set("strand.track.title", "轨道");
    dict.set("strand.track.discussion", "讨论轨");
    dict.set("strand.track.synthesis", "结论轨");
    dict.set("strand.track.make_primary", "设为主轨");
    dict.set("strand.relation.title", "关联关系");
    dict.set("strand.relation.depends_on", "依赖");
    dict.set("strand.relation.blocks", "阻塞");
    dict.set("strand.relation.references", "引用");
    dict.set("strand.relation.derived_from", "派生自");
    dict.set("strand.relation.blocked_hint", "存在前置阻塞");
    dict.set("strand.relation.add", "添加关系");
    dict.set("strand.relation.detach_board", "仅从此看板移出");
    dict.set("common.saved", "已保存");
    dict.set(
        "realm_admin.policy.uneditable",
        "策略尚未完整加载，或包含此编辑器无法保留的设置。",
    );
    dict.set("realm_admin.policy.preview_title", "加入前预览策略");
    dict.set("realm_admin.policy.preview_disabled", "禁用预览");
    dict.set("realm_admin.policy.preview_metadata", "仅元数据");
    dict.set("realm_admin.policy.preview_summary", "摘要");
    dict.set("realm_admin.policy.asset_privacy_title", "资产隐私策略");
    dict.set("realm_admin.policy.asset_direct", "直连下载");
    dict.set("realm_admin.policy.asset_proxy", "服务代理");
    dict.set("realm_admin.policy.asset_ohttp", "OHTTP 中继");
    dict.set("realm_admin.policy.asset_direct_allowed", "允许直连下载");
    dict.set(
        "realm_admin.policy.asset_digest_check",
        "强制客户端摘要校验",
    );
    dict.set("realm_admin.policy.search_title", "检索策略");
    dict.set("realm_admin.policy.search_client_index", "加密客户端索引");
    dict.set("realm_admin.policy.search_blind_index", "盲索引");
    dict.set("realm_admin.policy.media_service_title", "媒体服务");
    dict.set("realm_admin.policy.media_service_id", "服务 DID");
    dict.set("realm_admin.policy.media_token_url", "令牌地址（https）");
    dict.set(
        "realm_admin.policy.media_connect_url",
        "连接地址（https/wss）",
    );
    dict.set("realm_admin.policy.media_recording", "支持录制");
    dict.set("realm_admin.policy.media_transcription", "支持转写");
    dict.set("realm_admin.policy.read_receipts_title", "已读回执策略");
    dict.set("realm_admin.policy.receipts_optional", "可选");
    dict.set("realm_admin.policy.receipts_required", "强制");
    dict.set("realm_admin.policy.receipts_disabled", "禁用");
    dict.set("realm_admin.policy.receipts_vis_members", "仅成员");
    dict.set("realm_admin.policy.receipts_vis_public", "公开");
    dict.set("realm_admin.policy.receipts_vis_private", "仅本人");
    dict.set("settings.security.sessions_cursors_title", "会话与同步游标");
    dict.set("settings.security.cursor_placeholder", "同步游标令牌");
    dict.set("settings.security.cursor_scope_single", "当前游标");
    dict.set("settings.security.cursor_scope_session", "同会话游标");
    dict.set("settings.security.cursor_scope_device", "同设备游标");
    dict.set("settings.security.revoke_cursor", "吊销游标");
    dict.set("settings.security.cursor_revoked", "游标已吊销");
    dict.set("settings.mls_recovery.series_title", "备份序列");
    dict.set("settings.mls_recovery.series_refresh", "加载备份序列");
    dict.set("settings.mls_recovery.series_empty", "尚未加载备份序列");
    dict.set(
        "settings.mls_recovery.series_delete_challenge",
        "发起删除挑战",
    );
    dict.set(
        "settings.mls_recovery.series_challenge_issued",
        "已签发删除挑战",
    );
    dict.set("common.search", "搜索");
    dict.set("strand.track.primary_badge", "主轨");
    dict.set("strand.relation.blocked_by", "被阻塞于");
    dict.set("strand.relation.kind_label", "关系类型");
    dict.set("strand.relation.target_placeholder", "目标话题 ID");
    dict.set("realm_admin.policy.receipts_disclosure_label", "回执策略");
    dict.set("realm_admin.policy.receipts_visibility_label", "可见范围");
    dict.set("realm_admin.roster.keyless_ghost", "桥接虚影");
    dict.set("realm_admin.transfer_successor_actor", "继任者 ActorId");
    dict.set(
        "realm_admin.transfer_acceptance_proof",
        "继任者接受证明（JSON）",
    );
    dict.set("realm_admin.confirm_realm_id", "输入空间 ID 以确认");
    dict.set("realm_admin.handoff_new_station", "目标治理站 DID");
    dict.set("realm_admin.handoff_expected_gen", "预期治理代次");
    dict.set("realm_admin.handoff_expected_commit", "预期空间流头提交 ID");
    dict.set(
        "realm_admin.tombstone_notice",
        "不可逆终止状态，既有分布式副本不会借此承诺物理删除。",
    );
    dict.set("realm_admin.tombstone_successor", "继任空间 ID");
    dict.set("realm_admin.tombstone_reason", "原因");
    dict.set("settings.security.revoke_all_sessions", "吊销全部会话");
    dict.set("settings.security.sessions_revoked", "会话已吊销");
    dict.set("pinned_bar.move_up", "上移置顶");
    dict.set("pinned_bar.move_down", "下移置顶");
    dict.set("message.copy_link", "复制链接");
    dict.set("message.link_copied", "已复制链接");
    dict.set("message.delivery_status", "跨站投递状态");
    dict.set("message.delivery_local_only", "仅本站范围");
    dict.set("message.delivery_pending_remote", "远站待确认");
    dict.set("message.delivery_authority_lost", "投递已中止（权威变更）");
    dict.set(
        "message.delivery_all_delivered",
        "各站已送达（不等同对方已读）",
    );
    dict.set("object_link.error.unavailable", "链接无效或不可用。");
    dict.set("directory.title", "公开空间目录");
    dict.set(
        "directory.subtitle",
        "搜索公开空间、精确解析空间 ID，或预览邀请链接（不自动触发加入）。",
    );
    dict.set("directory.address_label", "目录服务 HTTPS 地址");
    dict.set("directory.query_label", "空间 ID、链接或关键词");
    dict.set("directory.open_realm", "打开空间");
    dict.set("directory.preview_badge", "加入前预览");
    dict.set("directory.join_from_preview", "确认加入");
    dict.set(
        "directory.more_hint",
        "仍有更多公开空间，请细化关键词缩小范围。",
    );
    dict.set("kanban.cancel_card", "取消");
    dict.set("kanban.rename_list_hint", "双击重命名");
    dict.set("realm_admin.apply_policy", "应用策略");
    dict.set("realm_admin.grant_capability_move", "授予权限");
    dict.set("realm_admin.allowed_write_fields", "允许编辑的字段");
    dict.set("realm_admin.description_only", "仅描述");
    dict.set("realm_admin.synthesis_only", "仅总结");
    dict.set("realm_admin.write_fields_hint", "选择预设，或每行输入一个精确字段路径。描述和总结的编辑权限相互独立；此授权覆盖本 Realm 中所选字段。");
    dict.set(
        "realm_admin.write_fields_required",
        "请先选择此成员可以编辑的字段，再授予权限。",
    );
    dict.set("realm_admin.grant_capability_pending", "正在授予权限…");
    dict.set("realm_admin.capability_granted", "权限已授予。授权 ID：");
    dict.set("realm_admin.revoke_capability_move", "撤销权限");
    dict.set("realm_admin.admin_grant_title", "Realm 管理员");
    dict.set(
        "realm_admin.admin_grant_hint",
        "授予或撤销此 Realm 的管理员权限。更改经签名后提交,服务器处理完成后生效。",
    );
    dict.set("realm_admin.admin_subject_label", "管理员主体 ID");
    dict.set("realm_admin.admin_grant_id_label", "Grant ID");
    dict.set(
        "realm_admin.admin_subject_required",
        "请填写要设为管理员的主体 DID",
    );
    dict.set("realm_admin.admin_grant_button", "设为管理员");
    dict.set("realm_admin.admin_revoke_button", "撤销管理员");
    dict.set("realm_admin.refresh_members", "刷新");
    dict.set("realm_admin.kick_member", "踢出");
    dict.set("realm_admin.ban_member", "封禁");
    dict.set("realm_admin.leave_realm", "退出");
    dict.set("realm_admin.leave_confirm_title", "退出此 Realm？");
    dict.set(
        "realm_admin.leave_confirm_body",
        "离开后需要重新受邀才能回到此 Realm，本设备上的本地缓存也会被清除。",
    );
    dict.set("realm_admin.leave_confirm_target", "将退出的 Realm");
    dict.set("realm_admin.leave_confirm_button", "退出 Realm");
    dict.set("realm_admin.leave_confirm_cancel", "取消");
    dict.set("settings.register_push", "注册推送");
    dict.set("settings.unregister_push", "注销推送");
    // Settings navigation - section labels (design/settings-ia-reorg.md 3.1).
    dict.set("settings.section.account", "账号信息");
    dict.set("settings.section.agents", "智能体");
    dict.set("settings.section.server", "服务器信息");
    dict.set("settings.section.devices", "设备与会话");
    dict.set("settings.section.storage", "设备存储");
    dict.set("settings.section.encryption", "加密历史与内容密钥");
    dict.set("settings.section.recovery", "恢复身份与换设备");
    dict.set("settings.section.mimi", "集成");
    dict.set("settings.section.notifications", "通知");
    dict.set("settings.section.privacy", "隐私与分享");
    dict.set("settings.section.invite_policy", "谁能邀请我");
    dict.set("settings.section.consent", "邀请与同意");
    dict.set("settings.section.blocklist", "屏蔽名单");
    dict.set("settings.section.capabilities", "已授予的权限");
    dict.set("settings.section.theme", "外观与语言");
    dict.set("settings.section.release", "发布状态");
    dict.set("settings.section.audit", "审计日志");
    dict.set("settings.section.about", "关于");
    dict.set("settings.about.client_version", "客户端版本");
    dict.set("settings.about.spec_version", "Arkret 规范版本");
    dict.set("settings.about.release_date", "发布日期");
    dict.set("settings.about.no_release_date", "暂无发布日期");
    dict.set("settings.about.build", "构建标识");
    dict.set("settings.section.developer", "活动与诊断");
    dict.set("settings.account.identity", "账号身份");
    dict.set("settings.profile.display_name", "显示名称");
    dict.set("settings.profile.biography", "个人简介");
    dict.set("settings.profile.save", "保存资料");
    dict.set("settings.profile.saving", "正在保存资料…");
    dict.set("settings.profile.saved", "资料已保存");
    dict.set("settings.profile.save_failed", "资料保存失败");
    dict.set("settings.profile.display_name_required", "显示名称不能为空");
    dict.set("settings.profile.invalid_display_name", "显示名称无效");
    dict.set("settings.account.no_device_session", "没有已认证的设备会话");
    dict.set("settings.account.handles", "账号标识");
    dict.set("settings.account.current_device", "当前设备");
    dict.set("settings.account.copy_did", "复制 DID");
    dict.set("settings.account.copy_handles", "复制账号标识");
    dict.set("settings.account.copy_device_id", "复制设备 ID");
    dict.set("settings.invite_locator.generate", "生成链接");
    dict.set("settings.invite_locator.revoke", "撤销链接");
    dict.set("settings.invite_locator.revoking", "正在撤销链接…");
    dict.set(
        "settings.invite_locator.revoked",
        "链接已撤销，需要分享时请重新生成。",
    );
    dict.set(
        "settings.invite_locator.revoke_failed",
        "尚未确认撤销成功，请重试撤销",
    );
    dict.set(
        "settings.invite_locator.scope",
        "其他链接在过期或撤销前仍然有效。请在离开此页前复制当前链接。",
    );
    dict.set("settings.invite_locator.title", "安全邀请链接");
    dict.set("settings.invite_locator.expiry", "15 分钟后过期");
    dict.set("settings.invite_locator.issuing", "正在生成安全邀请链接…");
    dict.set("settings.invite_locator.rotating", "正在刷新安全邀请链接…");
    dict.set("settings.invite_locator.unavailable", "安全邀请链接不可用");
    dict.set(
        "settings.invite_locator.refresh_failed",
        "刷新安全邀请链接失败",
    );
    dict.set("settings.invite_locator.qr_aria", "安全邀请链接二维码");
    dict.set("settings.invite_locator.url_aria", "安全邀请链接地址");
    dict.set("settings.invite_locator.sign_in", "登录后显示安全邀请链接");
    // Settings navigation - group labels + hints.
    dict.set("settings.group.account", "账号");
    dict.set("settings.group.account.hint", "个人资料与账号服务器。");
    dict.set("settings.group.security", "安全与访问权限");
    dict.set(
        "settings.group.security.hint",
        "已登录设备、恢复与应用授权。",
    );
    dict.set("settings.group.privacy", "隐私");
    dict.set(
        "settings.group.privacy.hint",
        "资料可见范围、邀请和屏蔽名单。",
    );
    dict.set("settings.group.preferences", "常规");
    dict.set("settings.group.preferences.hint", "通知、外观与语言。");
    dict.set("settings.group.advanced", "高级");
    dict.set("settings.group.advanced.hint", "数据、连接与协议诊断。");
    // Settings-nav filter (design 3.4).
    dict.set("settings.search.label", "搜索设置");
    dict.set("workspace.back_to_list", "返回列表");
    dict.set("workspace.back", "返回");
    dict.set("workspace.back_to_account", "返回账号");
    dict.set("workspace.collapse_list", "折叠列表");
    dict.set("workspace.expand_list", "展开列表");
    dict.set("agents.search", "搜索智能体…");
    dict.set("settings.search.placeholder", "搜索设置…");
    // T1.3 - event signature / proof mode status display.
    dict.set("settings.proof_mode.label", "事件签名");

    // Settings surfaces wired in the `views/settings/mod.rs` sweep:
    // server information, local stores, storage diagnostics, encryption,
    // MIMI interop, notifications, push, privacy/presence, read receipts,
    // remarks, handle, appearance and session diagnostics.
    dict.set("settings.server.context", "服务器信息");
    dict.set("settings.server.station", "Station");
    dict.set("settings.server.session", "会话");
    dict.set("settings.server.session_authenticated", "已认证");
    dict.set("settings.server.push", "推送");
    dict.set("settings.avatar.account_alt", "账号头像");
    dict.set("settings.avatar.edit_dialog", "编辑头像");
    dict.set("settings.avatar.selected_alt", "已选头像");
    dict.set("settings.avatar.cleared_synced", "已从同步偏好中清除头像");
    dict.set("settings.avatar.restored_synced", "已从同步偏好中恢复头像");
    dict.set("settings.avatar.removing", "正在从公开资料中移除头像。");
    dict.set(
        "settings.avatar.removed",
        "头像已移除；正在向其他设备同步该清除。",
    );
    dict.set("settings.storage.quota_title", "浏览器站点存储配额");
    dict.set("settings.storage.low_space", "空间不足");
    dict.set("settings.storage.origin_total", "站点总量");
    dict.set("settings.storage.used_available", "已用 / 可用");
    dict.set(
        "settings.storage.quota_warning",
        "浏览器存储用量已超过所报告配额的 80%。",
    );
    dict.set(
        "settings.storage.quota_guidance",
        "请在浏览器开始拒绝写入前检查本地数据。",
    );
    dict.set("settings.storage.cache_title", "此设备上的加密消息历史");
    dict.set("settings.storage.plaintext", "受保护的明文");
    dict.set("settings.storage.entries", "受保护的条目");
    dict.set("settings.storage.eviction_disabled", "清理后可能无法恢复");
    dict.set(
        "settings.storage.cache_warning",
        "此设备可能保存着旧消息唯一可读的副本。清理缓存后，这些消息可能无法再在此设备上打开。",
    );
    dict.set("settings.storage.empty", "此账号没有缓存受保护的明文。");
    dict.set("settings.storage.clear_realm", "清理 Realm 缓存");
    dict.set("settings.storage.clear_all", "清理全部历史缓存");
    dict.set("settings.storage.irreversible", "可能无法恢复");
    dict.set("settings.storage.clear_confirm", "清理受保护的明文");
    dict.set(
        "settings.storage.quota_summary",
        "{used} / {quota}{percent}",
    );
    dict.set("settings.storage.checking", "正在检查浏览器配额…");
    dict.set(
        "settings.storage.browser_only",
        "仅浏览器会报告站点存储配额。",
    );
    dict.set(
        "settings.storage.quota_error",
        "无法获取浏览器配额：{detail}",
    );
    dict.set(
        "settings.storage.entry_summary",
        "{realms} 个 Realm 中共 {entries} 条",
    );
    dict.set(
        "settings.storage.realm_summary",
        "{bytes} · {entries} 条（{authored} 条自建，{received} 条接收）",
    );
    dict.set("settings.storage.target_all", "全部 Realm");
    dict.set("settings.storage.target_realm", "Realm {realm}");
    dict.set("settings.storage.clear_title", "清理{target}的受保护明文？");
    dict.set("settings.storage.clear_body", "这将移除{target}在本地缓存的自建和接收明文。MLS 私有状态检查点会保留，但较早的棘轮内容仍可能无法再在此设备打开。此操作无法撤销。");
    dict.set(
        "settings.storage.cleared",
        "受保护的明文已清理。MLS 私有状态检查点已保留；旧内容仍可能无法打开。",
    );
    dict.set("settings.storage.no_match", "该清理范围内没有匹配的内容。");
    dict.set(
        "settings.storage.clear_error",
        "受保护的明文清理失败：{detail}",
    );
    dict.set("settings.storage_risks.title", "存储诊断");
    dict.set(
        "settings.storage_risks.bounded_projection",
        "有界的 localStorage 投影 ",
    );
    dict.set(
        "settings.storage_risks.bounded_projection_hint",
        "localStorage 只承载很小的 root/config 投影。账号状态、E2EE 明文、会话凭据与密钥材料都放在受保护的 IndexedDB 层。",
    );
    dict.set("settings.storage_risks.badge_bounded", "有界");
    dict.set(
        "settings.storage_risks.protected_e2ee",
        "受保护的 E2EE 存储 ",
    );
    dict.set(
        "settings.storage_risks.protected_e2ee_hint",
        "E2EE 明文缓存与账号机密状态使用不可导出的 SubtleCrypto 包装密钥加密存放在 IndexedDB 中，且从不镜像到 localStorage。",
    );
    dict.set("settings.storage_risks.single_tab", "单个活动浏览器标签页 ");
    dict.set(
        "settings.storage_risks.single_tab_hint",
        "Inkson 每个浏览器配置只允许一个活动标签页，使 IndexedDB、设备密钥、MLS 状态、游标与出站写入只有一个所有者。",
    );
    dict.set("settings.storage_risks.badge_info", "提示");
    dict.set("settings.storage_risks.filesystem", "文件系统存储 ");
    dict.set(
        "settings.storage_risks.filesystem_hint",
        "使用原生文件系统存储，数据跨会话保留。请确保文件权限设置正确以保障安全。",
    );
    dict.set("settings.storage_risks.badge_ok", "正常");
    dict.set("settings.encryption.badge", "MLS / E2EE");
    dict.set(
        "settings.encryption.always_on",
        "加密 Realm 始终启用端到端加密。可在下方管理你的恢复密钥。",
    );
    dict.set("settings.key_backup.title", "恢复选项");
    dict.set(
        "settings.key_backup.body",
        "设置加密历史恢复后，系统会自动创建备份。你可以前往恢复设置管理恢复方式。",
    );
    dict.set("settings.key_backup.open_recovery", "恢复与备份");
    dict.set("settings.mimi.title", "MIMI 互操作检查");
    dict.set("settings.mimi.refresh_directory", "刷新目录");
    dict.set("settings.mimi.identifier_query", "标识符查询");
    dict.set("settings.mimi.proxy_download", "代理下载");
    dict.set("settings.mimi.directory_badge", "能力");
    dict.set("settings.mimi.receipt_title", "回执");
    dict.set("settings.mimi.receipt_badge", "最近一次操作");
    dict.set("settings.mimi.not_loaded", "尚未加载");
    dict.set("settings.mimi.no_receipt", "暂无 MIMI 操作回执");
    dict.set("settings.notifications.defaults_title", "全局通知默认值");
    dict.set("settings.notifications.defaults_badge", "已同步");
    dict.set(
        "settings.notifications.defaults_body",
        "除非你在下方添加按 Realm 的覆盖，否则对所有 Realm 生效。",
    );
    dict.set("settings.notifications.sound_on", " 声音提醒");
    dict.set("settings.notifications.sound_off", " 声音提醒已关闭");
    dict.set("settings.notifications.sound_enabled", "声音提醒已开启。");
    dict.set("settings.notifications.sound_disabled", "声音提醒已关闭。");
    dict.set("settings.notifications.sound_test", "测试声音");
    dict.set(
        "settings.notifications.sound_test_played",
        "已播放声音提醒测试。",
    );
    dict.set(
        "settings.notifications.sound_test_blocked",
        "请先开启声音提醒再测试。",
    );
    dict.set("settings.notifications.dnd_mode", "免打扰模式");
    dict.set("settings.notifications.dnd", " 免打扰");
    dict.set("settings.notifications.dnd_off", "关闭");
    dict.set("settings.notifications.dnd_now", "现在");
    dict.set("settings.notifications.dnd_scheduled", "已保存的时段");
    dict.set("settings.notifications.overrides_title", "按 Realm 覆盖");
    dict.set(
        "settings.notifications.overrides_body",
        "选择一个 Realm 及其通知程度。这只会为该 Realm 覆盖上方的全局默认值。",
    );
    dict.set("settings.notifications.no_realms", "暂无可选的 Realm");
    dict.set("settings.notifications.select_realm", "选择一个 Realm…");
    dict.set("settings.notifications.notify_label", "通知我");
    dict.set("settings.notifications.kind_mention", "提及通知");
    dict.set("settings.notifications.kind_reaction", "回应通知");
    dict.set("settings.notifications.kind_invite", "邀请通知");
    dict.set("settings.notifications.kind_message", "消息通知");
    dict.set("settings.notifications.kind_enabled", " 已开启");
    dict.set("settings.notifications.kind_muted", " 已静音");
    dict.set("settings.notifications.remove_override", "移除");
    dict.set(
        "settings.notifications.configured_count",
        "已配置 {count} 个",
    );
    dict.set("settings.recovery_policy.title", "账号恢复策略");
    dict.set("settings.recovery_policy.description", "恢复策略被停用后，请输入此前获授权的恢复密钥。在此批准，会由当前设备和恢复密钥分别签署后继策略。");
    dict.set("settings.recovery_policy.republish", "批准重新发布恢复策略");
    dict.set("settings.recovery_policy.republished", "恢复策略已恢复。");
    dict.set(
        "settings.mls_recovery.authority_missing",
        "账号恢复信息暂不可用。请刷新账号后重试。",
    );
    dict.set(
        "settings.mls_recovery.authority_mismatch",
        "恢复信息属于另一个账号。请切回原账号，或刷新当前账号后重试。",
    );
    dict.set(
        "settings.mls_recovery.session_missing",
        "当前登录会话不可用。请重新登录后重试。",
    );
    dict.set("settings.mls_recovery.badge.loading", "加载中…");
    dict.set("settings.mls_recovery.badge.no_local_secret", "尚未就绪");
    dict.set("settings.mls_recovery.badge.backed_up", "已备份");
    dict.set("settings.mls_recovery.badge.not_backed_up", "未备份");
    dict.set("settings.notifications.level_all", "所有消息");
    dict.set("settings.notifications.add_override", "添加覆盖");
    dict.set(
        "settings.notifications.overrides_empty",
        "还没有按 Realm 的覆盖。未配置的 Realm 沿用全局默认值。",
    );
    dict.set("settings.notifications.clear_overrides", "清除所有覆盖");
    dict.set("settings.push.title", "推送投递");
    dict.set("settings.push.badge", "配置");
    dict.set("settings.push.body", "推送通知偏好与网关注册。");
    dict.set("settings.push.current", "当前：{state}");
    dict.set("settings.push.not_registered", "未注册");
    dict.set("settings.privacy.badge", "可见性控制");
    dict.set("settings.privacy.presence_visibility", "在线状态可见性");
    dict.set(
        "settings.privacy.presence_visibility.public",
        "共同 Realm 中的所有人",
    );
    dict.set(
        "settings.privacy.presence_visibility.contacts_only",
        "仅联系人",
    );
    dict.set(
        "settings.privacy.presence_visibility.consent_only",
        "仅已明确授权的用户",
    );
    dict.set(
        "settings.privacy.presence_visibility.nobody",
        "任何人都不可见（显示为离线）",
    );
    dict.set("settings.privacy.presence", "在线状态");
    dict.set("settings.privacy.status_expiry", "状态清除时间");
    dict.set("settings.privacy.status_message", "状态消息");
    dict.set("settings.privacy.status_title", "我的状态");
    dict.set("settings.privacy.status_badge", "手动在线状态");
    dict.set("settings.privacy.presence_state.auto", "自动");
    dict.set("settings.privacy.presence_state.online", "在线");
    dict.set("settings.privacy.presence_state.idle", "空闲");
    dict.set("settings.privacy.presence_state.dnd", "免打扰（忙碌）");
    dict.set(
        "settings.privacy.status_message_placeholder",
        "状态消息（例如：会议中）",
    );
    dict.set("settings.privacy.status_expiry.never", "不自动清除");
    dict.set("settings.privacy.status_expiry.30m", "30 分钟后清除");
    dict.set("settings.privacy.status_expiry.1h", "1 小时后清除");
    dict.set("settings.privacy.status_expiry.today", "今天结束时清除");
    dict.set("settings.privacy.status_save", "保存状态");
    dict.set("settings.privacy.status_clear", "清除");
    dict.set("settings.privacy.status_invalid", "状态消息无效：{error}");
    dict.set(
        "settings.privacy.status_state_unknown",
        "状态取值不在协议的封闭集合内。",
    );
    dict.set("settings.privacy.status_cleared", "状态已清除。");
    dict.set("settings.privacy.status_saved", "状态已保存。");
    dict.set("settings.read_receipts.default_badge", "默认");
    dict.set("settings.read_receipts.send_default", " 默认发送已读回执");
    dict.set(
        "settings.read_receipts.display_default",
        " 默认显示他人的已读回执",
    );
    dict.set("settings.read_receipts.realm_exceptions", "Realm 例外");
    dict.set("settings.read_receipts.badge_sending", "发送中");
    dict.set("settings.read_receipts.badge_skipping", "已跳过");
    dict.set("settings.read_receipts.locked", "已被 Realm 策略锁定");
    dict.set("settings.read_receipts.switch_to_skip", "改为跳过");
    dict.set("settings.read_receipts.switch_to_send", "改为发送");
    dict.set("settings.read_receipts.inherit_default", "继承默认值");
    dict.set("settings.read_receipts.add_skip", "添加（跳过）");
    dict.set("settings.read_receipts.add_send", "添加（发送）");
    dict.set("settings.remarks.badge_private", "私有");
    dict.set("settings.realm_remarks.title", "Realm 备注");
    dict.set(
        "settings.realm_remarks.empty",
        "还没有备注。可在下方添加，用来区分同名的 Realm。",
    );
    dict.set(
        "settings.realm_remarks.local_name_private",
        "本地名称（私有）",
    );
    dict.set("settings.realm_remarks.local_name", "本地名称");
    dict.set("settings.realm_remarks.add", "添加备注");
    dict.set("settings.contact_petnames.title", "联系人昵称");
    dict.set(
        "settings.contact_petnames.body",
        "昵称在所有 Realm 中是全局的。请在已接受的真人联系人行中添加或编辑；任意 DID 与 Realm 成员不能设置昵称。",
    );
    dict.set("settings.contact_petnames.empty", "尚未保存联系人昵称。");
    dict.set("settings.handle.title", "Handle");
    dict.set("settings.handle.managed_badge", "由你的组织管理");
    dict.set(
        "settings.handle.managed_body",
        "你的 handle 由所属组织管理。本客户端不能直接设置或修改，请通过组织的签发方申请变更。",
    );
    dict.set("settings.handle.issuer_link", "在组织的签发方管理 handle");
    dict.set(
        "settings.handle.issuer_link_unavailable",
        "签发方链接不可用",
    );
    dict.set("settings.theme.light", "浅色");
    dict.set("settings.theme.night", "深色");
    dict.set("settings.theme.system", "跟随系统");
    dict.set("settings.language.title", "语言");
    dict.set("settings.session_diagnostics.title", "会话诊断");
    dict.set("settings.proof_mode.real_ed25519", "真实 Ed25519");
    dict.set("settings.proof_mode.external_signer", "外部 signer");
    dict.set(
        "settings.proof_mode.production",
        "未配置 signer（生产模式）",
    );

    // T5.2 — signer DID / key id / freshness panel
    dict.set("settings.signer.label", "活跃签名者");
    dict.set("kanban.remove_from_board", "从当前看板移出");
    dict.set("kanban.archive_action", "归档");
    dict.set("kanban.title_pending", "标题待同步");
    dict.set("kanban.title_before_join", "加入前的加密标题不可读");
    dict.set("kanban.card.draft", "草稿");
    dict.set(
        "kanban.card.draft_hint",
        "已在本地排队;正在等待服务器确认该卡片。",
    );
    dict.set(
        "kanban.archive_draft_blocked",
        "该卡片仍是本地草稿;请等待同步完成后再归档。",
    );
    dict.set("kanban.archive_board_action", "归档看板");
    dict.set(
        "kanban.direct_conversation_unavailable",
        "私聊不支持看板或列表，请在协作 Realm 中创建。",
    );
    dict.set("kanban.archive_board_pending", "正在归档看板及其全部卡片…");
    dict.set("kanban.archive_board_done", "看板已归档;卡片已级联归档。");
    dict.set("kanban.archive_board_confirm_title", "归档此看板？");
    dict.set(
        "kanban.archive_board_confirm_scope",
        "这将归档该看板及其 {lists} 个活动列表和 {cards} 张活动卡片。",
    );
    dict.set(
        "kanban.archive_board_confirm_recover",
        "已归档的列表和卡片之后可从「已归档」区恢复。",
    );
    dict.set("kanban.archive_board_confirm_confirm", "归档看板");
    dict.set("kanban.archive_board_confirm_cancel", "取消");
    dict.set("kanban.archive_list_confirm_title", "归档此列表？");
    dict.set(
        "kanban.archive_list_confirm_body",
        "归档「{title}」后，该列表及其 {cards} 张活动卡片将从看板中隐藏，可从「已归档列表」区恢复。",
    );
    dict.set("kanban.archive_list_confirm_confirm", "归档列表");
    dict.set("kanban.archive_list_confirm_cancel", "取消");
    dict.set("kanban.restore_action", "恢复");
    dict.set("kanban.archived_lists_header", "已归档列表");
    dict.set("kanban.list_actions", "列表操作");
    dict.set("realm.content_actions", "「{title}」的操作");
    dict.set("realm.move_up_personal", "在我的列表中上移");
    dict.set("realm.move_down_personal", "在我的列表中下移");
    dict.set("kanban.board_actions", "看板操作");
    dict.set("realm.navigation.switch_content", "切换看板或聊天");
    dict.set("realm.navigation.choose_content", "选择看板或聊天");
    dict.set("realm.navigation.previous_page", "上一页");
    dict.set("realm.navigation.next_page", "下一页");
    dict.set("kanban.archive.menu", "归档");
    dict.set("kanban.cleared_cards", "已从本看板移出");
    dict.set("kanban.place_here", "放入此列表");
    dict.set("kanban.archive.open", "已归档内容");
    dict.set("kanban.archive.empty", "此看板还没有已归档的卡片或列表。");
    dict.set("kanban.archived_lists_empty", "暂无已归档列表。");
    dict.set("kanban.archived_cards_header", "已归档卡片");
    dict.set("kanban.archived_cards_empty", "暂无已归档卡片。");
    // Directory view

    // Recovery view
    dict.set("recovery.recovery_key_section", "恢复密钥（24 词）");

    // Confirm the recovery key upload status after saving offline (`views/recovery/upload.rs`).
    dict.set(
        "recovery.upload.publishing",
        "恢复密钥已确认——正在发布恢复策略和加密备份…",
    );
    dict.set(
        "recovery.upload.backed_up",
        "恢复密钥已创建，恢复策略和加密的账户备份已保存。请把 24 个词写下来——这是在新设备上恢复的唯一方式。",
    );
    dict.set(
        "recovery.upload.device_unauthorized",
        "此设备无权设置账户恢复密钥。请从你已在使用的设备上授权，或使用现有的 24 词恢复密钥进行恢复。",
    );
    dict.set(
        "recovery.upload.unreachable",
        "无法连接服务器以设置恢复(未做任何更改):{error}。请重试。",
    );

    // Recovery panel (`views/recovery/panel.rs`) — headers, buttons,
    // status lines, and backup-history copy.
    dict.set("recovery.panel.aria_label", "恢复与密钥备份");
    dict.set("recovery.panel.options", "恢复选项");
    dict.set(
        "recovery.panel.overview_help",
        "恢复密钥（24 个词）是唯一的恢复凭证。Arkret 不会在服务器上保存它；备份在上传前就在本设备完成加密。新设备只有在你的恢复策略接受其证明后才会获得授权。",
    );
    dict.set(
        "recovery.panel.status.publishing",
        "正在发布已确认的恢复密钥…",
    );
    dict.set("recovery.panel.status.write_down", "现在就写下这些词");
    dict.set("recovery.panel.status.accepted", "恢复密钥已确认 ✓");
    dict.set(
        "recovery.panel.status.unconfirmed",
        "服务器上已有备份——本设备尚未确认",
    );
    dict.set("recovery.panel.status.not_set", "未设置 ⚠");
    dict.set(
        "recovery.panel.detail.publishing",
        "离线副本已确认，正在保存恢复策略和第一份加密备份。",
    );
    dict.set(
        "recovery.panel.detail.custody",
        "先写下这些词，然后重新输入，之后才会发布任何内容。",
    );
    dict.set(
        "recovery.panel.detail.confirmed",
        "恢复密钥已在此设备上确认",
    );
    dict.set("recovery.panel.detail.accepted_at", "确认于 {when}");
    dict.set(
        "recovery.panel.detail.material_elsewhere",
        "已存在确认的恢复密钥，但本设备不保存这些词。",
    );
    dict.set(
        "recovery.panel.detail.generate_cta",
        "生成一个以启用跨设备恢复",
    );
    dict.set("recovery.panel.protects_title", "保护内容");
    dict.set("recovery.panel.protects_value", "加密历史");
    dict.set(
        "recovery.panel.protects_hint",
        "你的加密密钥和自己的内容，自动备份",
    );
    dict.set("recovery.panel.keep_offline", "离线保存");
    dict.set("recovery.panel.badge_not_backed_up", "尚未备份");
    dict.set("recovery.panel.badge_backed_up", "已备份");
    dict.set(
        "recovery.panel.key_help",
        "这是账号唯一的恢复凭证。生成后，这 24 个词会保护你的加密密钥并上传一份加密备份；此后你自己的内容会自动备份。这些词永远不会离开本设备（本地只保存指纹）,Arkret 无法替你找回，请务必写下来。丢失它们意味着加密历史无法恢复。",
    );
    dict.set(
        "recovery.panel.publishing_title",
        "正在发布恢复策略和加密备份…",
    );
    dict.set(
        "recovery.panel.publishing_hint",
        "在写入成功或你重试之前，确认的词只保留在内存中。",
    );
    dict.set("recovery.panel.not_generated", "尚未生成");
    dict.set(
        "recovery.panel.not_generated_hint",
        "生成一个，新设备才能解开你的加密备份。",
    );
    dict.set(
        "recovery.panel.write_down_title",
        "现在就把这 24 个词写下来。",
    );
    dict.set(
        "recovery.panel.write_down_body",
        "从屏幕上清除之前，请在下方重新输入保存的词。",
    );
    dict.set("recovery.panel.confirm_label", "重新输入保存的恢复密钥");
    dict.set(
        "recovery.panel.confirm_placeholder",
        "输入或粘贴你保存的 24 个词",
    );
    dict.set(
        "recovery.panel.confirm_hint",
        "明文被清除前，词必须完全匹配。如果某个词错了，检查会告诉你要修正的位置——无需重新生成。",
    );
    dict.set(
        "recovery.panel.plaintext_cleared",
        "这些词已不在内存中。更换恢复密钥需要走分阶段交接流程。",
    );
    dict.set("recovery.panel.rotation_guard_title", "已禁用直接更换。");
    dict.set(
        "recovery.panel.rotation_guard_body",
        "新的恢复密钥必须通过两步交接流程激活，所有受保护的备份都要重新加密后，旧密钥才会被吊销。",
    );
    dict.set("recovery.panel.last_accepted", "最近确认");
    dict.set("recovery.panel.rotate_hint", "只能通过分阶段交接流程更换");
    dict.set("recovery.panel.fingerprint", "指纹");
    dict.set("recovery.panel.fingerprint_hint", "仅保存在本地，从不上传");
    dict.set(
        "recovery.panel.goto_devices_title",
        "先在你已使用的设备上授权此设备，然后回来生成密钥。",
    );
    dict.set("recovery.panel.goto_devices", "打开设备设置");
    dict.set(
        "recovery.panel.regenerate_title_fresh",
        "丢弃当前显示的词并准备新的恢复密钥。",
    );
    dict.set(
        "recovery.panel.regenerate_title_guard",
        "直接更换不安全，请使用分阶段交接。",
    );
    dict.set(
        "recovery.panel.regenerate_title_default",
        "在本地生成这些词；重新输入之前不会发布任何内容。",
    );
    dict.set("recovery.panel.generate_failed", "生成失败:{error}");
    dict.set(
        "recovery.panel.generated_status",
        "把词离线写下来并重新输入。尚未发布任何恢复密钥。",
    );
    dict.set("recovery.panel.publishing_button", "发布中…");
    dict.set("recovery.panel.start_over", "改用新密钥重新开始");
    dict.set("recovery.panel.generate", "生成");
    dict.set("recovery.panel.handoff_required", "需要分阶段交接");
    dict.set(
        "recovery.panel.copy_title",
        "把 24 词恢复密钥复制到剪贴板。",
    );
    dict.set("recovery.panel.copied", "✓ 已复制！");
    dict.set("recovery.panel.copy", "复制");
    dict.set("recovery.panel.retry_title", "清空输入并重新输入保存的词。");
    dict.set("recovery.panel.retry", "清除并重试");
    dict.set(
        "recovery.panel.clear_live_title",
        "发布恢复密钥前，请先确认离线副本。",
    );
    dict.set(
        "recovery.panel.custody_confirmed",
        "离线副本已确认。正在发布恢复策略和第一份加密备份…",
    );
    dict.set(
        "recovery.panel.metadata_save_failed",
        "恢复密钥已被接受，但保存本地元数据失败。",
    );
    dict.set(
        "recovery.panel.accepted_done",
        "恢复密钥已确认；这些词已从内存清除。请妥善保管离线副本。",
    );
    dict.set(
        "recovery.panel.retry_extra",
        " 如果保存的副本一直校验失败，请改用新密钥重新开始。",
    );
    dict.set(
        "recovery.panel.word_count",
        "你输入了 24 个词中的 {entered} 个。请补全后再次确认。{extra}",
    );
    dict.set(
        "recovery.panel.word_mismatch",
        "第 {index} 个词与显示的密钥不一致。修正后再次确认。{extra}",
    );
    dict.set("recovery.panel.confirm_publish", "确认保管并发布");
    dict.set("recovery.panel.history_title", "高级 · 备份历史");
    dict.set("recovery.panel.history_subtitle", "仅服务器端加密副本");
    dict.set(
        "recovery.panel.history_help",
        "显示服务器上加密备份的创建时间。备份内容保持加密，不会在此显示。",
    );
    dict.set("recovery.panel.fetching", "正在获取备份时间…");
    dict.set("recovery.panel.fetch_failed", "备份时间:{error}");
    dict.set("recovery.panel.loading", "加载中…");
    dict.set("recovery.panel.next_page", "下一页");
    dict.set(
        "recovery.panel.partial_page",
        "当前仅显示这一页备份，后面还有更多。清空列表后可从第一页重新读取。",
    );
    dict.set("recovery.panel.refresh", "刷新备份时间");
    dict.set(
        "recovery.panel.clear_title",
        "只清除本地面板，不会删除服务器备份。",
    );
    dict.set(
        "recovery.panel.cleared",
        "已清除本地备份历史。服务器备份未被删除。",
    );
    dict.set("recovery.panel.clear", "清除面板");
    dict.set(
        "recovery.panel.no_backups",
        "未找到服务器上的加密备份。恢复策略状态会单独检查。",
    );
    dict.set("recovery.panel.not_loaded", "尚未加载备份时间。");
    dict.set(
        "recovery.panel.inventory_empty",
        "已从服务器加载 0 条备份时间。恢复策略状态与加密备份清单分开检查。",
    );
    dict.set(
        "recovery.panel.inventory_loaded",
        "已加载 {count} 条备份时间。最近备份:{latest}",
    );
    dict.set("recovery.panel.last_backup", "最近备份");
    dict.set("recovery.panel.backups_found", "发现的备份");
    dict.set("recovery.panel.snapshots", "加密快照");
    dict.set("recovery.panel.backup_times", "备份时间");
    dict.set("recovery.panel.total", "共 {total} 条");
    dict.set("recovery.panel.latest", "最新");
    dict.set(
        "recovery.panel.older_hidden",
        "另有 {count} 条较早的备份时间被隐藏",
    );
    dict.set(
        "recovery.panel.writeback_title",
        "高级 · 恢复成功后会发生什么",
    );
    dict.set("recovery.panel.writeback_subtitle", "按恢复方式留证");
    dict.set(
        "recovery.panel.writeback_body",
        "完整的恢复会让新设备生成自己的密钥、向当前恢复策略出示证明、记录恢复回执、完成自身授权，然后解开你的加密历史备份。备份历史仍显示在上方；策略证明和设备授权是后续的独立步骤。",
    );
    dict.set("device_authorization.title", "授权此设备");
    dict.set(
        "device_authorization.subtitle",
        "请在另一台已授权设备上确认",
    );
    dict.set(
        "device_authorization.description",
        "此浏览器已登录,但尚未被信任来处理加密数据。请在此发起授权请求——你已信任的设备通常会自动弹出确认提示。",
    );
    dict.set(
        "device_authorization.approve_step_existing_title",
        "在已有设备上",
    );
    dict.set(
        "device_authorization.approve_step_existing_body",
        "在确认提示中比对 8 位验证码，然后批准。如果没有弹出提示，请打开“设置 → 设备 → 添加设备”并刷新待审批请求。",
    );
    dict.set(
        "device_authorization.approve_step_new_title",
        "在此浏览器上",
    );
    dict.set(
        "device_authorization.approve_step_new_body",
        "保持审批请求页面打开。在另一台设备批准后，回到这里检查状态。",
    );
    dict.set(
        "device_authorization.limitation",
        "批准前，加密历史和安全敏感操作仍不可用。你可以先以受限模式继续，并随时回来完成此步骤。",
    );
    dict.set("device_authorization.open_pairing", "开始设备审批");
    dict.set("device_authorization.dismiss", "以受限模式继续");
    dict.set("device_authorization.reopen", "授权此设备");
    dict.set("mls_unlock.title", "恢复加密密钥");
    dict.set("mls_unlock.subtitle", "设备授权与密钥恢复是两个独立步骤");
    dict.set(
        "mls_unlock.description",
        "此设备已获授权，但账户加密密钥或历史材料仍待恢复。批准设备本身不会恢复这些秘密。",
    );
    dict.set("mls_unlock.approve_step_existing_title", "设备审批已完成");
    dict.set(
        "mls_unlock.approve_step_existing_body",
        "请勿为此设备重复创建配对请求。批准允许登录，但不能替代账户密钥恢复或 MLS 入群。",
    );
    dict.set("mls_unlock.approve_step_new_title", "在此浏览器上");
    dict.set("mls_unlock.approve_step_new_body", "在下方使用恢复密钥恢复既有账户密钥。发送新的加密内容还需要此设备已接受的 MLS 成员资格和持久化的本地状态。");
    dict.set(
        "mls_unlock.loading_hint",
        "批量恢复加密 Realm 可能需要几秒钟，请保持此标签页打开。",
    );
    dict.set("mls_unlock.limitation", "你可以稍后恢复。如果缺少账户加密 root，新加密内容和 MLS 初始化也会受阻，不只是旧历史不可读。");
    dict.set("mls_unlock.show_recovery_key", "改用恢复密钥");
    dict.set("mls_unlock.hide_recovery_key", "隐藏恢复密钥");
    dict.set("mls_unlock.recovery_fallback_hint", "24 词恢复密钥在校验通过后解锁既有账户加密备份；它不会克隆另一台设备，也不能跳过 MLS 入群。");
    dict.set("mls_unlock.placeholder", "24 词恢复密钥");
    dict.set("mls_unlock.button_idle", "用密钥解锁");
    dict.set("mls_unlock.button_busy", "正在解锁…");
    dict.set("mls_unlock.dismiss", "稍后恢复");
    dict.set("mls_unlock.reopen", "恢复加密密钥");
    dict.set(
        "mls_unlock.status.enter_passphrase",
        "输入 24 词恢复密钥以解锁加密历史。",
    );
    dict.set(
        "mls_unlock.status.invalid_recovery_key",
        "请完整输入创建备份时显示的 24 个恢复词。",
    );
    dict.set("mls_unlock.status.fetching", "正在查找加密历史备份…");
    dict.set(
        "mls_unlock.history.verified",
        "个人历史已核验，已恢复原件数",
    );
    dict.set("mls_unlock.history.pending", "个人历史仍待恢复。");
    dict.set("settings.personal_history.title", "换设备后的个人历史");
    dict.set(
        "settings.personal_history.unavailable_blob",
        "无法读取个人原件 {event} 所需的 Blob {blob}。",
    );
    dict.set(
        "settings.personal_history.unavailable_root",
        "无法恢复个人原件 {event} 所需的根 {root}。",
    );
    dict.set(
        "settings.personal_history.unavailable_original",
        "未能读取个人原件 {event}。",
    );
    dict.set(
        "settings.personal_history.preparing",
        "替换设备已获授权。归属站正在核对恢复清单。",
    );
    dict.set(
        "chat.roster_history.progress",
        "历史名册核对中（{verified}/{total} 条原件）",
    );
    dict.set(
        "chat.roster_history.frozen",
        "群名册核验未能确认或发现冲突，已暂停本群收发。请完成安全修复后再继续。",
    );
    dict.set("settings.personal_history.progress", "替换设备已获授权。本机已核验并保存 {restored}/{total} 条本人 PCR 原件。安全收尾需逐项核对清单中的 {groups} 个群。");
    dict.set("settings.personal_history.restore", "用恢复词取回历史");
    dict.set("settings.personal_history.refresh", "重新核对进度");
    dict.set(
        "settings.personal_history.cleanup_done",
        "已核对所有群并提交安全收尾检查点。",
    );
    dict.set(
        "settings.personal_history.cleanup_pending",
        "逐群安全收尾待完成。",
    );
    dict.set("mls_unlock.status.restoring_prefix", "正在恢复");
    dict.set(
        "mls_unlock.status.restoring_suffix",
        "个加密备份，可能需要几秒钟。",
    );
    dict.set(
        "mls_unlock.status.checkpoint_unlocked",
        "账户加密密钥已解锁。历史恢复和 MLS 成员资格仍需分别验证。",
    );
    dict.set("mls_recovery_missing.aria_label", "此设备尚未拿到加密密钥");
    dict.set(
        "mls_recovery_missing.title",
        "此设备还没有这个 Realm 的密钥",
    );
    dict.set("mls_recovery_missing.subtitle", "当前无法在此打开加密内容");
    dict.set(
        "mls_recovery_missing.description",
        "此 Realm 采用端到端加密,这台设备还没有打开它的密钥。如果你刚加入,密钥会自动送达——刷新页面或等待同步完成;你加入之前的消息在任何设备上都无法打开。要恢复自己旧设备上的内容,请到 设置 → 恢复 设置恢复密钥。",
    );
    dict.set("mls_recovery_missing.button_dismiss", "关闭");

    // One-time account MLS secret backup prompt, mirroring mls_unlock.
    dict.set("mls_backup.aria_label", "备份加密历史");
    dict.set("mls_backup.title", "保护你的加密历史");
    dict.set("mls_backup.subtitle", "24 个恢复词");
    dict.set(
        "mls_backup.description",
        "你已在使用加密，但账号还没有加密历史恢复备份。创建一个 24 词恢复密钥后，新浏览器或新设备才能恢复同一份加密历史。",
    );
    dict.set(
        "mls_backup.description_existing",
        "你已在使用加密，但账号还没有加密历史恢复备份。请使用已经保存的 24 词恢复密钥来加密并上传备份。",
    );
    dict.set(
        "mls_backup.warning.passphrase_loss",
        "24 个恢复词出现后请立即保存。Arkret 不会保存它们；遗失后，已设置好的设备仍可继续使用，但新设备无法恢复这份加密历史。",
    );
    dict.set(
        "mls_backup.warning.existing_key",
        "恢复密钥不会上传；它只在本设备本地用于加密备份，然后才上传密文。",
    );
    dict.set("mls_backup.button_idle", "创建恢复密钥");
    dict.set("mls_backup.button_existing", "用恢复密钥备份");
    dict.set("mls_backup.button_retry", "重试备份");
    dict.set("mls_backup.button_busy", "正在备份…");
    dict.set("mls_backup.button_dismiss", "稍后提醒");
    dict.set("mls_backup.button_done", "完成");
    dict.set("mls_backup.copy_key", "复制");
    dict.set("mls_backup.copy_key_done", "已复制 ✓");
    dict.set("mls_backup.download_key", "下载 .txt");
    dict.set("mls_backup.existing_key_label", "恢复密钥（24 词）");
    dict.set(
        "mls_backup.existing_key_placeholder",
        "输入你已经保存的 24 词恢复密钥",
    );
    dict.set(
        "mls_backup.existing_key_hint",
        "启用加密历史备份前，需要确认你仍然持有离线恢复密钥。",
    );
    dict.set("mls_backup.generated_key_label", "你的 24 词恢复密钥");
    dict.set(
        "mls_backup.generated_key_warning",
        "请现在保存这些词。关闭此提示后它们将不再显示。",
    );
    dict.set("mls_backup.status.uploading", "正在加密并上传备份…");
    dict.set(
        "mls_backup.status.created",
        "备份已创建。请立即保存这 24 个恢复词。",
    );
    dict.set("mls_backup.status.generate_failed", "恢复密钥生成失败：");
    dict.set(
        "mls_backup.status.invalid_recovery_key",
        "请输入完整的 24 词恢复密钥。",
    );

    // X11.1 - persisted MLS recovery key setup section.
    dict.set("settings.mls_recovery.title", "加密历史恢复");
    dict.set("settings.mls_recovery.status.loading", "正在检查备份状态…");
    dict.set(
        "settings.mls_recovery.status.no_local_secret",
        "尚未使用加密——在你发送加密消息或写入加密看板之前，没有可备份的内容。",
    );
    dict.set(
        "settings.mls_recovery.status.backed_up",
        "已备份——可使用你的 24 词恢复密钥恢复加密历史。",
    );
    dict.set(
        "settings.mls_recovery.status.not_backed_up",
        "未备份——请创建 24 词恢复密钥，以便新浏览器或新设备能够恢复你的加密历史。",
    );
    dict.set("settings.mls_recovery.submit", "创建 / 替换恢复词");
    dict.set(
        "settings.mls_keypackages.refill_description",
        "若邀请无法送达此设备，可手动发布一批有界的新 MLS KeyPackage。",
    );
    dict.set(
        "settings.mls_keypackages.refill_button",
        "检查并补充 KeyPackage",
    );
    dict.set(
        "settings.mls_keypackages.refill_busy",
        "正在检查本地 MLS KeyPackage 库存…",
    );
    dict.set(
        "settings.mls_keypackages.refill_done",
        "KeyPackage 维护完成，本次发布：",
    );
    dict.set(
        "settings.mls_keypackages.refill_failed",
        "MLS KeyPackage 补充失败：",
    );

    // Space-admin view
    dict.set("realm_admin.members", "成员");
    dict.set("realm_admin.access", "访问控制");

    // Chat / Discussion view
    dict.set("chat.users_header", "用户");
    dict.set("chat.settings_header", "设置");
    dict.set("chat.create_matching_card", "创建关联卡片");
    dict.set("kanban.ui.no_boards", "暂无看板");
    dict.set("chat.move", "移动聊天");
    dict.set("chat.chats", "聊天");
    dict.set("chat.no_chats", "暂无聊天");
    dict.set(
        "chat.personal_order",
        "拖动排列你的侧栏聊天，顺序仅对你的账号生效。",
    );
    dict.set(
        "realm.navigation_order_pending",
        "顺序已保存在当前设备，重新打开导航可重试同步到你的账号服务器。",
    );
    dict.set("realm.navigation_order_reset", "使用 Realm 默认顺序");
    dict.set("realm.navigation_order_personal", "我的顺序");
    dict.set("realm.navigation_order_default", "Realm 默认顺序");
    dict.set("chat.new_chat", "新建聊天");
    dict.set("chat.label.title", "标题");
    dict.set("chat.label.summary", "概述");
    dict.set("chat.call.voice", "发起 Realm 语音通话");
    dict.set("chat.call.video", "发起 Realm 视频通话");
    // T7.2 watch-level quick switch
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
    // T7.3 handle reassignment context
    dict.set("chat.binding_context.details", "显示服务绑定");
    // T7.4 E2EE state
    dict.set("chat.crypto.decrypting", "解密中…");
    dict.set("chat.crypto.key_missing", "尚未收到密钥");
    dict.set(
        "chat.crypto.key_missing_hint",
        "正在等待 Welcome 消息或已授权的历史密钥源响应。",
    );
    dict.set("chat.crypto.needs_verification", "正在验证发送方身份…");
    // T6: human-readable copy for late-recovery rejections; the raw
    // protocol reason code is only surfaced via the element tooltip.
    // T7.5 layout adjustments
    dict.set("chat.tabs.settings", "设置");
    dict.set("chat.tabs.members", "成员");
    dict.set("chat.button.create", "创建");
    dict.set("chat.button.reply", "回复");
    dict.set("moderation.reason.spam", "垃圾信息");
    dict.set("moderation.reason.harassment", "骚扰");
    dict.set("moderation.reason.hate_speech", "仇恨言论");
    dict.set("moderation.reason.nsfw", "色情内容");
    dict.set("moderation.reason.illegal", "违法内容");
    dict.set("moderation.reason.misinformation", "虚假信息");
    dict.set("moderation.reason.other", "其他");
    dict.set("chat.button.react", "回应");
    dict.set("chat.reaction.review_remove", "审核移除表态");
    dict.set("chat.reaction.confirm_remove", "移除这条精确表态");
    dict.set("chat.button.redact", "撤回");
    // Member visual identity (member.badge.*)
    dict.set("member.badge.agent", "智能体");
    // Composer drag-and-drop attachments (A6.2)
    dict.set(
        "compose.drop_zone.hint",
        "将文件拖放到此处以附加,或点击「附加」",
    );
    dict.set("compose.upload_progress", "上传中…");
    dict.set(
        "compose.draft_storage_error",
        "此设备未能保存草稿。请保持聊天打开，直到存储恢复可用。",
    );
    dict.set("compose.upload_error", "上传失败");
    // Message write-status revision counter (edit history).
    dict.set("chat.message.revised", "已修订");
    dict.set("chat.message.write_status", "这条消息已被编辑");
    dict.set("chat.message.private_sidecar.label", "私密 Sidecar");
    dict.set(
        "chat.message.private_sidecar.tooltip",
        "仅你和此 Sidecar 中符合条件的个人 Agent 可以看到这条消息。",
    );
    // Offline send outbox.
    dict.set(
        "chat.outbox.queued_offline",
        "离线 - 已排队,重新联网后自动发送。",
    );
    dict.set(
        "chat.outbox.offline_banner",
        "你已离线。消息已排队,重新联网后将自动发送。",
    );
    dict.set("chat.outbox.flushing", "正在发送排队的消息…");
    // Ordinary message send outcomes, one line per registered reason.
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
    // Message shared pin and holder-private saved item actions.
    dict.set("message.shared_pins_syncing", "正在同步共享置顶列表。");
    dict.set("message.shared_pin", "共享钉选");
    dict.set("message.shared_unpin", "取消共享钉选");
    dict.set("message.pin_note", "置顶说明（可选，最多 2048 字）");
    dict.set("message.pin_review", "共享置顶");
    dict.set("message.pin_note_unavailable", "置顶说明暂不可用。");
    dict.set("message.pin_note_loading", "正在读取置顶说明…");
    dict.set("message.shared_pin_pending", "正在共享钉选…");
    dict.set("message.shared_unpin_pending", "正在移除共享钉选…");
    dict.set("message.shared_pinned", "共享钉选已更新。");
    dict.set("message.shared_unpinned", "共享钉选已移除。");
    dict.set("message.private_save", "仅为我保存");
    dict.set("message.private_saved", "已为我保存");
    dict.set("pinned_bar.title", "共享钉选消息");
    dict.set("pinned_bar.scroll_to", "跳转到消息");
    // Actor-private Realm list pinning.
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
    // Actor-private contact list pinning.
    dict.set("contact.pin", "置顶联系人");
    dict.set("contact.unpin", "取消置顶联系人");
    dict.set("contact.pinned", "已置顶联系人");
    dict.set("contact.unpinned", "已取消置顶联系人");
    dict.set("chat.empty.title", "暂无可用讨论 track");
    dict.set(
        "chat.empty.description",
        "该 Space 应该提供默认 Strand 的讨论 track。",
    );
    dict.set("chat.empty.create_button", "创建 Strand");

    // Notification preview text
    dict.set("contacts.state.expired", "已过期");
    dict.set("notifications.runtime_approval.title", "Agent 运行授权审批");
    dict.set(
        "notifications.runtime_approval.body",
        "审查待处理的 Agent 运行密钥请求。",
    );
    dict.set("notifications.default_body", "通知");
    dict.set("notifications.invite_body", "你收到了加入 {realm} 的邀请。");
    // Default titles / actions per notification kind (keys resolved via tr()).
    dict.set("notifications.default_title.invite", "Realm 邀请");
    dict.set("notifications.default_title.reaction", "新表情回应");
    dict.set("notifications.default_title.mention", "有人提到了你");
    dict.set("notifications.default_title.assignment", "分配给你的任务");
    dict.set("notifications.default_title.schedule", "日程已更新");
    dict.set("notifications.default_title.message", "新消息");
    // Watch-level suppression hints (T4.4).
    // Dashboard projection collection labels (keys resolved via tr()).
    dict.set("dashboard.node_kind.realm", "Realm");
    dict.set("dashboard.node_kind.space", "Space");
    dict.set("dashboard.collection.realms_and_spaces", "Realm 与 Space");
    dict.set("dashboard.collection.spaces", "Space");
    dict.set("dashboard.collection.realms", "Realm");
    dict.set(
        "dashboard.collection.recent_realms_and_spaces",
        "最近的 Realm 与 Space",
    );
    dict.set("dashboard.collection.recent_spaces", "最近的 Space");
    dict.set("dashboard.collection.recent_realms", "最近的 Realm");
    dict.set(
        "dashboard.collection.browse_realm_or_space",
        "搜索或加入 Realm 或 Space",
    );
    dict.set("dashboard.collection.browse_space", "搜索或加入 Space");
    dict.set("dashboard.collection.browse_realm", "搜索或加入 Realm");
    dict.set(
        "dashboard.collection.signin_realms_and_spaces",
        "登录后加载 Realm 与 Space",
    );
    dict.set("dashboard.collection.signin_spaces", "登录后加载 Space");
    dict.set("dashboard.collection.signin_realms", "登录后加载 Realm");
    dict.set(
        "dashboard.collection.empty_realms_and_spaces",
        "没有已加载的 Realm 或 Space",
    );
    dict.set("dashboard.collection.empty_spaces", "没有已加载的 Space");
    dict.set("dashboard.collection.empty_realms", "没有已加载的 Realm");
    dict.set(
        "dashboard.collection.empty_help_realms_and_spaces",
        "已连接的服务器尚未返回 Realm 或 Space。",
    );
    dict.set(
        "dashboard.collection.empty_help_spaces",
        "已连接的服务器尚未返回 Space。",
    );
    dict.set(
        "dashboard.collection.empty_help_realms",
        "已连接的服务器尚未返回 Realm。",
    );

    // Verify Device
    // Emoji comparison copy — user-facing text avoids SAS / X25519 jargon;
    // the panel has no technical-details collapse and drops the terms directly.

    // A6.4 - keyboard shortcut help overlay.
    dict.set("shortcuts.title", "键盘快捷键");
    dict.set("shortcuts.list.help", "显示此快捷键面板");
    dict.set("shortcuts.list.dismiss", "关闭当前对话框或菜单");
    dict.set("shortcuts.or", "或");
    dict.set(
        "shortcuts.context_note",
        "快捷键作用于当前焦点区域，文字输入和输入法组合优先。",
    );
    dict.set("shortcuts.group.general", "常用");
    dict.set("shortcuts.group.navigation", "导航");
    dict.set("shortcuts.group.messages", "消息输入");
    dict.set("shortcuts.group.menus", "菜单与提及候选项");
    dict.set("shortcuts.group.formatting", "消息格式 · 需先选中文字");
    dict.set("shortcuts.list.focus_next", "聚焦下一个控件");
    dict.set("shortcuts.list.focus_previous", "聚焦上一个控件");
    dict.set("shortcuts.list.activate", "激活已聚焦的按钮或链接");
    dict.set("shortcuts.list.newline", "插入换行");
    dict.set("shortcuts.list.options", "在候选项之间移动");
    dict.set("shortcuts.list.choose", "选择高亮的候选项");
    dict.set("shortcuts.list.cancel", "关闭候选项或取消");
    dict.set(
        "shortcuts.list.search_typing",
        "搜索全部消息，输入消息时也可使用",
    );
    dict.set("shortcuts.list.bold", "加粗");
    dict.set("shortcuts.list.italic", "斜体");
    dict.set("shortcuts.list.code", "行内代码或代码块");
    dict.set("shortcuts.list.palette", "打开命令面板");
    dict.set("shortcuts.list.palette_mac", "打开命令面板 (macOS)");
    dict.set("shortcuts.list.send", "发送当前消息");
    dict.set("shortcuts.list.send_alias", "发送当前消息（备用键）");
    // Personal blocklist: all visible copy in the settings card comes from the
    // dictionary; Select wire values remain untranslated.
    dict.set("settings.privacy.blocklist.title", "个人屏蔽名单");
    dict.set(
        "settings.privacy.blocklist.description",
        "被屏蔽的对象不会再出现在你各设备的消息和通知中。屏蔽设置仅自己可见，不会改变其他成员看到的内容。",
    );
    dict.set("settings.privacy.blocklist.empty_title", "屏蔽名单为空");
    dict.set(
        "settings.privacy.blocklist.empty_body",
        "你还没有屏蔽任何对象。",
    );
    dict.set("settings.privacy.blocklist.kind.service", "服务");
    dict.set("settings.privacy.blocklist.kind.realm", "空间成员身份");
    dict.set("settings.privacy.blocklist.target.service", "服务身份 ID");
    dict.set(
        "settings.privacy.blocklist.target.realm_actor",
        "空间成员身份 ID",
    );
    dict.set("settings.privacy.blocklist.target.station", "所属站点 ID");
    dict.set("settings.privacy.blocklist.target.realm", "空间 ID");
    dict.set("settings.privacy.blocklist.kind.domain", "域名");
    dict.set("settings.privacy.blocklist.kind.actor", "用户或代理");
    dict.set(
        "settings.privacy.blocklist.applies_summary",
        "适用范围：{surfaces}",
    );
    dict.set(
        "settings.privacy.blocklist.expires_summary",
        "到期时间：{expires}",
    );
    dict.set(
        "settings.privacy.blocklist.reason_summary",
        "原因：{reason}",
    );
    dict.set("settings.privacy.blocklist.unblock", "取消屏蔽");
    dict.set(
        "settings.privacy.blocklist.status.unblocked",
        "已取消屏蔽 {target}",
    );
    dict.set("settings.privacy.blocklist.target_type", "对象类型");
    dict.set(
        "settings.privacy.blocklist.target.actor",
        "账户或代理身份 ID",
    );
    dict.set("settings.privacy.blocklist.target.domain", "目标域名");
    dict.set(
        "settings.privacy.blocklist.invalid.actor",
        "请输入完整的账户或代理身份；账户身份必须包含所属 Station。",
    );
    dict.set(
        "settings.privacy.blocklist.invalid.domain",
        "请输入有效域名，例如 example.com。",
    );
    dict.set("settings.privacy.blocklist.applies_to", "适用范围");
    dict.set(
        "settings.privacy.blocklist.applies_required",
        "请至少选择一个屏蔽范围。",
    );
    dict.set("settings.privacy.blocklist.surface.messages", "消息");
    dict.set("settings.privacy.blocklist.surface.mentions", "提及");
    dict.set("settings.privacy.blocklist.surface.dm", "私信");
    dict.set("settings.privacy.blocklist.surface.calls", "通话");
    dict.set("settings.privacy.blocklist.surface.contacts", "联系人");
    dict.set("settings.privacy.blocklist.surface.applets", "应用");
    dict.set("settings.privacy.blocklist.surface.presence", "在线状态");
    dict.set("settings.privacy.blocklist.surface.notifications", "通知");
    dict.set("settings.privacy.blocklist.surface.directory", "目录");
    dict.set("settings.privacy.blocklist.reason_optional", "原因（可选）");
    dict.set("settings.privacy.blocklist.no_reason", "不填写原因");
    dict.set("settings.privacy.blocklist.expires", "到期时间");
    dict.set("settings.privacy.blocklist.expiry.never", "永久");
    dict.set("settings.privacy.blocklist.expiry.1d", "24 小时");
    dict.set("settings.privacy.blocklist.expiry.7d", "7 天");
    dict.set("settings.privacy.blocklist.expiry.30d", "30 天");
    dict.set("settings.privacy.blocklist.block", "屏蔽对象");
    dict.set("settings.privacy.blocklist.status.added", "已屏蔽 {target}");
    dict.set(
        "settings.privacy.blocklist.status.duplicate",
        "{target} 已在屏蔽名单中",
    );
    // A4b - avatar upload.
    dict.set("settings.avatar.upload", "上传新头像");
    dict.set("settings.avatar.replace_image", "选择其他图片");
    dict.set("settings.avatar.clear", "清除头像");
    dict.set("settings.avatar.uploading", "上传中…");
    dict.set("settings.avatar.processing", "正在准备头像…");
    dict.set("settings.avatar.crop_ready", "调整裁剪后上传。");
    dict.set("settings.avatar.invalid_image", "所选文件不是图片。");
    dict.set("settings.avatar.upload_cropped", "上传裁剪后的头像");
    dict.set("settings.avatar.cancel_crop", "取消裁剪");
    dict.set("settings.avatar.zoom", "缩放");
    dict.set("settings.avatar.pan_x", "水平");
    dict.set("settings.avatar.pan_y", "垂直");
    dict.set("settings.avatar.error", "头像上传失败");
    // A6.1 - global cross-space message search.
    dict.set("realm_search.title", "搜索此 Realm");
    dict.set("realm_search.results", "搜索结果");
    dict.set("realm_search.board", "看板");
    dict.set("realm_search.chat", "聊天");
    dict.set("realm_search.more", "显示更多结果");
    dict.set("realm_search.all_messages", "跨 Realm 搜索消息");
    dict.set("realm_search.back", "返回此 Realm");
    dict.set("search.title", "搜索消息");
    dict.set("search.placeholder", "在所有 Realm 中搜索消息…");
    dict.set("search.results.empty", "输入查询以在所有 Realm 中搜索。");
    dict.set("search.results.loading", "搜索中…");
    dict.set("search.results.error", "搜索失败");
    dict.set("search.no_results", "未找到匹配项。");
    dict.set("shortcuts.list.search", "打开全局消息搜索");
    dict.set("member.block", "屏蔽此用户");
    dict.set("member.block_confirm.title", "屏蔽此用户？");
    dict.set(
        "member.block_confirm.body",
        "其消息将被占位符替代。您可随时在 设置 → 隐私 中取消屏蔽。",
    );
    dict.set("member.block_confirm.confirm", "屏蔽");
    dict.set("message.blocked_user", "[已屏蔽用户]");
    dict.set("message.show_anyway", "仍要查看");

    // A3 (round 28): rich content renderer strings.
    dict.set("content.code.copy", "复制");
    dict.set("content.image.broken", "图片不可用");
    dict.set("content.video.unsupported", "您的浏览器不支持内嵌视频。");
    dict.set("content.audio.unsupported", "您的浏览器不支持内嵌音频。");
    dict.set("content.attachment.download", "下载");

    // T7.1 - friendly product terminology for Chinese.
    dict.set("friendly.identifier.show_technical", "显示技术详情");
    dict.set("friendly.identifier.hide_technical", "隐藏技术详情");

    // Realm is the security boundary (members / policy / federation / E2EE);
    // Space is the container (navigation / boards / lists).
    dict.set("friendly.realm", "Realm");
    dict.set(
        "friendly.realm.description",
        "Realm 统一管理其内部内容的成员、规则、跨服务器共享与加密。",
    );
    dict.set("friendly.space", "空间");
    dict.set(
        "friendly.space.description",
        "空间用于在 Realm 内组织看板、列表与分区。",
    );

    dict.set("feature_gate.loading", "正在检查服务器能力");
    dict.set("feature_gate.loading_body", "正在等待服务器能力描述。");
    dict.set("feature_gate.missing", "缺少的操作或传输绑定：");
    dict.set("profile_gate.title", "此服务器暂不支持该功能");
    dict.set(
        "profile_gate.body",
        "当前服务器尚未提供该视图所需的能力。请尝试其他服务器或联系管理员。",
    );

    dict.set(
        "developer.diagnostics_intro",
        "查看协议版本和最近的事件，排查通信问题。",
    );
    dict.set(
        "diagnostics.intro",
        "此设备观察到的操作与访问审计。展开记录可查看详情。",
    );
    dict.set("diagnostics.filter", "查看");
    dict.set("diagnostics.filter.all", "全部活动");
    dict.set("diagnostics.filter.attention", "待处理与失败");
    dict.set("diagnostics.filter.audit", "访问审计");
    dict.set("diagnostics.search", "搜索事件类型或标识");
    dict.set(
        "diagnostics.count",
        "显示 {shown} / {total} 条记录 · 最新在前",
    );
    dict.set("diagnostics.empty", "没有符合条件的活动");
    dict.set(
        "diagnostics.empty_device",
        "此设备观察到操作和审计事件后，会显示在这里。",
    );
    dict.set("diagnostics.empty_filter", "请调整筛选条件或搜索词。");
    dict.set("diagnostics.more", "加载更多");
    dict.set("diagnostics.observed", "已观察");
    dict.set("diagnostics.unknown", "未知事件");
    dict.set("diagnostics.operation", "操作标识");
    dict.set("diagnostics.realm", "Realm");
    dict.set("diagnostics.target", "目标");
    dict.set("diagnostics.received", "接收时间");
    dict.set("diagnostics.payload", "记录数据");
    dict.set("diagnostics.no_signer", "未配置");
    dict.set("developer.section.events", "原始事件日志");
    dict.set("developer.events.empty", "暂无原始操作记录。");
    dict.set(
        "developer.events.preview",
        "共 {total} 条原始操作记录，按时间从新到旧显示最近 {count} 条。",
    );
    dict.set("developer.section.protocol_version", "协议版本");
    dict.set(
        "developer.protocol_version.description",
        "当前客户端声明的协议版本。",
    );

    // R3 spec sync (b47ff6ec) — Chinese error toast translations.
    dict.set("dashboard.object_state.active", "活跃");
    dict.set("dashboard.object_state.archived", "已归档");
    dict.set("dashboard.object_state.redacted", "已删改");
    dict.set("dashboard.contacts_loading", "正在加载联系人");
    dict.set("dashboard.contacts_unavailable", "联系人暂不可用");
    dict.set("dashboard.active_strands", "活跃 Strand");
    dict.set("dashboard.open_board_view", "打开看板视图");
    dict.set("dashboard.realm_setup", "Realm 设置");
    dict.set("dashboard.ready", "就绪");
    dict.set("dashboard.sign_in", "登录");
    dict.set("dashboard.setup_help", "创建首个 Realm 并设置初始策略");
    dict.set("dashboard.onboarding", "入门设置");
    dict.set("dashboard.onboarding_steps", "4 个步骤");
    dict.set("dashboard.onboarding_help", "身份、设备与恢复设置");
    dict.set("dashboard.recent_strands", "最近的 Strand");
    dict.set("dashboard.strand_title", "标题");
    dict.set("dashboard.strand_space", "Space");
    dict.set("dashboard.strand_state", "状态");
    dict.set("dashboard.strand_updated", "更新时间");
    dict.set("dashboard.strands_empty", "未加载最近的 Strand");
    dict.set("dashboard.strands_signin", "登录以加载最近的 Strand");
    dict.set("dashboard.current_board", "当前看板");
    dict.set("dashboard.recent_activity", "最近活动");
    dict.set("dashboard.activity_empty", "暂无");
    dict.set("dashboard.no_activity", "未加载活动");
    dict.set("dashboard.no_session_activity", "暂无会话活动");
    dict.set("dashboard.activity_sync_help", "同步尚未返回最近的事件。");
    dict.set("dashboard.activity_signin_help", "登录并同步后将显示活动。");
    dict.set("dashboard.client_status", "客户端状态");
    dict.set("dashboard.sync_frontier", "同步前沿");
    dict.set("dashboard.loaded", "已加载");
    dict.set("dashboard.not_connected", "未连接");
    dict.set("dashboard.event_frontier", "事件前沿");
    dict.set("dashboard.station_reported", "Station 已报告");
    dict.set("dashboard.not_loaded", "未加载");
    dict.set("dashboard.queued_writes", "排队的写入");
    dict.set("dashboard.local_replay_queue", "本地重放队列");
    dict.set("dashboard.advanced_diagnostics", "高级诊断");
    dict.set("dashboard.checking_health", "正在检查运行状况");
    dict.set("dashboard.run_health_checks", "检查运行状况");
    dict.set(
        "dashboard.health_help",
        "更换 Station 后请运行检查。协作从 Space 开始，运行检查可在此查看。",
    );
    dict.set("dashboard.realm_remark", "备注");
    dict.set(
        "dashboard.client_status_help",
        "运行状态仍然可见，独立工具页不再列在主导航中。",
    );
    dict.set("dashboard.snapshot_lower_trust", "信任较低");
    dict.set("dashboard.snapshot_degraded", "降级");
    dict.set("dashboard.open_board", "打开看板");
    dict.set(
        "dashboard.contacts_delta",
        "待处理 {pending} · 私聊 {direct}",
    );
    dict.set("dashboard.notification_kind.message", "消息");
    dict.set("dashboard.notification_kind.mention", "提及");
    dict.set("dashboard.notification_kind.reply", "回复");
    dict.set("dashboard.notification_kind.assignment", "分配");
    dict.set("dashboard.notification_kind.schedule", "日程");
    dict.set("dashboard.notification_kind.invite", "邀请");
    dict.set("dashboard.notification_kind.reaction", "回应");
    dict.set("dashboard.notification_kind.policy", "策略");
    dict.set("dashboard.notification_kind.call", "通话");
    dict.set("dashboard.notification_kind.applet", "小应用");
    dict.set("dashboard.notification_kind.agent", "Agent");
    dict.set("dashboard.notification_kind.moderation", "管理");
    dict.set("dashboard.notification_kind.system", "系统");
    dict.set("dashboard.health.describe", "服务说明");
    dict.set("dashboard.health.sync", "同步");
    dict.set("dashboard.health.identity", "身份");
    dict.set("dashboard.health.api", "API");
    dict.set("dashboard.health.service", "{service} v{version}");
    dict.set("dashboard.health.profiles", "{count} 个配置档");
    dict.set("dashboard.health.error", "错误：{error}");
    dict.set("search.index", "搜索索引");
    dict.set("search.back", "返回首页");
    dict.set("search.no_body", "<无正文>");
    dict.set("search.open_task", "打开任务");
    dict.set("search.open_message", "打开消息");
    dict.set("search.open", "打开");
    dict.set(
        "search.account_unavailable",
        "当前账号不可用。请重新登录后搜索。",
    );
    dict.set("search.kind.message", "消息");

    dict.set("login.create_identity", "第一次使用？创建账号");
    dict.set("login.connection.changed", "服务器连接已变更");
    dict.set("login.connection.identity_changed", "服务器身份已变更");
    dict.set("login.connection.domain_changed", "信任域已变更");
    dict.set("login.connection.provider_changed", "登录提供方已变更");
    dict.set(
        "login.connection.warning",
        "请核对以下变更，确认后继续登录。",
    );
    dict.set("login.connection.details", "连接详情");
    dict.set("login.connection.server", "服务器：{url}");
    dict.set("login.connection.previous", "原值");
    dict.set("login.connection.new", "新值");
    dict.set("login.connection.keep", "保留原连接");
    dict.set("login.connection.trust", "信任并继续登录");
    dict.set("login.retry_verification", "重试验证");
    dict.set("login.connection.field.identity", "服务器身份");
    dict.set("login.connection.field.trust_domain", "信任域");
    dict.set("login.connection.field.sign_in_service", "登录服务");
    dict.set("login.connection.field.origin", "来源");
    dict.set("login.connection.field.url", "地址");
    dict.set("login.connection.field.method", "登录方式");
    dict.set("login.connection.field.type", "类型");
    dict.set("login.connection.field.issuer", "签发方");
    dict.set("login.connection.field.provider", "提供方");
    dict.set(
        "login.connection.field.provider_discovery",
        "提供方发现地址",
    );
    dict.set("login.connection.field.client", "客户端");
    dict.set("login.connection.field.permissions", "权限");
    dict.set("login.connection.field.grant_exchange", "授权交换");
    dict.set(
        "login.connection.field.identity_binding_methods",
        "身份绑定方式",
    );
    dict.set(
        "login.connection.field.numbered_method",
        "登录方式 {index}（{method}）",
    );
    dict.set("applets.region", "小程序注册表与桥接错误");
    dict.set("applets.registry", "小程序注册表");
    dict.set("applets.registry_help", "规范 extensions/applet-integration.md 第 2 节：注册来自已验证签名的小程序包。注册表列出本地操作日志已观察到的每条 ak.applet.registration。");
    dict.set("applets.registry_empty", "暂无登记记录。");
    dict.set("applets.bridge_errors", "桥接错误");
    dict.set("applets.bridge_errors_empty", "尚未观察到桥接错误。");
    dict.set("applets.audit.title", "授权与撤销审计");
    dict.set("applets.audit.applet", "小程序");
    dict.set("applets.audit.service", "Service");
    dict.set("applets.audit.scope", "精确范围");
    dict.set("applets.audit.attempt", "请求标识");
    dict.set("applets.audit.requested", "包请求的权限");
    dict.set("applets.audit.approved", "管理员批准的操作");
    dict.set("applets.audit.receipt", "服务器回执");
    dict.set("applets.audit.install_id", "安装记录");
    dict.set("applets.audit.registration", "注册原件引用");
    dict.set("applets.audit.epoch", "注册周期");
    dict.set("applets.audit.accepted_grant", "回执接纳的 Grant");
    dict.set("applets.audit.not_accepted", "未获接纳的 Grant");
    dict.set("applets.audit.rejection", "拒绝范围与原因");
    dict.set("applets.audit.widget", "Widget 策略");
    dict.set("applets.audit.no_policy", "未声明 Widget 策略");
    dict.set(
        "applets.audit.unconfirmed",
        "尚无回执，结果不可确认；可恢复原请求",
    );
    dict.set("applets.audit.mode", "撤销模式");
    dict.set("applets.audit.planned_revoke", "计划撤销的 Grant 与版本");
    dict.set("applets.audit.affected_actor", "受影响主体");
    dict.set("applets.audit.widget_ref", "计划失效的公开 Widget 引用");
    dict.set("applets.audit.operation", "撤销操作");
    dict.set("applets.audit.step", "逐项效果与状态");
    dict.set(
        "applets.audit.review_revoke",
        "撤销计划已就绪。请核对明细后提交原请求。",
    );
    dict.set("applets.audit.read_cut", "已验证的读取基准");
    dict.set("applets.audit.current_registration", "当前注册");
    dict.set("applets.audit.original", "注册原 Event／Commit");
    dict.set("applets.audit.original_grant", "Grant 原 Event／Commit");
    dict.set("applets.audit.subject", "授权主体");
    dict.set("applets.audit.actions", "原件授予的操作");
    dict.set("applets.audit.resources", "原件资源范围");
    dict.set("applets.audit.current_grant", "当前 Grant 生命周期");
    dict.set("applets.audit.original_revoke", "撤销原 Event／Commit");
    dict.set("applets.audit.disclosed", "ownStation 已披露匹配原件");
    dict.set(
        "applets.audit.unknown",
        "不可确认：当前材料缺失、未披露或读取基准已变化",
    );
    dict.set("applets.audit.current", "当前状态与原件");
    dict.set("applets.audit.refresh", "回读当前状态与原件");
    dict.set("applets.audit.resume", "提交／恢复此原请求");
    dict.set(
        "applets.audit.remaining",
        "操作尚未完成，请核对逐项状态；可恢复同一请求。",
    );
    dict.set(
        "applets.audit.received",
        "已收到完成回执；可回读当前状态及原件。",
    );
    dict.set(
        "applets.audit.retryable",
        "请求未取得可确认的结果，已保存原件；可恢复同一请求。",
    );
    dict.set(
        "applets.audit.receipt_notice",
        "回执与本地请求仅供追踪。当前权限以回读为准；Grant 生命周期不代表全部条件均允许操作。",
    );
    dict.set(
        "applets.audit.empty",
        "此账号在此精确范围暂无本地安装或撤销请求记录。",
    );
    dict.set(
        "applets.audit.manager",
        "已验证私有材料中的 Bot／Ghost 管理绑定",
    );
    dict.set("applets.audit.actor_registration", "主体注册依据");
    dict.set("applets.audit.actor_gate", "主体状态门");
    dict.set("applets.pick_realm", "请选择 Realm");
    dict.set("applets.admin_required", "仅 Realm 管理员可访问");
    dict.set("applets.access_unknown", "暂时无法确认权限");
    dict.set("applets.check_access", "正在确认权限…");
    dict.set("applets.ghost_mode", "Ghost 创建方式");
    dict.set("applets.ghost_off", "关闭");
    dict.set("applets.ghost_controller", "控制者批准");
    dict.set("applets.ghost_policy", "遵循 Realm 策略");
    dict.set("applets.delegate", "允许原生身份委托");
    dict.set("applets.e2ee", "允许加入加密会话");
    dict.set("applets.widget", "允许小组件");
    dict.set("applets.revoke_mode", "撤销范围");
    dict.set("applets.runtime_only", "仅运行权限");
    dict.set("applets.widget_only", "仅小组件");
    dict.set("applets.revoke_all", "整个安装");
    dict.set("applets.prepare", "预览撤销");
    dict.set("applets.existing", "配置已有主体");
    dict.set("applets.actor_did", "主体 DID");
    dict.set("applets.configure_actor", "配置主体");
    dict.set("applets.configuration_request_id", "配置请求");
    dict.set("applets.signatures", "审批签名（JSON）");
    dict.set("applets.export_review", "导出审批请求");
    dict.set("applets.registration_event", "注册事件 JSON");
    dict.set("applets.recheck", "重新检查");
    dict.set("applets.import", "导入 JSON");
    dict.set("applets.managed_member", "小程序托管");
    dict.set(
        "applets.bridge_boundary",
        "外部桥接 · Arkret 加密保护到桥接端为止",
    );
    dict.set("applets.active_grants", "有效授权");
    dict.set("applets.grant_unknown", "授权状态待确认");
    dict.set("applets.no_grants", "无有效授权");
    dict.set("applets.installed", "已观察到的小程序 Service");
    dict.set("applets.close_install", "关闭安装表单");
    dict.set("applets.open_install", "+ 安装小程序");
    dict.set("applets.manifest_placeholder", "小程序包或安装材料 JSON");
    dict.set("applets.actions_placeholder", "获批操作，以逗号或换行分隔");
    dict.set("applets.allow_ghost", "允许由小程序管理的 Ghost Actor");
    dict.set("applets.preview_plan", "预览计划");
    dict.set("applets.install", "安装小程序");
    dict.set(
        "applets.installed_empty",
        "此 Realm 尚未观察到小程序 Service。",
    );
    dict.set("applets.trace_events", "查看事件追踪");
    dict.set("applets.revoke_scope", "卸载目标");
    dict.set("applets.bot_name", "Bot 显示名称（可选）");
    dict.set("applets.create_bot", "创建 Bot");
    dict.set(
        "applets.configure_accepted",
        "Bot 创建已获接纳，密钥与设备由 Applet 管理。",
    );
    dict.set("applets.configure_denied", "配置请求已被拒绝。");
    dict.set("applets.configure_cancelled", "配置请求已取消。");
    dict.set(
        "applets.configure_pending",
        "此请求尚未结束。请查询原请求结果后再创建下一个。",
    );
    dict.set("applets.configure_recover", "查询原请求结果");
    dict.set("applets.configure_cancel", "取消此请求");
    dict.set("applets.configure_retry", "重试原请求");
    dict.set("applets.uninstall", "卸载");
    dict.set("applets.trace_empty", "尚未观察到此小程序的事件。");
    dict.set("applets.registered_count", "已注册 {count} 个");
    dict.set("applets.operation_id", "操作标识 {value}");
    dict.set("applets.trace_title", "问责事件追踪 — {value}");
    dict.set("applets.event_id", "事件标识 {value}");

    dict.set(
        "applets.feedback.invalid_manifest",
        "请提供安装材料，或小程序包及其注册事件。",
    );
    dict.set(
        "applets.feedback.preview_account_unavailable",
        "无法预览安装：当前账号上下文不可用",
    );
    dict.set(
        "applets.feedback.invalid_realm",
        "无法预览安装：Realm 标识无效：{error}",
    );
    dict.set("applets.feedback.previewing", "正在预览安装计划…");
    dict.set(
        "applets.feedback.missing_package_digest",
        "小程序包缺少已签名的 package_digest",
    );
    dict.set(
        "applets.feedback.plan_ready",
        "计划已就绪（{scopes} 个范围，{actions} 项操作）；摘要 {digest}",
    );
    dict.set(
        "applets.feedback.scope_mismatch",
        "预览无效：effective_scope 与请求不一致",
    );
    dict.set("applets.feedback.invalid_preview", "预览无效：{error}");
    dict.set("applets.feedback.preview_failed", "预览失败：{error}");
    dict.set("applets.feedback.preview_forbidden", "无权执行预览。");
    dict.set(
        "applets.feedback.preview_rate_limited",
        "预览已限流，请 {seconds} 秒后重试。",
    );
    dict.set(
        "applets.feedback.preview_conflict",
        "空间状态已变更，请重新预览。",
    );
    dict.set("applets.feedback.preview_required", "安装前请先预览计划");
    dict.set("applets.feedback.installing", "正在安装小程序…");
    dict.set(
        "applets.feedback.installed",
        "✅ Service 已安装：applet_id {applet_id}。Bot 由小程序另行创建。",
    );
    dict.set(
        "applets.feedback.partially_installed",
        "⚠ 部分安装成功：applet_id {applet_id} — {rejected} 个范围被拒绝",
    );
    dict.set("applets.feedback.install_failed", "安装失败：{error}");
    dict.set(
        "applets.feedback.revoke_account_unavailable",
        "撤销失败：当前账号上下文不可用",
    );
    dict.set("applets.feedback.revoking", "正在撤销小程序…");
    dict.set(
        "applets.audit.observed",
        "已观察到此 Service；本地缺少安装回执，请回读原件与当前状态。",
    );
    dict.set("applets.feedback.revoke_failed", "撤销失败：{error}");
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
    dict.set("realm_admin.roster.pending_badge", "待处理邀请");
    dict.set("realm_admin.roster.member_state", "成员状态");
    dict.set("realm_admin.roster.display", "显示名称");
    dict.set("realm_admin.roster.subject", "主体");
    dict.set("realm_admin.roster.add_agent", "将 Agent 添加到 Realm");
    dict.set(
        "realm_admin.roster.add_agent_hint",
        "选择你的一个活跃 Agent。它会立即在你的控制下加入，不会收到邀请。",
    );
    dict.set(
        "realm_admin.roster.adding_agent",
        "正在将 Agent 添加到 Realm…",
    );
    dict.set(
        "realm_admin.roster.no_available_agents",
        "没有可添加的 Agent。",
    );
    dict.set(
        "realm_admin.roster.no_available_agents_hint",
        "请在设置中创建或激活 Agent，或先从此 Realm 移除已有 Agent。",
    );
    dict.set("realm_admin.roster.adding", "正在添加…");
    dict.set("realm_admin.roster.add", "添加");
    dict.set("realm_admin.roster.invite_member", "邀请成员");
    dict.set(
        "realm_admin.roster.invite_target_placeholder",
        "粘贴个人邀请链接",
    );
    dict.set("realm_admin.roster.send_invite", "发送邀请");
    dict.set("realm_admin.roster.pending_count", "{total} 个待处理");
    dict.set("realm_admin.roster.add_my_agent", "添加我的一个 Agent");
    dict.set("realm_admin.roster.add_agent_short", "添加 Agent");
    dict.set(
        "realm_admin.roster.actions_unavailable",
        "此账号无法使用成员管理操作。",
    );
    dict.set("realm_admin.roster.search", "搜索成员…");
    dict.set("realm_admin.roster.sections", "成员分区");
    dict.set("realm_admin.roster.owners", "所有者");
    dict.set("realm_admin.roster.admins", "管理员");
    dict.set("realm_admin.roster.my_agents", "我的 Agent");
    dict.set("realm_admin.roster.pending_invites", "待处理邀请");
    dict.set("realm_admin.roster.shown", "已显示 {total} 个");
    dict.set(
        "realm_admin.roster.pending_no_match",
        "没有符合搜索条件的待处理邀请。",
    );
    dict.set("realm_admin.roster.owner", "所有者");
    dict.set("realm_admin.roster.admin", "管理员");
    dict.set("realm_admin.roster.agent_count", "{total} 个 AI");
    dict.set("realm_admin.roster.my_name", "我的备注名");
    dict.set("realm_admin.roster.note", "备注");
    dict.set("realm_admin.roster.agents", "AI Agent");
    dict.set("realm_admin.roster.agents_colon", "AI Agent：");
    dict.set(
        "realm_admin.roster.my_agents_hint",
        "属于此 Realm 成员的你的 Agent。",
    );
    dict.set("realm_admin.roster.total", "共 {total} 个");
    dict.set(
        "realm_admin.roster.no_realm_agents",
        "此 Realm 中没有你的 Agent。",
    );
    dict.set(
        "realm_admin.roster.no_realm_agents_hint",
        "添加你已有的活跃 Agent，无需邀请或 Agent 批准。",
    );
    dict.set("realm_admin.roster.remove", "移除");
    dict.set("realm_admin.roster.interaction", "群组互动");
    dict.set("realm_admin.roster.private", "私密");
    dict.set("realm_admin.roster.public", "公开");
    dict.set("realm_admin.roster.reply", "以 Agent 身份回复");
    dict.set("realm_admin.roster.mention", "接受 @提及");
    dict.set(
        "realm_admin.roster.acting_on_behalf_allowed",
        "代表我执行操作",
    );
    dict.set("mls.private.delegate", "签署并导出作者的补偿委托");
    dict.set("mls.private.custody", "接收执行者私有委托并生成确认");
    dict.set(
        "mls.private.publish",
        "凭 Station 和执行者的确认提交成员事件",
    );
    dict.set("mls.private.accepted", "成员事件已接纳");
    dict.set("mls.private.settings", "导出我的提交设备和已验证群状态");
    dict.set("mls.private.realm", "Realm 标识");
    dict.set("mls.private.prepare_event", "为下一次入群操作保留签名原件");
    dict.set("mls.private.load_event", "读取已保存的成员 Event");
    dict.set(
        "mls.private.original_ready",
        "已将签名原件保存在本设备。请在私有准入面板读取成员 Event 并完成交接。",
    );
    dict.set("mls.private.sign_leaf", "签署首叶或替换叶授权");
    dict.set("mls.private.endpoint", "导出本设备的授权端点");
    dict.set("mls.private.successor", "接手设备端点（留空使用提交设备）");
    dict.set("mls.private.executor", "补偿执行者端点（留空使用提交设备）");
    dict.set("mls.private.end", "结束本设备上的入群准备");
    dict.set(
        "mls.private.end_original",
        "已导出的成员事件原件（尚未生成时留空）",
    );
    dict.set("mls.private.exported", "已导出 JSON 原件");
    dict.set("mls.private.export_failed", "导出失败，请重新选择保存位置");
    dict.set("mls.private.operation", "本次操作");
    dict.set("mls.private.open_json", "选择 JSON 文件");
    dict.set("mls.private.input_settings", "提交设备提供的群状态和端点");
    dict.set("mls.private.replaced", "要替换的原叶（分配首叶时留空）");
    dict.set("mls.private.input_reservation", "目标设备已签预约");
    dict.set("mls.private.input_receipt", "Station 已签入群回执");
    dict.set("mls.private.input_delegation", "原作者的私有委托文件");
    dict.set("mls.private.station_ack", "从签发 Station 收到的保管确认");
    dict.set("mls.private.executor_ack", "从指定执行者收到的保管确认");
    dict.set("mls.private.input_leaf", "首叶或替换叶授权");
    dict.set("mls.private.renew", "向签发 Station 申请在零分配终局后重试");
    dict.set("mls.private.title", "MLS 私有准入");
    dict.set("mls.private.event", "已签成员 Event（JSON 原件）");
    dict.set("mls.private.sign", "用本设备签署预约");
    dict.set("mls.private.issue", "导入预约并向本站申请回执");
    dict.set("mls.private.leaf", "导入首叶或替换叶授权");
    dict.set("mls.private.export", "导出签名 JSON");
    dict.set("mls.private.saved", "已保存到本账号的设备私有存储");
    dict.set(
        "mls.private.failed",
        "处理失败，请核对 Realm、当前设备、JSON 原件与 Station 状态。",
    );
    dict.set(
        "realm_admin.roster.load_more",
        "加载更多 — 已显示 {visible}/{total} 组",
    );
    dict.set("realm_admin.roster.cancel_direct", "取消待处理的直接邀请");
    dict.set(
        "realm_admin.roster.revoke_token",
        "撤销待处理的令牌或 3PID 邀请",
    );
    dict.set(
        "realm_admin.roster.invite_id_unavailable",
        "邀请 ID 尚不可用",
    );
    dict.set("realm_admin.roster.pending", "待处理");
    dict.set("realm_admin.roster.invitation_sent", "邀请已发送");
    dict.set("realm_admin.roster.cancel_invite", "取消邀请");
    dict.set("realm_admin.roster.revoke_invite", "撤销邀请");
    dict.set(
        "realm_admin.roster.members_description",
        "没有所有者或管理员权限的活跃 Realm 成员。",
    );
    dict.set(
        "realm_admin.roster.owners_description",
        "具有最高治理权限的 Realm 所有者。",
    );
    dict.set(
        "realm_admin.roster.admins_description",
        "具有管理权限的 Realm 管理员。",
    );
    dict.set(
        "realm_admin.roster.my_agents_description",
        "管理你的 Agent 及其在此 Realm 中的行为。",
    );
    dict.set(
        "realm_admin.roster.pending_invites_description",
        "已为此 Realm 发出且尚未被接受的邀请。",
    );
    dict.set("realm_admin.roster.realm_owner", "Realm 所有者");
    dict.set("realm_admin.roster.realm_admin", "Realm 管理员");
    dict.set("realm_admin.roster.realm_member", "Realm 成员");
    dict.set("realm_admin.roster.handles", "账号标识");
    dict.set("realm_admin.roster.other_handles", "其他账号标识");
    dict.set("realm_admin.roster.mention_allowed", "成员可以 @提及");
    dict.set("realm_admin.roster.mention_owner_only", "仅控制者");
    dict.set("realm_admin.roster.mention_unknown", "@提及策略未知");
    dict.set("realm_admin.roster.agent_awaiting", "等待运行时");
    dict.set("realm_admin.roster.agent_ready", "就绪");
    dict.set("realm_admin.roster.agent_replacing", "等待替换运行时");
    dict.set("realm_admin.roster.agent_active", "活跃");
    dict.set("realm_admin.roster.agent_expired", "配对已过期");
    dict.set("realm_admin.roster.agent_paused", "已暂停");
    dict.set("realm_admin.roster.agent_deactivated", "已停用");
    dict.set("realm_admin.roster.in_realm", "已在 Realm 中");

    add_r3_error_keys_zh(&mut dict);
    add_generic_error_keys_zh(&mut dict);

    // Contacts / invite-receive policy / realm invite-from-contacts.
    add_contacts_keys_zh(&mut dict);

    // Unified feedback system (toast host + app banner), Wave 0.
    add_feedback_keys_zh(&mut dict);

    // Setup pages (Realm wizard / Space form / overview) and breadcrumb route
    // labels, matching `setup_strings` / `route_label_strings` in [`super::en`].
    setup_strings(&mut dict);
    route_label_strings(&mut dict);
    prompt_copy_strings(&mut dict);

    dict.set(
        "login.station_help",
        "账号服务器（Station）会引导你前往账号登录服务，也可填写自托管地址。",
    );
    dict.set("settings.theme.effective", "当前生效：{theme}");
    dict.set("agents.empty.loading", "正在加载 Agent…");
    dict.set("agents.empty.failed", "无法加载 Agent");
    dict.set("agents.empty.sign_in", "登录后即可查看 Agent");
    dict.set("agents.empty.filtered", "没有匹配的 Agent");
    dict.set("agents.empty.none", "还没有 Agent");
    dict.set("agents.filter.all", "全部");
    dict.set("agents.create", "创建 Agent");
    dict.set("agents.refresh", "刷新 Agent 列表");
    dict.set("agents.lifecycle", "生命周期");
    dict.set("agents.key.section", "运行时密钥");
    dict.set("agents.key.import_toggle", "+ 导入密钥声明");
    dict.set("agents.key.active_badge", "有效");
    dict.set("agents.key.none", "尚未授权运行时密钥。");
    dict.set("agents.key.fingerprint", "查看指纹");
    dict.set("agents.key.revoke", "吊销");
    dict.set("agents.key.confirm_revoke", "确认吊销");
    dict.set(
        "agents.key.choose_scope",
        "请为此密钥选择运行服务。原有权限不会自动沿用。",
    );
    dict.set("agents.key.claim_label", "粘贴密钥声明（JSON）");
    dict.set("agents.key.verified", "持钥证明与目标已核验");
    dict.set("agents.key.details_toggle", "展开完整标识与指纹");
    dict.set("agents.key.replaces", "将被替换的密钥");
    dict.set(
        "agents.key.exchange_instructions",
        "将请求发给 Agent 运行端，粘贴其签名响应后再确认授权。",
    );
    dict.set(
        "agents.key.response_invalid",
        "签名响应无效、已过期或与当前请求不符。请重新核对请求。",
    );
    dict.set(
        "agents.key.response_verified",
        "已核验运行端对本次请求的签名",
    );
    dict.set("agents.key.sign_authorize", "签名并授权");
    dict.set("agents.key.submitting", "待接纳…");
    dict.set("agents.key.accepted", "已接纳");
    dict.set("agents.key.rejected", "已拒绝");
    dict.set("sidecar.action.attach_strand", "挂载话题");
    dict.set("sidecar.action.attached", "已挂载当前话题");
    dict.set("sidecar.action.attach_failed", "无法挂载当前话题");
    dict.set("sidecar.action.solo_begin", "切换为仅自己");
    dict.set("sidecar.action.solo_pending", "已发起独用（等待换钥确认）");
    dict.set("sidecar.action.solo_failed", "无法切换为独用");
    dict.set("sidecar.action.pin", "置顶");
    dict.set("sidecar.action.unpin", "取消置顶");
    dict.set("agents.content_capabilities", "内容权限");
    dict.set("agents.runtime_services", "运行端服务");
    dict.set("agents.enabled", "启用 Agent");
    dict.set("agents.setup_incomplete", "设置未完成");
    dict.set("agents.expired", "已过期");
    dict.set(
        "agents.pairing_expired_help",
        "重新配对以获取新的配对码和二维码。",
    );
    dict.set("agents.services_required", "请至少选择一项运行端服务。");
    dict.set("agents.slug", "Agent 名称（标识）");
    dict.set(
        "agents.slug_help",
        "请使用最多 64 个字符，例如 research-team。",
    );
    dict.set("agents.created", "创建时间");
    dict.set("agents.clear_filters", "清除筛选");
    dict.set("onboarding.stage.identity", "准备身份");
    dict.set("onboarding.stage.material", "保存恢复材料");
    dict.set("onboarding.stage.ready", "开始使用");
    dict.set(
        "onboarding.refresh_failed_help",
        "请重试当前步骤。如果仍然无法加载，请重新登录。",
    );
    dict.set(
        "onboarding.device.instructions",
        "请用已授权的设备批准此浏览器，然后完成登录。在那台设备上扫描配对二维码，或打开配对链接。",
    );
    dict.set("onboarding.device.generate", "生成配对二维码");
    dict.set("onboarding.device.preparing", "正在准备…");
    dict.set("onboarding.device.sign_in", "批准后重新登录");
    dict.set("onboarding.device.no_device", "手边没有已授权的设备？");
    dict.set("onboarding.device.use_key", "使用恢复密钥");
    dict.set("onboarding.device.incomplete", "请重新登录以开始设备授权。");
    dict.set("onboarding.device.help_title", "设备授权说明");
    dict.set("onboarding.device.help_pairing", "另一台设备不会收到通知。请在那台设备上打开链接或扫描二维码，确认两边的配对码一致后再批准。");
    dict.set("onboarding.device.help_recovery", "密码或通行密钥用于验证账户。如果无法使用已授权设备，且账户恢复策略允许，你可以用 24 个词的恢复密钥授权此浏览器。");
    dict.set(
        "onboarding.device.help_history",
        "加密会话使用各自的密钥。仅恢复身份不会恢复历史消息，也不会授予其他会话的访问权限。",
    );
    dict.set("onboarding.refresh_failed_title", "无法加载身份设置");
    dict.set("onboarding.sign_in_again", "重新登录");
    dict.set("onboarding.retry_current", "重试");
    dict.set("onboarding.technical_details", "查看技术详情");
    dict.set("onboarding.material.title", "不同恢复方式分别恢复什么");
    dict.set(
        "onboarding.material.sign_in",
        "登录密码或 Passkey：用于登录 Coauth 账号。",
    );
    dict.set(
        "onboarding.material.identity",
        "身份恢复材料：用于按账号当前恢复策略与资格校验继续恢复原身份。",
    );
    dict.set(
        "onboarding.material.history",
        "内容密钥：用于读取原讨论范围内的加密内容。恢复身份不会自动取得历史密钥或新的访问权限。",
    );
    dict.0
}

/// Chinese strings for the unified feedback surface — mirrors
/// [`super::en`]'s `add_feedback_keys`.
fn add_feedback_keys_zh(dict: &mut BuiltinTranslationDict) {
    dict.set("feedback.policy_denied", "服务器的策略不允许此操作。");
    dict.set(
        "feedback.banner_offline",
        "当前处于离线状态,网络恢复后改动将自动同步。",
    );
    dict.set("feedback.toast_overflow", "还有 {count} 条");
    dict.set("feedback.copy_detail", "复制详情");
    dict.set("feedback.dismiss", "关闭");
    dict.set("feedback.external_link_failed", "无法打开链接");

    // Wave 1 — operation-feedback toasts (former global status writes).
    dict.set("feedback.account_not_connected", "账号未连接,请先登录");
    dict.set("feedback.contacts_load_failed", "联系人加载失败");
    dict.set("feedback.realm_leaving", "正在退出 Realm:{realm}");
    dict.set("feedback.realm_left", "已退出 Realm:{realm}");
    dict.set("feedback.realm_leave_failed", "退出 Realm 失败:{realm}");
    dict.set("feedback.contact_deleting", "正在删除联系人:{name}");
    dict.set("feedback.contact_deleted", "已删除联系人:{name}");
    dict.set("feedback.contact_delete_failed", "删除联系人失败:{name}");
    dict.set("feedback.direct_open_failed", "无法打开私聊会话");
    dict.set(
        "feedback.direct_temporarily_unavailable",
        "暂时无法验证会话创建所需的身份或授权，请稍后重试",
    );
    dict.set(
        "feedback.direct_awaiting_founder",
        "等待对方首次创建此会话后即可打开",
    );
    dict.set(
        "feedback.direct_creation_blocked",
        "当前授权或运行状态不允许创建此会话",
    );
    dict.set("feedback.directory_search_failed", "目录搜索失败");
    dict.set("feedback.realm_create_failed", "Realm 创建失败");
    dict.set("feedback.copied_did", "已复制 DID");
    dict.set("feedback.copied_handles", "已复制 Handle");
    dict.set("feedback.copied_device_id", "已复制设备 ID");
    dict.set("feedback.avatar_updated", "头像已更新");
    dict.set("feedback.mimi_failed", "MIMI 请求失败");
    dict.set("feedback.notification_kind_enabled", "已启用:{label}");
    dict.set("feedback.notification_kind_muted", "已静音:{label}");
    dict.set(
        "feedback.override_pick_realm",
        "请先选择一个 Realm 再添加覆盖项",
    );
    dict.set("feedback.watch_level_set", "已将 {realm} 设为 {level}");
    dict.set("feedback.override_removed", "已移除 {realm} 的通知覆盖项");
    dict.set(
        "feedback.overrides_cleared",
        "已清除所有按 Realm 的通知覆盖项",
    );
    dict.set("feedback.push_registered", "推送已注册:{label}");
    dict.set("feedback.push_register_failed", "推送注册失败");
    dict.set("feedback.push_unregistered", "推送已注销");
    dict.set("feedback.push_unregister_failed", "推送注销失败");
    dict.set(
        "feedback.presence_visibility_set",
        "在线状态可见范围:{visibility}",
    );
    dict.set("feedback.read_receipt_default_send_on", "已读回执:默认发送");
    dict.set(
        "feedback.read_receipt_default_send_off",
        "已读回执:默认不发送",
    );
    dict.set(
        "feedback.read_receipt_default_display_on",
        "已读回执:在会话中显示",
    );
    dict.set(
        "feedback.read_receipt_default_display_off",
        "已读回执:在会话中隐藏",
    );
    dict.set(
        "feedback.read_receipt_override_send",
        "{realm} 的已读回执:发送",
    );
    dict.set(
        "feedback.read_receipt_override_skip",
        "{realm} 的已读回执:不发送",
    );
    dict.set(
        "feedback.read_receipt_override_inherit",
        "{realm} 的已读回执:跟随默认",
    );
    dict.set(
        "feedback.realm_remark_saved",
        "Realm 备注已保存:{realm} \u{2192} {name}",
    );
    dict.set(
        "feedback.realm_remark_cleared",
        "已清除 {realm} 的 Realm 备注",
    );
    dict.set(
        "feedback.enter_realm_and_name",
        "请选择 Realm 并输入本地名称",
    );
    dict.set(
        "feedback.invalid_realm_id",
        "Realm ID 必须以 ak:realm: 开头",
    );
}

/// Chinese translations for the contacts surfaces — mirrors
/// [`add_contacts_keys`].
fn add_contacts_keys_zh(dict: &mut BuiltinTranslationDict) {
    dict.set(
        "contacts.dm.rejoin_pending",
        "已受理重新加入私聊。正在等待加密会话就绪。",
    );
    dict.set("contacts.dm.rejoin_failed", "无法重新加入私聊：{error}");
    dict.set(
        "contacts.dm.locally_blocked",
        "此私聊在本机被阻止：{blockers}",
    );
    dict.set("contacts.dm.create_failed", "无法创建私聊：{error}");
    dict.set(
        "contacts.lineage_unavailable",
        "验证联系人关系后才能执行此操作。",
    );
    // ── ContactsPanel ─────────────────────────────────────────────────
    dict.set("contacts.title", "联系人");
    dict.set("contacts.add_button", "添加联系人");
    dict.set("contacts.load_error", "加载联系人失败:{error}");
    dict.set("contacts.retry", "重试");
    dict.set("contacts.loading", "正在加载联系人…");
    dict.set("contacts.first_title", "添加你的第一位联系人");
    dict.set(
        "contacts.first_hint",
        "添加联系人后，就可以查看对方的资料并开始聊天。",
    );
    dict.set(
        "kanban.ui.first_list_hint",
        "添加第一个列表，开始整理看板上的卡片。",
    );
    dict.set("contacts.empty_title", "还没有联系人");
    dict.set("contacts.empty_add", "添加联系人");

    dict.set("settings.section.contacts", "联系人权限");
    dict.set(
        "contacts.settings.empty",
        "联系人请求接受后，可在这里调整其权限。",
    );
    // ── ContactNewPanel ───────────────────────────────────────────────
    dict.set("contacts.new.title", "添加联系人");
    dict.set("contacts.new.subtitle", "需对方同意");
    dict.set(
        "contacts.new.intro",
        "输入对方的邀请链接或完整账号标识发送好友请求。默认允许全部联系人权限，添加后可在设置中修改。",
    );
    dict.set("contacts.new.target_label", "对方邀请链接或完整账号标识");
    dict.set(
        "contacts.new.target_placeholder",
        "粘贴邀请链接或完整账号标识",
    );
    dict.set("contacts.new.message_label", "附言(可选)");
    dict.set("contacts.new.message_placeholder", "打个招呼…");
    dict.set("contacts.new.sending", "正在发送请求…");
    dict.set("contacts.new.sent", "请求已发送,等待对方接受。");
    dict.set("contacts.new.send_failed", "发送失败:{error}");
    dict.set("contacts.new.submit", "发送请求");
    dict.set("contacts.new.submit_busy", "发送中…");

    // ── scope_label ───────────────────────────────────────────────────
    dict.set("contacts.scope.direct_message", "私聊(可以给我发私信)");
    dict.set("contacts.scope.invite", "可邀请我入群");
    dict.set("contacts.scope.voice_call", "语音通话");
    dict.set("contacts.scope.video_call", "视频通话");
    dict.set("contacts.scope.presence", "在线状态");
    dict.set("contacts.shared_scopes", "共享权限:");
    dict.set("contacts.scope_update.label", "你授予此联系人的权限");
    dict.set("contacts.scope_update.save", "保存权限");
    dict.set("contacts.scope_update.saving", "正在保存权限…");
    dict.set(
        "contacts.scope_update.empty_hint",
        "保存空权限集会暂停此联系人关系，但不会移除联系人。",
    );

    // ── ContactRow ────────────────────────────────────────────────────
    dict.set("contacts.state.pending_incoming", "等待你处理");
    dict.set("contacts.state.pending_outgoing", "等待对方接受");
    dict.set("contacts.compare.instructions", "只通过当面或独立可信渠道交换。双方先核对账号、站点、设备、公钥、授权事件和随机数。对方先分享本机资料，你粘贴后发起核对。整个过程须在五分钟内完成。");
    dict.set(
        "contacts.compare.exchange",
        "核对资料（复制给对方，再粘贴对方返回的内容）",
    );
    dict.set("contacts.compare.device", "显示本机资料");
    dict.set("contacts.compare.start", "发起独立核对");
    dict.set("contacts.compare.confirm", "已独立核对，继续");
    dict.set(
        "contacts.compare.share_device",
        "将本机公开资料交给对方。收到请求后，核对双方资料，粘贴请求并继续。",
    );
    dict.set(
        "contacts.compare.share_request",
        "交给对方核对。收到对方回复后，确认原请求未变，并独立比对两个随机数，再粘贴回复继续。",
    );
    dict.set(
        "contacts.compare.share_core",
        "交给发起方，双方独立核对全部资料和两个随机数。粘贴发起方签名并继续。",
    );
    dict.set(
        "contacts.compare.share_signature",
        "将签名原样交给对方。粘贴对方返回的双签记录并继续。",
    );
    dict.set(
        "contacts.compare.return_proof",
        "本机已保存核对记录。将以下双签记录交给发起方。记录不能证明任何特定消息已核实。",
    );
    dict.set(
        "contacts.compare.recorded",
        "核对记录已保存到本机。记录不追溯标记消息，也不授予设备权限。",
    );
    dict.set("contacts.compare.revision", "核验本版正文");
    dict.set(
        "contacts.compare.revision_checked",
        "本版正文由独立核对过的设备签署。",
    );
    dict.set(
        "contacts.compare.revision_review",
        "设备或本机依据有变化，本版待复核。",
    );
    dict.set(
        "contacts.compare.retry",
        "未完成核对。请确认双方仍是联系人且设备有效，重新交换资料。",
    );
    dict.set("contacts.state.accepted", "已是联系人");
    dict.set("contacts.state.rejected", "已拒绝");
    dict.set("contacts.state.tombstoned", "已删除");
    dict.set("contacts.action.accept", "接受");
    dict.set("contacts.action.reject", "拒绝");
    dict.set("contacts.action.withdraw", "撤回");
    dict.set("contacts.action.message", "发消息");
    dict.set("contacts.action.call_voice", "语音通话");
    dict.set("contacts.action.call_video", "视频通话");
    dict.set("contacts.action.block", "拉黑");
    dict.set("contacts.action.accepting", "正在接受…");
    dict.set("contacts.action.rejecting", "正在拒绝…");
    dict.set("contacts.action.withdrawing", "正在撤回…");
    dict.set("contacts.action.blocking", "正在拉黑…");
    dict.set("contacts.petname.placeholder", "备注名（仅自己可见）");
    dict.set("contacts.petname.save", "保存备注名");
    dict.set("contacts.petname.saved", "备注名已保存");
    dict.set("contacts.remark.saving", "正在保存…");
    dict.set("contacts.petname.cleared", "备注名已清除");
    dict.set("contacts.petname.badge", "备注名");
    dict.set("contacts.petname.invalid", "备注名无效：{error}");
    dict.set("contacts.petname.invalid_principal", "联系人主体无效");
    dict.set("contacts.petname.confusable_warning", "疑似冒充联系人");
    dict.set(
        "contacts.confirmed_name.changed_title",
        "对方的全局显示名已变更",
    );
    dict.set(
        "contacts.confirmed_name.changed_body",
        "你上次确认时是「{confirmed}」，现在是「{current}」。核对无误后再确认新名称。",
    );
    dict.set("contacts.confirmed_name.confirm", "确认新显示名");
    dict.set(
        "contacts.confirmed_name.confirm_identity",
        "确认这是「{current}」",
    );
    dict.set("contacts.confirmed_name.confirmed", "已更新确认的显示名");
    dict.set("contacts.dm.opening", "正在打开私聊…");
    dict.set(
        "contacts.dm.awaiting_founder",
        "等待对方建立这个会话，建好后会自动打开。",
    );
    dict.set("contacts.dm.creating", "正在建立加密会话…");
    dict.set("contacts.dm.not_ready", "私聊尚未就绪,请稍后再试。");
    dict.set("contacts.dm.open_failed", "打开私聊失败:{error}");
    dict.set("contacts.block.confirm_title", "确定拉黑该联系人?");
    dict.set(
        "contacts.block.confirm_body",
        "拉黑后会删除该联系人,并阻止对方再次向你发送请求或邀请。",
    );
    dict.set("contacts.block.confirm_button", "确认拉黑");
    dict.set("contacts.block.cancel", "取消");
    dict.set("contacts.action_failed", "操作失败:{error}");

    // ── InvitePolicySettingsCard ──────────────────────────────────────
    dict.set(
        "settings.capabilities.row_changed",
        "授权已变更。请重新加载并再次确认放弃此授权。",
    );
    dict.set("settings.capabilities.title", "权限授权");
    dict.set("settings.capabilities.empty_title", "没有权限授权");
    dict.set(
        "settings.capabilities.empty_hint",
        "未找到此身份的授权。授权视图可能尚未就绪，或尚未发放授权。",
    );
    dict.set("settings.capabilities.detail", "详情");
    dict.set("settings.capabilities.relinquish", "放弃");
    dict.set("settings.capabilities.relinquish_title", "放弃权限授权");
    dict.set("settings.capabilities.close_relinquish", "关闭放弃授权确认");
    dict.set("settings.capabilities.reason", "原因（选填，记录于审计）");
    dict.set("settings.capabilities.reason_placeholder", "不再需要");
    dict.set("settings.capabilities.confirm", "放弃此授权");
    dict.set("settings.capabilities.audit", "授权依据审计");
    dict.set("settings.capabilities.close_detail", "关闭授权详情");
    dict.set(
        "settings.capabilities.authority_empty",
        "此视图未提供发放方的授权依据。",
    );
    dict.set("settings.capabilities.impact", "这将永久放弃你持有的此项授权。仅授权持有人可执行，无需撤销权限，其他人不能代你操作。如有需要，发放方可重新授权。");
    dict.set("settings.capabilities.expires", "到期时间：{time}");
    dict.set(
        "settings.capabilities.issued",
        "发放方：{issuer} → {subject}",
    );
    dict.set("settings.capabilities.scope", "范围：{scope}");
    dict.set(
        "settings.capabilities.authority_agent",
        "自有 Agent 控制账号：{account}",
    );
    dict.set("settings.capabilities.authority_grant", "授权：{grant}");
    dict.set(
        "settings.capabilities.authority_root",
        "Realm 根授权：{realm}，代次 {generation}",
    );
    dict.set("settings.capabilities.loaded", "已加载 {count} 项授权");
    dict.set("settings.capabilities.no_account", "无法加载授权：尚未登录");
    dict.set("settings.capabilities.load_failed", "无法加载授权：{error}");
    dict.set(
        "settings.capabilities.disconnected",
        "放弃授权失败：账号尚未连接",
    );
    dict.set(
        "settings.capabilities.invalid_realm",
        "无法准备放弃授权：Realm 标识无效：{error}",
    );
    dict.set(
        "settings.capabilities.build_failed",
        "无法准备放弃授权：{error}",
    );
    dict.set(
        "settings.capabilities.submitted",
        "已提交放弃授权 {grant}：事件 {event}，控制操作提交后授权失效",
    );
    dict.set(
        "settings.capabilities.failed",
        "放弃授权失败：{error}{hint}",
    );
    dict.set("settings.capabilities.hint_subject", "服务端拒绝了此操作，因为签名者不是授权持有人。仅持有人可放弃授权；请发放方或 Realm 所有者撤销。");
    dict.set(
        "settings.capabilities.hint_pending",
        "服务端尚未解析该授权，放弃操作将等待授权记录就绪。如仍未完成，请同步后重试。",
    );
    dict.set(
        "consent.edit_intro",
        "编辑单个对方的完整许可。读取当前值、复核改动后确认。",
    );
    dict.set("consent.closed", "所有许可已关闭");
    dict.set("consent.edit_select", "选择对方");
    dict.set("consent.grantee_station_label", "对方的 Station 身份");
    dict.set("consent.read_complete", "读取完整许可");
    dict.set(
        "consent.edit_preserve",
        "过期、未来生效和附条件的许可均保留显示。未修改的条目保持原样。确认过期后需重新读取。",
    );
    dict.set("consent.complete_permissions", "完整许可及条件");
    dict.set("consent.preview", "复核改动");
    dict.set("consent.before", "当前许可");
    dict.set("consent.after", "替换后的许可");
    dict.set("consent.confirm_replace", "确认完整替换");
    dict.set("consent.replace_success", "许可已替换");
    dict.set(
        "consent.never_written",
        "尚未为此对方作出决定。保存空集合会明确关闭所有许可。",
    );
    dict.set(
        "consent.existing",
        "将替换已有决定。改动被接受前，当前许可继续生效。",
    );
    dict.set("consent.recover_original", "恢复原待定写入");
    dict.set(
        "consent.recovery_complete",
        "已检查恢复结果。编辑前请重新读取当前许可。",
    );
    dict.set("consent.title", "联系许可");
    dict.set("consent.grant", "授予许可");
    dict.set("consent.request", "请求许可");
    dict.set("consent.empty", "尚未设置联系许可");
    dict.set("consent.empty_hint", "直接授予许可，或向对方请求许可。");
    dict.set("consent.scope", "范围");
    dict.set("consent.scope.invite", "群组邀请");
    dict.set("consent.scope.voice_call", "语音通话");
    dict.set("consent.scope.video_call", "视频通话");
    dict.set("consent.scope.presence", "在线状态");
    dict.set("consent.scope.unknown", "未知范围");
    dict.set("consent.grantee", "完整对方 Actor JSON 或 Account 主体 DID");
    dict.set("consent.ttl", "有效时长（例如 30d）");
    dict.set("consent.grant_submit", "授予");
    dict.set("consent.holder", "许可持有人 DID");
    dict.set("consent.request_submit", "发送请求");
    dict.set("consent.granted", "已授予");
    dict.set("consent.revoked", "已撤销");
    dict.set("consent.expired", "已到期");
    dict.set("consent.revoke", "撤销");
    dict.set("consent.peer_service", "服务 {service}");
    dict.set(
        "consent.intro",
        "决定谁可以邀请你、呼叫你或查看你的在线状态。联系许可是私密决定，不会授予群组成员资格。",
    );
    dict.set("consent.load_failed", "无法加载联系许可：{error}");
    dict.set("consent.expires", "到期时间：{time}");
    dict.set("consent.account_example", "账号 DID");
    dict.set("consent.station_example", "服务器 DID");
    dict.set("consent.ttl_example", "30d");
    dict.set("consent.station_core_example", "服务器身份");
    dict.set("consent.grant_busy", "正在授予许可…");
    dict.set("consent.grant_success", "已授予联系许可");
    dict.set("consent.grant_failed", "授予许可失败：{error}");
    dict.set("consent.request_busy", "正在请求许可…");
    dict.set("consent.request_success", "联系许可请求已接收，等待处理");
    dict.set("consent.request_failed", "请求许可失败：{error}");
    dict.set("consent.revoke_busy", "正在撤销许可…");
    dict.set("consent.revoke_success", "联系许可已撤销");
    dict.set("consent.revoke_failed", "撤销许可失败：{error}");
    dict.set("invite_policy.no_account", "没有当前账号");
    dict.set(
        "invite_policy.allowed_domains_example",
        "example.com, team.example",
    );
    dict.set("invite_policy.blocked_domains_example", "spam.example");
    dict.set("invite_policy.constraints.permitted", "允许：{values}");
    dict.set("invite_policy.constraints.forbidden", "禁止：{values}");
    dict.set(
        "invite_policy.constraints.handle_cap",
        "用户名邀请上限：{values}",
    );
    dict.set(
        "invite_policy.constraints.explicit_cap",
        "直接地址邀请上限：{values}",
    );
    dict.set("invite_policy.constraints.domains", "用户名域名：{values}");
    dict.set(
        "invite_policy.constraints.directories",
        "目录服务：{values}",
    );
    dict.set("invite_policy.title", "谁可以邀请我");
    dict.set("invite_policy.loading", "加载中…");
    dict.set(
        "invite_policy.intro",
        "选择哪些来源可以邀请你加入群组。不在允许范围内的邀请会按下面的规则丢弃或暂存待审。",
    );
    dict.set(
        "invite_policy.load_failed",
        "未能从服务器读取现有策略(将使用默认值):{error}",
    );
    dict.set("invite_policy.kinds_title", "允许的邀请来源");
    dict.set("invite_policy.kind.consent_grant", "持有我的邀请许可的对象");
    dict.set("invite_policy.kind.locator_ref", "邀请链接");
    dict.set("invite_policy.kind.shared_realm", "同群成员");
    dict.set("invite_policy.kind.handle_claim", "知道我 handle 的人");
    dict.set("invite_policy.kind.same_station", "同一服务器的用户");
    dict.set("invite_policy.kind.explicit_address", "任何知道我地址的人");
    dict.set(
        "invite_policy.explicit_label",
        "“任何知道我地址的人”的处理方式",
    );
    dict.set("invite_policy.handle_label", "通过 handle 邀请时的处理方式");
    dict.set("invite_policy.handle_allowed_domains", "允许的 handle 域名");
    dict.set("invite_policy.handle_blocked_domains", "屏蔽的 handle 域名");
    dict.set(
        "invite_policy.handle_hint",
        "公开 handle 会让别人更容易找到你。域名列表留空表示不额外限制；服务器仍可能施加更严格的最低要求。",
    );
    dict.set("invite_policy.explicit.drop", "直接丢弃");
    dict.set("invite_policy.explicit.quarantine", "暂存待审");
    dict.set("invite_policy.explicit.notify", "通知我");
    dict.set("invite_policy.unknown_prefix", "未知来源的邀请将被");
    dict.set("invite_policy.unknown_drop", "直接丢弃");
    dict.set("invite_policy.unknown_quarantine", "暂存待审");
    dict.set("invite_policy.unknown_suffix", "。");
    dict.set(
        "invite_policy.disclosure_toggle",
        "允许已批准的联系人查看邀请结果",
    );
    dict.set(
        "invite_policy.discovery_disclosure_toggle",
        "允许发现信任来源查看邀请结果",
    );
    dict.set("invite_policy.disclosure_title", "回执");
    dict.set(
        "invite_policy.disclosure_hint",
        "对陌生人(低信任来源)始终不回执,避免暴露你是否在线或是否接受邀请。",
    );
    dict.set("invite_policy.server_caps_title", "服务器最低要求");
    dict.set("invite_policy.server_caps_empty", "服务器未公布额外限制。");
    dict.set("invite_policy.blocked_title", "已屏蔽的邀请者");
    dict.set("invite_policy.blocked_empty", "没有被屏蔽的邀请者。");
    dict.set("invite_policy.unblock", "移除");
    dict.set(
        "invite_policy.unblocked_hint",
        "已从屏蔽列表移除,记得点击保存。",
    );
    dict.set("invite_policy.saving", "正在保存…");
    dict.set("invite_policy.saved", "已保存。");
    dict.set("invite_policy.save_failed", "保存失败:{error}");
    dict.set("invite_policy.save", "保存");
    dict.set("invite_policy.save_busy", "保存中…");

    // ── realm-admin: invite from contacts ─────────────────────────────
    dict.set("realm_admin.invite_from_contacts", "从联系人添加");
    dict.set("realm_admin.invite_recommended", "推荐");
    dict.set("realm_admin.invite_loading_contacts", "正在加载联系人…");
    dict.set(
        "realm_admin.invite_contacts_failed",
        "加载联系人失败:{error}",
    );
    dict.set("realm_admin.invite_unauthorized", "对方未授权邀请");
    dict.set(
        "realm_admin.invite_none_eligible",
        "没有获得邀请授权的联系人。",
    );
    dict.set("realm_admin.invite_sending", "正在邀请 {total} 位联系人…");
    dict.set("realm_admin.invite_sent", "已邀请 {ok} 位联系人(待接受)。");
    dict.set(
        "realm_admin.invite_partial",
        "已邀请 {ok}/{total} 位联系人;部分失败:{error}",
    );
    dict.set("realm_admin.invite_selected", "邀请所选联系人");
    dict.set("realm_admin.invite_target_label", "邀请地址");
    dict.set("realm_admin.invite_bad_server", "无效的服务器地址:{error}");
}

/// Setup page: Realm creation wizard (`ak.realm.create`), Space creation form
/// (`ak.space.create`), and entry overview. Split to keep the main function
/// readable while still sharing the flat `setup.*` key namespace.
fn setup_strings(dict: &mut BuiltinTranslationDict) {
    // Realm creation wizard shell.
    dict.set("setup.new_realm", "新建 Realm");
    dict.set("setup.create_steps", "创建步骤");
    dict.set("setup.step_progress", "{current} / {total}");
    dict.set("setup.state.draft", "草稿尚未创建");
    dict.set("setup.state.bootstrap", "引导状态");

    // Wizard steps.
    dict.set("setup.step.basics.label", "基本信息");
    dict.set("setup.step.basics.subtitle", "名称与用途");
    dict.set("setup.step.boundary.label", "边界");
    dict.set("setup.step.boundary.subtitle", "三条策略轴");
    dict.set("setup.step.create.label", "创建");
    dict.set("setup.step.create.subtitle", "确认并创建");
    dict.set("setup.step.done.label", "完成");
    dict.set("setup.step.done.subtitle", "打开已创建的 Realm");

    // Basics.
    dict.set("setup.field.realm_title", "Realm 名称");
    dict.set(
        "setup.field.realm_title_placeholder",
        "工程、研究、设计系统…",
    );
    dict.set("setup.field.summary", "简介");
    dict.set(
        "setup.field.realm_summary_placeholder",
        "这个 Realm 用来做什么。",
    );
    dict.set("setup.field.realm_alias", "Realm 别名");
    dict.set("setup.field.realm_alias_placeholder", "engineering");

    // Boundary.
    dict.set("setup.axis.discoverability", "可发现性");
    dict.set(
        "setup.axis.discoverability.question",
        "谁可以发现这个 Realm 的存在？",
    );
    dict.set("setup.axis.discoverability.unset", "尚未设置发现策略。");
    dict.set("setup.axis.join_rule", "加入规则");
    dict.set("setup.axis.join_rule.question", "主体如何成为成员？");
    dict.set("setup.axis.join_rule.unset", "尚未设置加入方式。");
    dict.set("setup.axis.history_access", "历史访问");
    dict.set(
        "setup.axis.history_access.question",
        "新成员可以读到哪些历史？",
    );
    dict.set("setup.axis.history_access.unset", "尚未设置历史访问范围。");
    dict.set("setup.axis.encryption", "加密");
    dict.set("setup.axis.mls_activation", "创建后初始化 MLS");
    dict.set(
        "setup.axis.mls_activation.question",
        "Realm 被接纳后，是否由本设备启动 MLS？",
    );
    dict.set("setup.axis.mls_activation.unset", "尚未选择 MLS 启动方式。");
    dict.set(
        "setup.axis.mls_activation.separate",
        "Realm 创建后仍是明文；只有单独的 MLS Genesis 被接纳后才启用加密。",
    );
    dict.set("setup.axis.security_class", "安全等级");
    dict.set(
        "setup.axis.security_class.question",
        "联邦与审计默认值的整体姿态。",
    );
    dict.set("setup.axis.security_class.unset", "尚未设置安全等级。");
    dict.set("setup.axis.federation_policy", "联邦策略");
    dict.set(
        "setup.axis.federation_policy.question",
        "这个 Realm 如何与其他部署互通？",
    );
    dict.set("setup.axis.federation_policy.unset", "尚未设置联邦策略。");
    dict.set(
        "setup.axis.federation_policy.high_assurance",
        "高保障等级只允许 restricted、closed 或 quarantine 联邦。",
    );
    dict.set("setup.axis.hash_profile", "哈希配置");
    dict.set(
        "setup.axis.hash_profile.question",
        "规范化哈希所用的摘要算法。",
    );
    dict.set("setup.axis.hash_profile.unset", "尚未设置哈希配置。");
    dict.set(
        "setup.boundary.advanced_summary",
        "高级（联邦策略 / 哈希配置）",
    );

    // Creation blockers and progress.
    dict.set(
        "setup.blocker.already_created",
        "Realm 已创建，请从“完成”步骤继续。",
    );
    dict.set("setup.blocker.sign_in", "创建 Realm 前请先登录。");
    dict.set(
        "setup.blocker.secure_store",
        "设备签名存储仍在启动，请稍后重试。",
    );
    dict.set(
        "setup.blocker.account_context_unavailable",
        "当前账户上下文不可用。",
    );
    dict.set("setup.blocker.creating", "正在创建 Realm…");
    dict.set(
        "setup.error.session_expired",
        "会话已过期。请刷新或重新登录后再创建 Realm。",
    );

    // Setup progress breadcrumbs, joined with " · " on the status line after creation.
    dict.set(
        "setup.progress.accepted",
        "Realm {id} 已受理；正在完成后续设置",
    );
    dict.set("setup.progress.created", "已创建 {id}");
    dict.set(
        "setup.progress.canonical_policy",
        "规范策略 {discoverability} / {join_rule} / {history_access}",
    );
    dict.set("setup.progress.plaintext_services", "未加密服务:{count} 个");
    dict.set(
        "setup.progress.mls_ready_local",
        "MLS Genesis 已接纳，本设备加密已启用",
    );
    dict.set(
        "setup.error.signer_not_ready",
        "签名密钥尚未就绪,无法创建 Realm。请稍后重试。详情:{error}",
    );
    dict.set("setup.error.create_failed", "创建失败:{error}");
    dict.set(
        "setup.error.non_genesis_commit",
        "Realm 创建返回了非创世 StreamCommit {commit}",
    );
    dict.set("setup.error.created_then_failed", "已创建 {id};{error}");
    dict.set(
        "setup.error.mls_activation_failed",
        "Realm {id} 已创建，但本设备尚未确认 MLS 激活；验证前请勿发送：{error}",
    );
    dict.set("setup.error.invalid_server_url", "无效的服务器地址:{error}");
    dict.set(
        "setup.error.invalid_default_strand_id",
        "服务器接受的默认 Strand 标识符无效:{error}",
    );

    // Done.
    dict.set("setup.done.created_realm", "已创建的 Realm");
    dict.set("setup.done.empty", "请先创建 Realm，再打开下一个上下文。");

    // Recovery gate before explicitly bootstrapping MLS after creation.
    dict.set(
        "setup.recovery_gate.aria",
        "启动此 Realm 的 MLS 前先设置恢复方式",
    );
    dict.set("setup.recovery_gate.title", "请先设置恢复方式");
    dict.set("setup.recovery_gate.badge", "MLS 初始化");
    dict.set(
        "setup.recovery_gate.body",
        "Realm 创建后才会请求启动 MLS。若丢失本设备且未配置恢复密钥或备份，加密内容可能无法恢复。请在请求 MLS Genesis 前先完成恢复设置。",
    );
    dict.set(
        "setup.recovery_gate.checking",
        "正在检查恢复设置，请稍后重试。",
    );

    // Actions.
    dict.set("setup.action.back", "上一步");
    dict.set("setup.action.next_boundary", "下一步：边界");
    dict.set("setup.action.next_create", "下一步：创建");
    dict.set("setup.action.create_realm", "创建 Realm");
    dict.set("setup.action.finishing", "正在完成设置…");
    dict.set(
        "setup.progress.mls_quarantined",
        "本地恢复数据不一致，加密激活已停止。原数据已保留，自动重试已关闭。",
    );
    dict.set("setup.action.retry_mls", "重试加密激活");
    dict.set("setup.action.open_realm", "打开 Realm");
    dict.set("setup.action.setup_recovery_key", "设置恢复密钥");

    setup_option_strings(dict);
    setup_policy_hint_strings(dict);
    setup_space_strings(dict);
    setup_overview_strings(dict);
}

/// Option table labels and hints for the creation form in `views::setup::data`.
/// Keys follow `setup.opt.<axis>.<value>[.hint]`.
fn setup_option_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.opt.discoverability.public", "公开");
    dict.set(
        "setup.opt.discoverability.public.hint",
        "可在搜索中找到。存在性与加入入口可以被广泛披露。",
    );
    dict.set("setup.opt.discoverability.listed", "列出");
    dict.set(
        "setup.opt.discoverability.listed.hint",
        "在搜索中可见，但与如何加入、能看到哪些历史仍然相互独立。",
    );
    dict.set("setup.opt.discoverability.restricted", "受限");
    dict.set(
        "setup.opt.discoverability.restricted.hint",
        "只有已满足服务端策略的主体才能在目录中看到它。",
    );
    dict.set("setup.opt.discoverability.unlisted", "不公开列出");
    dict.set(
        "setup.opt.discoverability.unlisted.hint",
        "无法在搜索中浏览。进入依赖直接链接或明确引用。",
    );
    dict.set("setup.opt.discoverability.invite_only", "仅限邀请");
    dict.set(
        "setup.opt.discoverability.invite_only.hint",
        "只向被明确邀请的主体披露存在性。",
    );
    dict.set("setup.opt.discoverability.secret", "保密");
    dict.set(
        "setup.opt.discoverability.secret.hint",
        "不应向未授权的查看者披露该 Realm 的存在。",
    );

    dict.set("setup.opt.join_rule.public", "公开");
    dict.set(
        "setup.opt.join_rule.public.hint",
        "任何能看到该 Realm 的人都可以直接加入，无需单独审批。",
    );
    dict.set("setup.opt.join_rule.invite", "邀请");
    dict.set(
        "setup.opt.join_rule.invite.hint",
        "加入需要成员或管理员明确授予准入。",
    );
    dict.set("setup.opt.join_rule.knock", "申请");
    dict.set(
        "setup.opt.join_rule.knock.hint",
        "申请者可以请求进入并等待审核。",
    );
    dict.set("setup.opt.join_rule.restricted", "受限");
    dict.set(
        "setup.opt.join_rule.restricted.hint",
        "即使 Realm 可被发现，加入仍取决于策略或声明。",
    );

    dict.set("setup.opt.history_access.since_join", "加入后历史");
    dict.set(
        "setup.opt.history_access.since_join.hint",
        "成员只能恢复当前成员身份加入之后的历史。此状态为终态，不能再放宽。",
    );
    dict.set(
        "setup.opt.history_access.all_history_for_current_members",
        "当前成员可访问全部历史",
    );
    dict.set(
        "setup.opt.history_access.all_history_for_current_members.hint",
        "每个当前成员都可恢复该领域保留的全部历史；以后只能单向收紧为加入后历史。",
    );

    dict.set("setup.opt.mls_activation.after_create", "创建后启动 MLS");
    dict.set(
        "setup.opt.mls_activation.after_create.hint",
        "要求历史范围为加入后，并先配置恢复材料；仅在 Genesis 被接纳后加密才生效。",
    );
    dict.set("setup.opt.mls_activation.not_now", "暂不启动");
    dict.set(
        "setup.opt.mls_activation.not_now.hint",
        "先创建明文 Realm，以后可单独通过 MLS Genesis 激活加密。",
    );

    dict.set("setup.opt.security_class.standard", "标准");
    dict.set(
        "setup.opt.security_class.standard.hint",
        "默认姿态。联邦策略可按 Realm 设置为开放或受限。",
    );
    dict.set("setup.opt.security_class.high_assurance", "高保障");
    dict.set(
        "setup.opt.security_class.high_assurance.hint",
        "收紧的默认值：联邦被强制为 restricted/closed/quarantine，并记录审计信号。",
    );

    dict.set("setup.opt.federation_policy.open", "开放");
    dict.set(
        "setup.opt.federation_policy.open.hint",
        "任何对端都可交互。security_class=high_assurance 时不允许。",
    );
    dict.set("setup.opt.federation_policy.restricted", "受限");
    dict.set(
        "setup.opt.federation_policy.restricted.hint",
        "对端白名单（治理 / 组织审核）。高保障等级的默认值。",
    );
    dict.set("setup.opt.federation_policy.closed", "关闭");
    dict.set(
        "setup.opt.federation_policy.closed.hint",
        "完全不联邦。用于纯内部 Realm。",
    );
    dict.set("setup.opt.federation_policy.quarantine", "隔离");
    dict.set(
        "setup.opt.federation_policy.quarantine.hint",
        "接受入站但先扣留待审。出站被阻断。",
    );

    dict.set("setup.opt.hash_profile.sha256", "SHA-256");
    dict.set(
        "setup.opt.hash_profile.sha256.hint",
        "默认值。各处都可互操作。",
    );
    dict.set("setup.opt.hash_profile.sha512", "SHA-512");
    dict.set(
        "setup.opt.hash_profile.sha512.hint",
        "更长的摘要。仅在部署策略要求时选择。",
    );
    dict.set("setup.opt.hash_profile.sha3_256", "SHA3-256");
    dict.set(
        "setup.opt.hash_profile.sha3_256.hint",
        "Keccak 系列。用于强制要求 SHA-3 的 FIPS 兼容部署。",
    );
    dict.set("setup.opt.hash_profile.blake3", "BLAKE3");
    dict.set(
        "setup.opt.hash_profile.blake3.hint",
        "在现代 CPU 上更快。仅在所有对端都支持 BLAKE3 时使用。",
    );

    dict.set("setup.opt.space_kind.space", "空间（通用）");
    dict.set("setup.opt.space_kind.space.hint", "");
    dict.set("setup.opt.space_kind.project", "项目");
    dict.set(
        "setup.opt.space_kind.project.hint",
        "一项工作的顶层范围；通常包含看板 / 列表。",
    );
    dict.set("setup.opt.space_kind.folder", "文件夹");
    dict.set(
        "setup.opt.space_kind.folder.hint",
        "纯导航容器。承载子空间 / 流程，但本身不是工作流。",
    );
    dict.set("setup.opt.space_kind.board", "看板");
    dict.set(
        "setup.opt.space_kind.board.hint",
        "看板 / 流水线视图。单元格以因果寄存器跟踪流程位置。",
    );
    dict.set("setup.opt.space_kind.list", "列表");
    dict.set(
        "setup.opt.space_kind.list.hint",
        "有序列表视图。适合待办 / 分诊 / 队列类界面。",
    );
}

/// Cross-axis policy warnings emitted by `views::setup::helpers`.
fn setup_policy_hint_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.policy_hint.secret_conflict", "组合无效");
    dict.set(
        "setup.policy_hint.secret_conflict.body",
        "保密空间不能同时公开准入或提供全网可读的历史。",
    );
    dict.set("setup.policy_hint.invite_public", "组合自相矛盾");
    dict.set(
        "setup.policy_hint.invite_public.body",
        "仅限邀请的发现策略配上公开加入，通常说明发现模型没有想清楚。",
    );
    dict.set(
        "setup.mls_activation.requires_registered_history",
        "启动 MLS 加密前，请选择有效的历史访问策略。",
    );
}

/// `ak.space.create` form and Space lifecycle actions.
fn setup_space_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.space.new_space", "新建空间");
    dict.set("setup.space.parent.root", "（根层级——无父级）");
    dict.set("setup.space.not_created", "尚未创建");
    dict.set(
        "setup.space.wire_shape.body",
        "ak.space.create 事件 + 可选的 parent_space_id。下方的生命周期操作会派发 ak.space.archive / restore / tombstone。",
    );
    dict.set("setup.space.lifecycle.hint", "归档 / 恢复 / 墓碑标记");
    dict.set(
        "setup.space.error.create_failed",
        "create_space 失败:{error}",
    );
    dict.set("setup.space.error.archive_failed", "归档失败:{error}");
    dict.set("setup.space.error.restore_failed", "恢复失败:{error}");
    dict.set("setup.space.error.tombstone_failed", "墓碑标记失败:{error}");
    dict.set(
        "setup.space.error.invalid_base_url",
        "无效的服务器地址:{error}",
    );
    dict.set("setup.space.field.title", "空间标题");
    dict.set(
        "setup.space.field.title_placeholder",
        "待办、路线图、新人引导…",
    );
    dict.set("setup.space.field.kind", "类型");
    dict.set("setup.space.field.summary_placeholder", "可选的描述。");
    dict.set("setup.space.field.parent", "父空间（可选）");
    dict.set(
        "setup.space.parent.no_realm",
        "请从侧栏的 Realm 或空间行选择“新建空间”，以确定所属 Realm。",
    );
    dict.set(
        "setup.space.parent.no_siblings",
        "该 Realm 下还没有同级空间——保留在根层级。",
    );
    dict.set("setup.space.action.create", "创建空间");
    dict.set("setup.space.outcome", "结果");
    dict.set("setup.space.outcome.hint", "空间创建");
    dict.set("setup.space.created", "已创建的空间");
    dict.set("setup.space.status", "状态");
    dict.set("setup.space.wire_shape", "线上结构");
    dict.set("setup.space.lifecycle", "生命周期操作");
    dict.set(
        "setup.space.lifecycle.empty",
        "请先在上方创建空间，才能对它执行生命周期操作。",
    );
    dict.set("setup.space.action.archive", "归档");
    dict.set(
        "setup.space.action.archive.title",
        "将状态置为已归档；服务端不会级联。",
    );
    dict.set("setup.space.action.restore", "恢复");
    dict.set(
        "setup.space.action.restore.title",
        "已归档 → 活跃；仅在已归档状态下有效。",
    );
    dict.set("setup.space.action.tombstone", "墓碑标记");
    dict.set(
        "setup.space.action.tombstone.title",
        "不可逆。若仍存在活跃的子空间 / 位置流程，服务端会拒绝。",
    );
    dict.set(
        "setup.space.tombstone_warning",
        "墓碑标记不可逆——只要还有任何子空间或位置流程处于活跃状态，服务端就会以 space_has_live_dependents 拒绝（规范 §3.4）。",
    );
    dict.set(
        "setup.space.state.submitting_create",
        "正在提交 ak.space.create…",
    );
    dict.set(
        "setup.space.state.submitting_archive",
        "正在提交 ak.space.archive…",
    );
    dict.set(
        "setup.space.state.submitting_restore",
        "正在提交 ak.space.restore…",
    );
    dict.set(
        "setup.space.state.submitting_tombstone",
        "正在提交 ak.space.tombstone…",
    );
    dict.set(
        "setup.space.state.created",
        "已在 {realm}{parent} 内创建空间 {id}（kind={kind}）",
    );
    dict.set("setup.space.state.archived", "已归档 {id}");
    dict.set("setup.space.state.restored", "已恢复 {id}");
    dict.set("setup.space.state.tombstoned", "已墓碑标记 {id}（不可逆）");
}

/// Setup entry overview.
fn setup_overview_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("setup.overview.surfaces", "设置入口");
    dict.set("setup.overview.surfaces.hint", "单一职责的入口");
    dict.set("setup.overview.realm.hint", "安全边界引导");
    dict.set("setup.overview.realm.open", "打开新建 Realm");
    dict.set("setup.overview.space.hint", "Realm 内的导航容器");
    dict.set(
        "setup.overview.space.body",
        "把鼠标悬停在左侧栏的 Realm 或空间上，点击行内的 + ——这是标准入口，因为它会替你预填父级上下文。下面的链接会打开一个空白表单（你需要自己选择 Realm）。",
    );
    dict.set("setup.overview.space.open", "打开空白表单");
    dict.set("setup.overview.onboarding", "新人引导");
    dict.set("setup.overview.onboarding.hint", "身份引导");
    dict.set("setup.overview.onboarding.open", "打开新人引导");
    dict.set("setup.overview.search", "搜索");
    dict.set("setup.overview.search.hint", "参与者 / handle / Realm");
    dict.set("setup.overview.search.open", "打开搜索");
    dict.set("setup.overview.board", "看板");
    dict.set("setup.overview.board.hint", "引导完成之后");
    dict.set("setup.overview.board.open_current", "打开当前 Realm");
    dict.set("setup.overview.board.open", "打开看板");
    dict.set("setup.overview.moved", "变更说明");
    dict.set("setup.overview.moved.hint", "信息架构梳理");
    dict.set("setup.overview.badge.onboarding", "新人引导 = 身份引导");
    dict.set("setup.overview.badge.search", "搜索 = 发现与人");
    dict.set("setup.overview.badge.realm", "新建 Realm = 安全边界引导");
    dict.set("setup.overview.badge.settings", "设置 = 恢复与运维");
}

/// Breadcrumb and context-bar labels resolved by `app::feature_gate`.
fn route_label_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("route.dashboard", "主页");
    dict.set("route.login", "登录");
    dict.set("route.register", "创建身份");
    dict.set("route.realms_manage", "管理 Realm");
    dict.set("route.principal_control", "身份控制");
    dict.set("route.realm", "Realm");
    dict.set("route.chat", "讨论");
    dict.set("route.direct", "私聊");
    dict.set("route.contacts_manage", "管理联系人");
    dict.set("route.contacts", "联系人");
    dict.set("route.directory", "搜索");
    dict.set("route.setup", "设置向导");
    dict.set("route.setup_realms", "新建 Realm");
    dict.set("route.setup_new_space", "新建空间");
    dict.set("route.account", "账号");
    dict.set("route.settings", "设置");
    dict.set("route.notifications", "通知");
    dict.set("route.realm_members", "成员");
    dict.set("route.realm_admin", "Realm 设置");
    dict.set("route.realm_admin.profile", "资料");
    dict.set("route.realm_admin.access", "访问策略");
    dict.set("route.realm_admin.security", "安全与 MLS");
    dict.set("route.realm_admin.federation", "联邦信任");
    dict.set("route.realm_admin.repair", "修复与危险操作");
    dict.set("route.audit", "活动与诊断");
    dict.set("route.developer", "活动与诊断");
    dict.set("route.board", "看板视图");
    dict.set("route.call", "通话");
    dict.set("route.recovery", "恢复");
    dict.set("route.devices", "设备");
    dict.set("route.devices_pair", "添加设备");
    dict.set("route.onboarding", "新人引导");
    dict.set("route.quarantine", "待你决定");
    dict.set("route.applets", "小程序");

    dict.set("route.settings.server", "账号与服务器");
    dict.set("route.settings.storage", "设备存储");
    dict.set("route.settings.encryption", "安全");
    dict.set("route.settings.mimi", "集成");
    dict.set("route.settings.privacy", "隐私与分享");
    dict.set("route.settings.invite_policy", "谁可以邀请我");
    dict.set("route.settings.blocklist", "已屏蔽的参与者");
    dict.set("route.settings.capabilities", "能力");
    dict.set("route.settings.theme", "外观与语言");
    dict.set("route.settings.release", "诊断");
}

/// Plain-language copy for the inline prompts, banners, and manage
/// pages migrated off hardcoded literals. Keep both locales in this
/// same list shape: every key gets an en value here and a zh value in
/// `zh.rs`'s `prompt_copy_strings`, and the parity test enforces it.
fn prompt_copy_strings(dict: &mut BuiltinTranslationDict) {
    dict.set("did_health.label.degraded", "受限");
    dict.set("did_health.label.metadata", "元数据");
    dict.set("did_health.label.outage", "离线");
    dict.set("did_health.label.server_metadata", "服务器元数据");
    dict.set("did_health.title.degraded", "身份核验受限");
    dict.set("did_health.title.metadata_mismatch", "身份信息格式不匹配");
    dict.set("did_health.title.unavailable", "身份核验离线");
    dict.set("did_health.title.service_unavailable", "身份服务不可用");
    dict.set(
        "did_health.detail.metadata_mismatch",
        "身份服务已响应，但当前应用无法读取其数据格式。请在更新应用或身份服务后重新连接。",
    );
    dict.set(
        "did_health.detail.partial",
        "部分身份核验当前不可用。涉及信任的操作仍处于暂停状态。",
    );
    dict.set(
        "did_health.detail.unavailable",
        "身份服务暂时不可用，等待服务器恢复。已保存的内容仍可查看。",
    );
    dict.set(
        "did_health.detail.server_metadata",
        "此服务器未提供预期的身份元数据,身份核验已被阻止。",
    );
    dict.set(
        "did_health.detail.blocked",
        "在服务恢复之前,身份核验无法进行。",
    );
    dict.set(
        "recovery_setup.err_requires_account",
        "请先登录,再设置恢复密钥。",
    );
    dict.set(
        "recovery_setup.err_generation_failed",
        "无法生成恢复密钥({error})。请重试。",
    );
    dict.set(
        "recovery_setup.status_after_generate",
        "请把这 24 个词抄写下来离线保存,然后重新输入。目前还没有发布任何内容。",
    );
    dict.set("recovery_setup.generating", "正在生成恢复密钥…");
    dict.set(
        "recovery_setup.generating_replacement",
        "正在生成新的恢复密钥…",
    );
    dict.set(
        "recovery_setup.save_first_guard",
        "请先保存这 24 个词,然后在下方确认。",
    );
    dict.set("recovery_setup.aria_label", "设置恢复密钥");
    dict.set("recovery_setup.title", "设置恢复密钥(24 词)");
    dict.set("recovery_setup.subtitle", "启用加密前必需");
    dict.set("recovery_setup.device_unauthorized", "此设备尚未获得保存恢复数据的授权。这些词只显示在当前屏幕上。请先授权此设备并用相同的词重试,或使用已有的恢复密钥恢复。");
    dict.set(
        "recovery_setup.registered",
        "请输入注册此账号时保存的 24 个助记词。新密钥无法解锁注册时绑定的恢复策略。",
    );
    dict.set("recovery_setup.intro", "在此生成 24 个词,并把它们抄写下来妥善离线保存,然后即可使用加密 Realm。Arkret 无法帮你找回这些词。");
    dict.set("recovery_setup.generated_key_label", "恢复密钥(24 词)");
    dict.set("recovery_setup.copied", "已复制");
    dict.set("recovery_setup.copy_words", "复制词句");
    dict.set("recovery_setup.download", "下载 .txt");
    dict.set(
        "recovery_setup.save_warning",
        "请立即保存这些词。它们不会被上传,关闭此窗口后将无法再次查看。",
    );
    dict.set("recovery_setup.confirm_label", "重新输入已保存的恢复密钥");
    dict.set(
        "recovery_setup.confirm_placeholder",
        "输入或粘贴你保存的 24 个词",
    );
    dict.set(
        "recovery_setup.confirm_hint",
        "只有完全匹配才能继续。如果抄错了,请生成新密钥并保存新的那份。",
    );
    dict.set("recovery_setup.restore_button", "使用已有的恢复密钥恢复");
    dict.set("recovery_setup.close", "关闭");
    dict.set("recovery_setup.try_again", "重试");
    dict.set("recovery_setup.generating_button", "正在生成…");
    dict.set("recovery_setup.not_now", "暂不设置");
    dict.set("recovery_setup.regenerate", "生成新密钥");
    dict.set("recovery_setup.close_unpublished", "关闭且暂不发布");
    dict.set(
        "recovery_setup.err_word_count",
        "你输入了 24 个词中的 {entered} 个。请补全后再确认。",
    );
    dict.set(
        "recovery_setup.err_word_mismatch",
        "第 {index} 个词与此恢复密钥不匹配。请修正后再次确认。",
    );
    dict.set(
        "recovery_setup.publishing",
        "已确认保存无误。正在发布恢复设置和首个加密备份…",
    );
    dict.set(
        "recovery_setup.metadata_save_failed",
        "恢复已设置完成,但本地信息未能保存到此设备。",
    );
    dict.set("recovery_setup.confirm_button", "确认已保存的密钥");
    dict.set("identity.tier.cached", "缓存名称");
    dict.set(
        "identity.tier.cached_detail",
        "这是本地保存的旧名称,刚才没能重新核对。",
    );
    dict.set("identity.tier.name_only", "未核验名称");
    dict.set(
        "identity.tier.name_only_detail",
        "这是此前记录下来的名称,不是核验过的名称。",
    );
    dict.set("identity.tier.unresolved", "名称不可用");
    dict.set(
        "identity.tier.unresolved_detail",
        "没能查到这个账号的名称,这里显示的是账号标识。",
    );
    dict.set("settings.devices.title", "设备访问");
    dict.set(
        "settings.devices.subtitle",
        "查看受信任的设备,或批准一台新设备。",
    );
    dict.set("settings.devices.help", "管理绑定到你账户的设备。吊销设备会把它移出活跃设备集合,并在它参与的每个端到端加密 Realm 中移除对应的 MLS 叶节点。");
    dict.set("settings.devices.tabs_aria_label", "设备设置");
    dict.set("settings.devices.tab_list", "设备");
    dict.set("settings.devices.tab_add", "添加设备");
    dict.set("settings.devices.refresh", "刷新");
    dict.set("settings.devices.active_title", "活跃设备");
    dict.set("settings.devices.empty_title", "还没有加载到设备");
    dict.set(
        "settings.devices.empty_message",
        "正在加载你的设备…也可以点击“刷新”重试。",
    );
    dict.set("settings.devices.column_device", "设备");
    dict.set("settings.devices.column_verification", "验证状态");
    dict.set("settings.devices.column_authorized", "授权时间");
    dict.set("settings.devices.column_actions", "操作");
    dict.set("settings.devices.this_device", "当前设备");
    dict.set("settings.devices.state_verified", "已验证");
    dict.set("settings.devices.state_unresolved", "待解析");
    dict.set("settings.devices.state_stale", "已失效");
    dict.set("settings.devices.source_title", "验证来源：{source}");
    dict.set("settings.devices.source_genesis", "账户创建");
    dict.set("settings.devices.source_pairing_code", "配对码");
    dict.set("settings.devices.custody_self", "自行保管");
    dict.set("settings.devices.custody_enterprise", "企业托管");
    dict.set(
        "settings.devices.generation",
        "第 {number} 代 · {custody}。",
    );
    dict.set(
        "settings.devices.anchor",
        "本机是锚点设备，授权不受 90 天限制。",
    );
    dict.set(
        "settings.devices.certificate",
        "由 {issuer} 批准，到期时间为 {expiry}。",
    );
    dict.set(
        "settings.devices.renew_soon",
        "请在一周内使用可批准设备续签。",
    );
    dict.set("settings.devices.can_approve", "本机可以批准其他端点。");
    dict.set(
        "settings.devices.cannot_approve",
        "仅锚点或一级设备可批准其他端点。",
    );
    dict.set(
        "settings.devices.authority_missing",
        "无法确认本机签发权限。请刷新设备列表，必要时恢复账号。",
    );
    dict.set(
        "settings.devices.fenced",
        "此设备属于上一代，仅在确认仍由你控制时批准。",
    );
    dict.set("settings.devices.authority_warning", "首次联系时，服务端可能隐瞒撤销记录。撤销权限无法收回已共享的内容。若没有可批准的设备在线，请恢复账号。");
    dict.set(
        "settings.devices.reconfirm_wait",
        "请在 15 分钟内登录设备 {device}，以完成重新确认。",
    );
    dict.set("settings.devices.reconfirm_success", "设备已获批准。");
    dict.set("settings.devices.reconfirm_failed", "设备批准失败。{error}");
    dict.set("settings.devices.source_reconfirmation", "换代后重新确认");
    dict.set("settings.devices.source_recovery", "账户恢复");
    dict.set("settings.devices.state_title", "设备验证状态:{state}");
    dict.set("settings.devices.revoke_title", "吊销设备");
    dict.set(
        "settings.devices.revoke_recovery_label",
        "恢复密钥(24 个词)",
    );
    dict.set(
        "settings.devices.revoke_recovery_placeholder",
        "你的 24 词恢复密钥 —— 轮换加密历史备份时必须提供",
    );
    dict.set("settings.devices.revoke_confirm", "确认吊销");
    dict.set("settings.devices.accept_title", "用链接批准");
    dict.set(
        "settings.devices.accept_body",
        "在此粘贴新设备生成的完整配对链接。核对比对码与设备身份后批准。",
    );
    dict.set(
        "settings.devices.accept_placeholder",
        "粘贴完整配对链接(…#token=…&proof=…)",
    );
    dict.set("settings.devices.session_active", "已登录");
    dict.set("settings.devices.session_inactive", "未登录");
    dict.set("agents.key.reconfirm", "重新批准原运行钥");
    dict.set("settings.devices.reconfirm", "批准此设备重新加入");
    dict.set("settings.devices.revoke_self_blocked", "不能吊销当前设备");
    dict.set("settings.devices.revoke", "吊销");
    dict.set("settings.devices.revoke_body_before", "这会写入 ");
    dict.set("settings.devices.revoke_body_after", " 到你的主控 Realm,把该设备移出它参与的每个端到端加密 Realm,并轮换账户 MLS 历史密钥。此操作无法撤销。");
    dict.set("settings.devices.accept_resolving", "正在解析…");
    dict.set("settings.devices.accept_resolve", "解析链接");
    dict.set(
        "settings.devices.accept_rejected",
        "已忽略这次配对请求,没有批准任何设备。",
    );
    dict.set("settings.devices.accept_device_name", "设备名称");
    dict.set("settings.devices.accept_device_id", "设备标识");
    dict.set("settings.devices.accept_key_fingerprint", "密钥指纹");
    dict.set("settings.devices.accept_gate_audience", "批准账户服务器");
    dict.set("settings.devices.accept_account_id", "将要加入的账户");
    dict.set("settings.devices.accept_code_title", "用比对码批准");
    dict.set(
        "settings.devices.accept_code_body",
        "输入新设备上显示的 8 位比对码。它指向与链接完全相同的那一条请求;取回请求本身不批准任何设备。",
    );
    dict.set("settings.devices.accept_code_placeholder", "8 位比对码");
    dict.set("settings.devices.accept_code_claim", "查取比对码");
    dict.set("settings.devices.accept_code_claiming", "正在查取…");
    dict.set("settings.devices.accept_unnamed_device", "未提供");
    dict.set("settings.devices.revoke_threat_note", "吊销不等于远程擦除。它无法删除该设备上已经复制走的密钥或缓存历史。请把丢失或被盗的设备当作仍能读取它在吊销前留存的一切内容。");
    dict.set("audit.title", "审计日志");
    dict.set("audit.help", "有些 Realm 会记录每一次读取,有些会记录每一次写入。此视图只读,只显示这台设备已经看到的记录。");
    dict.set("audit.access_events", "已记录的读取");
    dict.set("audit.access_events_hint", "在 Realm 记录每次读取时产生");
    dict.set("audit.total_observed", "本机共计");
    dict.set("audit.total_observed_hint", "仅统计这台设备已同步到的部分");
    dict.set("audit.empty_title", "还没有审计记录");
    dict.set(
        "audit.empty_message",
        "目前还没有任何记录。只有在设置要求记录的 Realm 中才会出现。",
    );
    dict.set("quarantine.title", "待你决定");
    dict.set(
        "quarantine.status",
        "等你决定的事项只为你自己私密保存。等同意流程可用后,这里会出现审阅控件。",
    );
    dict.set("quarantine.invite_delivery_title", "邀请");
    dict.set(
        "quarantine.invite_delivery_hint",
        "有人邀请你加入一个 Realm。同意会建立一条 consent 授权;是否接受这封邀请本身,你仍可另行决定。",
    );
    dict.set("quarantine.consent_request_title", "联系许可请求");
    dict.set(
        "quarantine.consent_request_hint",
        "有人请求你允许他联系你。同意只会建立一条 consent 授权,没有别的对象要接受;对方之后会自己再来。",
    );
    dict.set("quarantine.empty", "目前没有需要你决定的事项。");
    dict.set("quarantine.scope_label", "请求用于");
    dict.set(
        "consent.grant.grantee_station_label",
        "被授权方 Station DID（除非上方填写完整账号选择器，否则必填）",
    );
    dict.set(
        "consent.request.holder_station_label",
        "持有方 Station DID（除非上方填写完整账号选择器，否则必填）",
    );
    dict.set("quarantine.expires_label", "超时丢弃");
    dict.set("theme.switcher_aria_label", "主题");
    dict.set("common.delete", "删除");
    dict.set("app.boot.opening_secure_storage", "正在打开安全存储");
    dict.set("app.boot.account_restore_failed", "无法恢复本地账户数据");
    dict.set(
        "app.boot.account_restore_retry",
        "已保留此账户的本地数据。可以重新加载以重试，也可以登录其他账户。",
    );
    dict.set("app.boot.loading_keys", "正在加载账户与设备的加密密钥…");
    dict.set("app.recovery.incomplete_title", "恢复设置尚未完成");
    dict.set("app.recovery.incomplete_body", "在依赖这个账户之前，先生成你的恢复密钥（24 个词）。备份在服务器上只以密文保存；Arkret 无法替你找回这 24 个词。");
    dict.set("app.recovery.configure", "去设置恢复");
    dict.set("app.recovery.history_status", "加密历史状态");
    dict.set("app.recovery.history_status_body", "恢复加密历史需要一份账户 MLS 密钥材料；如果这是全新账户，等你第一次写入加密内容、生成可备份的材料之后，应用会再次提示。");
    dict.set("app.nav.main_navigation", "主导航");
    dict.set("app.nav.resize_menu", "拖动调整菜单宽度");
    dict.set("app.nav.scope_toggle", "协作与联系人");
    dict.set("app.nav.show_navigation", "显示导航");
    dict.set("app.nav.hide_navigation", "隐藏导航");
    dict.set("app.brand.home", "Inkson | Arkret 首页");
    dict.set("app.main_content", "主内容");
    dict.set("app.sidebar.hide_own_agents", "隐藏你的 AI 助理");
    dict.set("app.sidebar.show_own_agents", "显示你的 AI 助理");
    dict.set("app.sidebar.opening", "正在打开…");
    dict.set("app.sidebar.agent_badge", "AI 助理");
    dict.set("app.sidebar.public_agent_badge", "公开助理");
    dict.set("app.sidebar.private_agent_badge", "私有助理");
    dict.set("app.sidebar.remark", "备注");
    dict.set("app.sidebar.remark_title", "本地备注（只对这个账户可见）");
    dict.set("app.sidebar.direct_badge", "私聊");
    dict.set("app.sidebar.agent_count", "助理 {count}");
    dict.set("app.sidebar.contact_actions", "联系人操作");
    dict.set("app.sidebar.resize", "调整侧栏宽度");
    dict.set("app.sidebar.join_realm", "加入已有 Realm");
    dict.set("app.sidebar.realm_actions", "Realm 操作");
    dict.set("app.sidebar.expand_realm", "展开 Realm");
    dict.set("app.sidebar.collapse_realm", "收起 Realm");
    dict.set("app.sidebar.close_row_actions", "关闭这一行的操作");
    dict.set("app.sidebar.delete_contact", "删除联系人");
    dict.set("app.topbar.current_view", "当前视图：{surface}");
    dict.set("app.topbar.open_global_search", "打开全局搜索");
    dict.set("app.account.did", "DID");
    dict.set("app.account.server", "服务器");
    dict.set("app.account.switch_accounts", "切换账号");
    dict.set("app.account.manage", "管理账号");
    dict.set("app.account.edit_profile", "编辑个人资料");
    dict.set("app.account.current", "当前账号");
    dict.set("settings.app_sessions.title", "应用登录会话");
    dict.set("settings.app_sessions.loading", "正在检查登录提供方…");
    dict.set(
        "settings.app_sessions.unavailable",
        "当前登录提供方未提供此账号的应用会话管理入口。",
    );
    dict.set(
        "settings.app_sessions.failed",
        "暂时无法读取登录提供方信息。重新打开账号设置可重试。",
    );
    dict.set("settings.app_sessions.open", "前往登录提供方管理应用会话");
    dict.set("settings.account.session_title", "此设备上的会话");
    dict.set(
        "settings.account.sign_out_hint",
        "退出后，其他账号仍会保持登录。",
    );
    dict.set("app.account.sign_out_current", "退出当前账号");
    dict.set(
        "app.account.logout_unconfirmed",
        "已在本机退出，尚未确认远端会话是否已终止。",
    );
    dict.set("app.account.sign_out_all", "退出所有账号");
    dict.set("app.account.signing_out", "正在退出登录…");
    dict.set("app.account.sign_out_failed", "未能完成退出登录，请重试。");
    dict.set("app.account.switching", "正在切换账号…");
    dict.set("app.account.switch", "切换账号");
    dict.set("app.account.unnamed", "未命名账号");
    dict.set("login.cancel_previous", "取消并返回上一个账号");
    dict.set(
        "login.device_revocation_pending",
        "此设备的撤销操作正在处理中。请先在已授权设备上检查状态，再重试登录。",
    );
    dict.set(
        "login.device_revoked",
        "此设备已被撤销。请使用已授权设备或账号恢复材料设置新设备。",
    );
    dict.set(
        "login.device_generation_fenced",
        "此设备属于较早的恢复代次。请先检查账号恢复状态，再重试登录。",
    );
    dict.set(
        "login.superseded",
        "此次登录已被后续操作取代。请返回当前账号，或重新发起登录。",
    );
    dict.set("login.restart_sign_in", "请重新发起登录。");
    dict.set(
        "login.device_store_retry",
        "无法读取已保存的设备安全数据。请确认浏览器存储可用后重试登录。",
    );
    dict.set("login.saved_device_key_missing", "浏览器保留了这个账号的记录，但缺少原设备密钥。请使用另一台已授权设备批准本设备，或选择账号恢复。");
    dict.set("app.account.return_previous", "返回上个账号");
    dict.set("app.account.choose", "选择已保存的账号");
    dict.set("app.account.add", "登录另一个账号");
    dict.set(
        "app.account.saved_unavailable",
        "无法读取已保存的账号，数据已保留。",
    );
    dict.set(
        "app.account.switch_failed",
        "账号切换失败，已保存的账号已保留，请重试。",
    );
    dict.set("account.not_signed_in", "尚未登录");
    dict.set("visibility.pill_title", "谁可以找到并看到它");
    dict.set("moderation.workbench_aria_label", "内容处置");
    dict.set("moderation.decide_title", "记录一次处置");
    dict.set("moderation.decide_badge", "处置");
    dict.set("moderation.target_placeholder", "这次处置针对的对象");
    dict.set("moderation.decide_submit", "记录处置");
    dict.set("moderation.standing_title", "生效中的处置");
    dict.set("moderation.pending_tab", "待复核队列");
    dict.set("moderation.pending_empty", "暂无待人工复核的条目。");
    dict.set("moderation.approve", "放行");
    dict.set("moderation.reject", "驳回");
    dict.set(
        "moderation.standing_empty",
        "这台设备上还没有生效中的处置。",
    );
    dict.set(
        "moderation.decision_row_summary",
        "针对 {target} —— {reason}",
    );
    dict.set("moderation.lift", "撤销处置");
    dict.set("device_pair.aria_label", "有新设备正在请求访问你的账户");
    dict.set("device_pair.title", "新设备请求加入你的账户");
    dict.set("device_pair.subtitle", "设备配对");
    dict.set(
        "device_pair.body",
        "有设备请求加入你的账户。仅当此操作由你发起时才批准——先比对两台设备上显示的下方代码。",
    );
    dict.set("device_pair.platform", "平台:{platform}");
    dict.set("device_pair.expires", "请求过期时间 {time}");
    dict.set("device_pair.compare_code", "请在两台设备上比对此代码");
    dict.set("device_pair.approving", "正在批准…");
    dict.set("device_pair.err_approval_failed", "无法批准该设备:{error}");
    dict.set("device_pair.reject", "拒绝");
    dict.set("device_pair.approve", "批准");
    dict.set(
        "agent_runtime.aria_label",
        "有代理运行时正在请求访问你的账户",
    );
    dict.set("agent_runtime.title", "连接代理");
    dict.set("agent_runtime.subtitle", "代理配对");
    dict.set(
        "agent_runtime.body",
        "核对代理应用中的 8 位数字，然后批准此连接。",
    );
    dict.set(
        "agent_runtime.replacement_warning",
        "这将替换一个处于活跃或暂停状态的代理的运行时密钥。",
    );
    dict.set("agent_runtime.slug", "标识:{slug}");
    dict.set("agent_runtime.compare_code", "批准前请比对此代码");
    dict.set("agent_runtime.permissions", "请求的权限");
    dict.set(
        "agent_runtime.scope_ceiling",
        "仅限你另外授权的对话和内容；具体资源限制见详情。",
    );
    dict.set(
        "agent_runtime.until_revoked",
        "连接授权持续有效，直到你撤销。",
    );
    dict.set("agent_runtime.technical_details", "技术详情");
    dict.set("agent_runtime.error_details", "错误详情");
    dict.set("agent_runtime.agent_id", "代理身份");
    dict.set("agent_runtime.station", "服务器身份");
    dict.set("agent_runtime.verification_method", "密钥标识");
    dict.set("agent_runtime.requested_scope", "完整权限范围");
    dict.set("agent_runtime.replaced_authorizations", "被替换的连接");
    dict.set("agent_runtime.permission_read", "读取已授权的内容");
    dict.set(
        "agent_runtime.permission_metadata",
        "读取已授权对象的元数据",
    );
    dict.set("agent_runtime.permission_post", "在已授权的对话中发送消息");
    dict.set("agent_runtime.permission_react", "回应消息");
    dict.set("agent_runtime.permission_draft", "提交草稿和操作供你批准");
    dict.set("agent_runtime.permission_organize", "组织对话和关联");
    dict.set(
        "agent_runtime.permission_discover_realms",
        "查看此 Agent 已加入的 Realm",
    );
    dict.set(
        "agent_runtime.permission_sync",
        "接收更新并在重连后补齐消息",
    );
    dict.set("agent_runtime.permission_submit", "提交已授权的操作");
    dict.set(
        "agent_runtime.permission_encrypted",
        "收发加密消息并管理消息密钥",
    );
    dict.set("agent_runtime.permission_presence", "发送在线活动信号");
    dict.set(
        "agent_runtime.permission_resources",
        "读取已授权内容附带的资源",
    );
    dict.set("agent_runtime.permission_other", "额外权限：{action}");
    dict.set(
        "agent_runtime.error_network",
        "无法连接配对服务。请检查连接后重试。",
    );
    dict.set(
        "agent_runtime.error_pending",
        "批准已提交，正在等待激活。请先等待代理连接，无需重新配对。",
    );
    dict.set(
        "agent_runtime.error_failed",
        "无法完成配对。请展开错误详情查看实际原因。",
    );
    dict.set(
        "agent_runtime.permission_review",
        "代你执行的操作需要你逐次批准",
    );
    dict.set("agent_runtime.runtime_key", "运行时密钥");
    dict.set("agent_runtime.pairing_expires", "配对码于 {time} 过期");
    dict.set("agent_runtime.rejecting", "正在拒绝请求并更换配对代码…");
    dict.set("agent_runtime.rejected", "已拒绝请求并更换配对代码。");
    dict.set(
        "agent_runtime.err_rotate_failed",
        "无法更换配对代码。{error}",
    );
    dict.set("agent_runtime.reject_rotate", "拒绝并更换代码");
    dict.set("agent_runtime.dismiss", "忽略");
    dict.set("agent_runtime.err_no_account", "请先登录,再批准。");
    dict.set(
        "agent_runtime.err_invalid_request",
        "运行时密钥请求无效。{error}",
    );
    dict.set("agent_runtime.approving", "正在批准代理运行时…");
    dict.set(
        "agent_runtime.approved_current",
        "运行时密钥已批准（{id}）。",
    );
    dict.set(
        "agent_runtime.err_approval_failed",
        "无法批准运行时密钥。{error}",
    );
    dict.set("agent_runtime.approving_button", "正在批准…");
    dict.set("agent_runtime.approve", "批准");
    dict.set("manage.realms_title", "管理 Realm");
    dict.set("manage.realms_start_title", "新建或加入 Realm");
    dict.set(
        "manage.realms_start_hint",
        "创建自己的共享工作空间，或通过邀请加入已有的空间。",
    );
    dict.set(
        "manage.realms_create_hint",
        "在同一个空间中协作管理看板、聊天和成员。",
    );
    dict.set("manage.realms_collection", "我的 Realm");
    dict.set("manage.principal_control_button", "PCR");
    dict.set(
        "manage.principal_control_subtitle",
        "用于系统身份与设备授权，与协作 Realm 分开管理。",
    );
    dict.set("manage.principal_control_purpose_label", "用途");
    dict.set(
        "manage.principal_control_purpose_value",
        "身份、设备授权与恢复控制",
    );
    dict.set("manage.principal_control_realm_id", "Realm ID");
    dict.set(
        "manage.principal_control_no_business_surfaces",
        "该控制面 Realm 不提供 Board、Space、讨论、成员等业务页面。",
    );
    dict.set(
        "manage.principal_control_unavailable",
        "已接受的 Principal Control Realm 尚未进入本地投影。",
    );
    dict.set("manage.back_to_realms", "返回 Realm 管理");
    dict.set(
        "manage.realms_empty_hint",
        "同步完成后,Realm 将显示在这里。",
    );
    dict.set("manage.no_results_hint", "换个搜索词试试,以显示更多结果。");
    dict.set("manage.row_encrypted", "已加密");
    dict.set("manage.row_unencrypted", "未加密");
    dict.set("manage.row_spaces", "{count} 个空间");
    dict.set("manage.contacts_title", "管理联系人");
    dict.set("manage.search_contacts", "搜索联系人");
    dict.set(
        "manage.contacts_empty_hint",
        "加载完成后,你的联系人将显示在这里。",
    );
    dict.set("manage.contacts_no_results", "没有匹配的联系人");
    dict.set("manage.contact_no_scopes", "无共享范围");
    dict.set("manage.contact_dm", "私聊 {state}");
    dict.set("manage.contact_no_dm", "无私聊");
    dict.set("poll_provisional", "投票等待已验证历史");
    dict.set("contacts.clear_filter", "清除搜索");
    dict.set("kanban.ui.summary", "摘要");
    dict.set("kanban.ui.add_summary", "添加摘要");
    dict.set("kanban.ui.edit_summary", "编辑摘要与标签");
    dict.set("kanban.ui.add_description", "添加描述");
    dict.set("kanban.ui.edit_description", "编辑描述");
    dict.set("kanban.ui.add_labels", "添加标签");
    dict.set("kanban.ui.security", "加密状态");
    dict.set("kanban.ui.discussion_scope", "讨论范围");
    dict.set("kanban.ui.people_time", "负责人和时间");
    dict.set("kanban.ui.status_labels", "标签");
    dict.set("kanban.ui.access_technical", "访问与技术信息");
    dict.set("search.time_unknown", "时间未提供");
    dict.set("search.empty_body", "正文为空");
    dict.set("search.metadata_only", "仅有元数据，当前没有可显示的正文");

    dict.set("common.loading", "加载中…");
    dict.set("call.control.mute", "静音");
    dict.set("call.control.unmute", "取消静音");
    dict.set("call.control.camera_on", "打开摄像头");
    dict.set("call.control.camera_off", "关闭摄像头");
    dict.set("call.control.share_screen", "共享屏幕");
    dict.set("call.control.stop_sharing", "停止共享");
    dict.set("call.control.record", "录制");
    dict.set("call.control.stop_recording", "停止录制");
    dict.set("call.control.transcribe", "转写");
    dict.set("call.control.stop_transcribing", "停止转写");
    dict.set("call.control.leave", "挂断通话");
    dict.set("call.control.you", "你");
    dict.set("call.control.participant", "通话参与者");
    dict.set("call.heading", "通话");
    dict.set("call.back_to_chat", "返回聊天");
    dict.set("call.members_failed", "无法加载成员。");
    dict.set("call.confirm", "开始通话");
    dict.set("call.video_label", "视频通话");
    dict.set("call.voice_label", "语音通话");
    dict.set("call.invite_one", "呼叫 1 人");
    dict.set("call.invite_count", "呼叫 {count} 人");
    dict.set("call.members_loading", "正在加载成员…");
    dict.set("call.peer_missing", "暂时无法获取此联系人的通话信息。");
    dict.set("call.members_empty", "当前没有可呼叫的成员。");
    dict.set("call.phase.prepare", "选择参与者");
    dict.set("call.phase.outgoing", "正在呼叫");
    dict.set("call.phase.incoming", "来电");
    dict.set("call.phase.connecting", "正在连接");
    dict.set("call.phase.active", "通话中");
    dict.set("call.phase.ended", "通话已结束");
    dict.set("call.start_direct", "发起一对一通话");
    dict.set("call.start_group", "发起群组通话");
    dict.set("call.recording_pending", "等待录制确认");
    dict.set("call.recording_stopped", "录制已停止，正在生成加密录制文件");
    dict.set("call.recording_ready", "加密录制文件已就绪");
    dict.set("call.recording_failed", "录制失败");
    dict.set("call.recording_active", "录制中");
    dict.set("call.transcription_pending", "等待转写确认");
    dict.set("call.history_title", "录音与转写记录");
    dict.set("call.history_play", "播放录音");
    dict.set("call.history_transcript", "查看转写");
    dict.set("call.history_processing", "处理中…");
    dict.set("call.history_empty", "暂无可用的录音或转写");
    dict.set(
        "call.history_unavailable",
        "暂时无法读取记录，请检查网络和恢复密钥。",
    );
    dict.set(
        "call.transcription_stopped",
        "转写已停止，正在生成加密转写文件",
    );
    dict.set("call.transcription_ready", "加密转写文件已就绪");
    dict.set("call.transcription_failed", "转写失败");
    dict.set("call.transcription_active", "转写中");
    dict.set("call.moderation", "通话管理");
    dict.set("call.choose_target", "选择通话对象");
    dict.set("call.technical_details", "通话技术信息");
    dict.set("call.manual_targets", "高级：手动指定通话对象");
    dict.set("call.choose_members", "选择参与者");
    dict.set(
        "call.context_hint",
        "尚无可用成员上下文。可先打开对应讨论，或在高级设置中填写已知对象。",
    );

    dict.set("permissions.exact", "查看精确的权限上限清单");
    dict.set("permissions.sources", "查看权限、范围与来源详情");
    dict.set("permissions.ceiling_note", "以下是创建时配置的能力上限，不代表当前实际可用权限；实际访问仍取决于 Realm 成员资格、参与范围、有效授权和运行状态。");
    dict.set("permissions.read_ceiling", "读取上限");
    dict.set("permissions.write_ceiling", "写入与提议上限");
    dict.set("permissions.none", "未选择对应预设；精确动作见详情");
    dict.set("permissions.controller", "负责账号");
    dict.set("permissions.account_station", "账号 Station");
    dict.set("permissions.runtime_location_note", "账号 Station 不等于运行位置。当前投影未披露物理运行位置；配对与换端不会改变 PCR 权威或历史访问资格。");
    dict.set(
        "permissions.no_runtime_key",
        "尚无已报告的运行密钥授权；配对、暂停或失效均不表示可用。",
    );
    dict.set("permissions.key_expiry", "运行密钥到期");
    dict.set(
        "permissions.no_fixed_expiry",
        "未设置固定到期时间；仍受撤销与其它约束",
    );
    dict.set(
        "permissions.details_unavailable",
        "尚未加载权限详情，不能据此确认可用能力。",
    );
    dict.set(
        "permissions.package_needed",
        "提供完整的注册材料后，将列出包所请求的动作供逐项选择。",
    );
    dict.set("permissions.package_unverified", "申请权限 · 待批准");
    dict.set("permissions.package_expiry", "包到期");
    dict.set("permissions.plan_note", "请核对安装计划。");
    dict.set("permissions.action_read_events", "读取获授权的事件");
    dict.set("permissions.action_read_objects", "读取获授权的对象");
    dict.set("permissions.action_send", "创建消息");
    dict.set("permissions.action_react", "添加回应");
    dict.set("permissions.action_create_strand", "创建 Strand");
    dict.set("permissions.action_update_strand", "更新 Strand");
    dict.set("permissions.action_relate", "创建关联");
    dict.set("permissions.action_read_blob", "读取获授权的附件");
    dict.set("permissions.action_other", "其他请求能力，请核对精确定义");
}
