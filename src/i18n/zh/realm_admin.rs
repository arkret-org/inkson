use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("realm_admin.members", "成员");
    dict.set("realm_admin.access", "访问控制");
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
    dict.set("realm_admin.roster.agent_paused", "已暂停");
    dict.set("realm_admin.roster.agent_deactivated", "已停用");
    dict.set("realm_admin.roster.in_realm", "已在 Realm 中");
}
