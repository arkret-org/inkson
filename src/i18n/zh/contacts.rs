use super::BuiltinTranslationDict;

pub(super) fn add_contacts_keys_zh(dict: &mut BuiltinTranslationDict) {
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
    dict.set("contacts.compare.ask", "请已核对设备确认换机");
    dict.set("contacts.compare.introduce", "同意向该联系人引介此新设备");
    dict.set("contacts.compare.countersign", "已核实请求，在新设备回签");
    dict.set("contacts.compare.return", "发回双签证明");
    dict.set("contacts.compare.receive", "核验加密回复");
    dict.set(
        "contacts.compare.wait",
        "请保持面板开启，等原设备发回证明后再核验。",
    );
    dict.set(
        "contacts.compare.scan",
        "请在新设备当面扫描，确认联系人和两台设备的资料后再签名。",
    );
    dict.set(
        "contacts.compare.scan_back",
        "请用原设备扫描此回签并发回证明。",
    );
    dict.set("contacts.compare.sent", "已发送加密回复。");
    dict.set(
        "contacts.compare.revision_confirmed",
        "此版本的签署设备经过一次直接确认，不能继续引介。",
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
