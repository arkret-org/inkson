use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("settings.security.revoke_all_sessions", "吊销全部会话");
    dict.set("settings.security.sessions_revoked", "会话已吊销");
    dict.set("settings.register_push", "注册推送");
    dict.set("settings.unregister_push", "注销推送");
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
    dict.set("settings.invite_locator.reload", "刷新链接列表");
    dict.set("settings.invite_locator.active", "可用");
    dict.set("settings.invite_locator.consumed", "已使用，仍可撤销");
    dict.set("settings.invite_locator.next", "下一页");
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
    dict.set("settings.search.label", "搜索设置");
    dict.set("settings.search.placeholder", "搜索设置…");
    dict.set("settings.proof_mode.label", "事件签名");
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
    dict.set(
        "settings.notifications.dnd_repair",
        "无法应用同步的免打扰日程。请检查当前设置并重新保存。",
    );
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
    dict.set("settings.signer.label", "活跃签名者");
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
    dict.set("settings.theme.effective", "当前生效：{theme}");
}
