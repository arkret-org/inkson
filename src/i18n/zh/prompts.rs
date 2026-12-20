use super::BuiltinTranslationDict;

pub(super) fn prompt_copy_strings(dict: &mut BuiltinTranslationDict) {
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
    dict.set(
        "call.direct_unavailable",
        "此平台不支持点对点通话。请明确选择群通话模式。",
    );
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
