use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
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
    dict.set("contacts.empty", "暂无联系人");
    dict.set("contacts.sign_in", "登录后加载联系人");
    dict.set("contacts.state.expired", "已过期");
    dict.set("nav.realms", "Realm");
    dict.set("nav.dashboard", "主页");
    dict.set("nav.directory", "目录");
    dict.set("nav.notifications", "通知");
    dict.set("nav.settings", "设置");
    dict.set("nav.collaboration", "协作");
    dict.set("nav.private_chats", "私聊");
    dict.set("nav.contacts", "联系人");
    dict.set("search.result_source", "搜索结果来源");
    dict.set("search.source_event", "事件");
    dict.set("search.source_commit", "覆盖提交");
    dict.set("search.title", "搜索消息");
    dict.set("search.placeholder", "在所有 Realm 中搜索消息…");
    dict.set("search.results.empty", "输入查询以在所有 Realm 中搜索。");
    dict.set("search.results.loading", "搜索中…");
    dict.set("search.results.error", "搜索失败");
    dict.set("search.no_results", "未找到匹配项。");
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
    dict.set("direct.unavailable", "暂不可发送");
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
    dict.set("content.attachment.full_text", "阅读全文");
    dict.set("content.attachment.load_audio", "加载音频：{name}");
    dict.set("content.attachment.load_video", "加载视频：{name}");
    dict.set("content.forwarded.snapshot", "转发快照");
    dict.set("content.forwarded.by", "由 {actor} 转发的快照");
    dict.set("content.forwarded.claim", "标注来源（未经验证）：{label}");
    dict.set("content.attachment.load_image", "加载图片：{name}");
    dict.set("content.attachment.waiting_material", "等待恢复密钥同步…");
    dict.set(
        "content.attachment.no_key",
        "缺少此附件的密钥。历史授权可能仅包含消息正文。",
    );
    dict.set(
        "content.attachment.no_original",
        "无法验证此附件所属的消息原件。",
    );
    dict.set(
        "content.attachment.no_blob",
        "无法获取此附件。你仍可单独打开其他附件。",
    );
    dict.set("content.attachment.access_denied", "无权读取此附件。");
    dict.set("content.attachment.failed", "无法加载并验证此附件。");
    dict.set("content.code.copy", "复制");
    dict.set("content.image.broken", "图片不可用");
    dict.set("content.video.unsupported", "您的浏览器不支持内嵌视频。");
    dict.set("content.audio.unsupported", "您的浏览器不支持内嵌音频。");
    dict.set("content.attachment.download", "下载");
    dict.set("common.retry", "重试");
    dict.set("common.close", "关闭");
    dict.set("common.remove", "移除");
    dict.set("common.cancel", "取消");
    dict.set("common.save", "保存");
    dict.set("common.edit", "编辑");
    dict.set("common.refresh", "刷新");
    dict.set("common.online", "在线");
    dict.set("common.offline", "离线");
    dict.set("common.saved", "已保存");
    dict.set("common.search", "搜索");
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
    dict.set("message.blocked_user", "[已屏蔽用户]");
    dict.set("message.show_anyway", "仍要查看");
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
    dict.set("login.refresh_now", "立即刷新");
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
    dict.set(
        "login.station_help",
        "账号服务器（Station）会引导你前往账号登录服务，也可填写自托管地址。",
    );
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
    dict.set("directory.load_more_realms", "加载更多 Realm");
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
    dict.set("command_palette.title", "命令面板");
    dict.set("command_palette.realms", "Realm");
    dict.set("command_palette.jump_to", "跳转到");
    dict.set(
        "command_palette.empty",
        "未找到匹配的 Realm 或视图。按 Esc 关闭。",
    );
    dict.set("command_palette.close", "关闭 (Esc)");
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
    dict.set("strand.track.primary_badge", "主轨");
    dict.set("strand.relation.blocked_by", "被阻塞于");
    dict.set("strand.relation.kind_label", "关系类型");
    dict.set("strand.relation.target_placeholder", "目标话题 ID");
    dict.set("pinned_bar.move_up", "上移置顶");
    dict.set("pinned_bar.move_down", "下移置顶");
    dict.set("pinned_bar.title", "共享钉选消息");
    dict.set("pinned_bar.scroll_to", "跳转到消息");
    dict.set("object_link.error.unavailable", "链接无效或不可用。");
    dict.set("workspace.back_to_list", "返回列表");
    dict.set("workspace.back", "返回");
    dict.set("workspace.back_to_account", "返回账号");
    dict.set("workspace.collapse_list", "折叠列表");
    dict.set("workspace.expand_list", "展开列表");
    dict.set("agents.search", "搜索智能体…");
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
        "agents.secure_messaging.help",
        "读取获授权的会话元数据和加密声明，发布和使用 MLS 密钥包，核验成员，接收加密消息并发送加密在线状态。获准更换运行端时可读取恢复清单。代理投递的已签名加密私聊恢复材料仅限主人领取。",
    );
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
    dict.set("agents.content_capabilities", "内容权限");
    dict.set("agents.runtime_services", "运行端服务");
    dict.set("agents.enabled", "启用 Agent");
    dict.set("agents.setup_incomplete", "设置未完成");
    dict.set("agents.expired", "已过期");
    dict.set("agents.services_required", "请至少选择一项运行端服务。");
    dict.set("agents.slug", "Agent 名称（标识）");
    dict.set(
        "agents.slug_help",
        "请使用最多 64 个字符，例如 research-team。",
    );
    dict.set("agents.created", "创建时间");
    dict.set("agents.clear_filters", "清除筛选");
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
    dict.set("moderation.reason.spam", "垃圾信息");
    dict.set("moderation.reason.harassment", "骚扰");
    dict.set("moderation.reason.hate_speech", "仇恨言论");
    dict.set("moderation.reason.nsfw", "色情内容");
    dict.set("moderation.reason.illegal", "违法内容");
    dict.set("moderation.reason.misinformation", "虚假信息");
    dict.set("moderation.reason.other", "其他");
    dict.set("member.badge.agent", "智能体");
    dict.set("member.block", "屏蔽此用户");
    dict.set("member.block_confirm.title", "屏蔽此用户？");
    dict.set(
        "member.block_confirm.body",
        "其消息将被占位符替代。您可随时在 设置 → 隐私 中取消屏蔽。",
    );
    dict.set("member.block_confirm.confirm", "屏蔽");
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
    dict.set("contact.pin", "置顶联系人");
    dict.set("contact.unpin", "取消置顶联系人");
    dict.set("contact.pinned", "已置顶联系人");
    dict.set("contact.unpinned", "已取消置顶联系人");
    dict.set("notifications.runtime_approval.title", "Agent 运行授权审批");
    dict.set(
        "notifications.runtime_approval.body",
        "审查待处理的 Agent 运行密钥请求。",
    );
    dict.set("notifications.default_body", "通知");
    dict.set("notifications.invite_body", "你收到了加入 {realm} 的邀请。");
    dict.set("notifications.default_title.invite", "Realm 邀请");
    dict.set("notifications.default_title.reaction", "新表情回应");
    dict.set("notifications.default_title.mention", "有人提到了你");
    dict.set("notifications.default_title.assignment", "分配给你的任务");
    dict.set("notifications.default_title.schedule", "日程已更新");
    dict.set("notifications.default_title.message", "新消息");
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
    dict.set("shortcuts.list.search", "打开全局消息搜索");
    dict.set("realm_search.title", "搜索此 Realm");
    dict.set("realm_search.results", "搜索结果");
    dict.set("realm_search.board", "看板");
    dict.set("realm_search.chat", "聊天");
    dict.set("realm_search.more", "显示更多结果");
    dict.set("realm_search.all_messages", "跨 Realm 搜索消息");
    dict.set("realm_search.back", "返回此 Realm");
    dict.set("friendly.identifier.show_technical", "显示技术详情");
    dict.set("friendly.identifier.hide_technical", "隐藏技术详情");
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
    dict.set("mls.private.sign_compensation", "签署入群超时补偿");
    dict.set("mls.private.publish", "凭已签回执提交成员事件");
    dict.set("mls.private.escrow", "我确认治理站已完成私有托管");
    dict.set("mls.private.escrowed", "治理站已接纳超时补偿");
    dict.set(
        "mls.private.input_join",
        "治理站私有托管命令成功后返回的原入群提交",
    );
    dict.set("mls.private.export_claim", "导出已签领取证明与候选树");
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
    dict.set(
        "mls.private.compensation_input",
        "提交设备导出的已签领取证明与候选树（JSON）",
    );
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
    dict.set("mls.private.input_submission", "已签名的入群提交文件");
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
    dict.set("sidecar.action.attach_strand", "挂载话题");
    dict.set("sidecar.action.attached", "已挂载当前话题");
    dict.set("sidecar.action.attach_failed", "无法挂载当前话题");
    dict.set("sidecar.action.solo_begin", "切换为仅自己");
    dict.set("sidecar.action.solo_pending", "已发起独用（等待换钥确认）");
    dict.set("sidecar.action.solo_failed", "无法切换为独用");
    dict.set("sidecar.action.resume_review", "核对项目协作名单");
    dict.set("sidecar.action.resume_confirm", "按此名单恢复协作");
    dict.set("sidecar.action.resume_cancel", "取消核对");
    dict.set("sidecar.action.resume_protection", "私人空间 {private} 将与项目 {project} 恢复协作，继续使用 MLS 加密。Agent 权限默认关闭，独用期历史仍保密。");
    dict.set(
        "sidecar.action.resume_empty",
        "没有要加入的 Agent，仍会更新群组密钥。",
    );
    dict.set(
        "sidecar.action.resume_recipient",
        "{agent} · {station} · 准入世代 {generation}",
    );
    dict.set(
        "sidecar.action.resume_pending",
        "已提交确认，等待换钥和设备准入。",
    );
    dict.set(
        "sidecar.action.resume_accepted",
        "站点已确认协作名单，正在核对本机密钥。",
    );
    dict.set(
        "sidecar.note.placeholder",
        "独用笔记，仅本人设备可读，MLS 加密",
    );
    dict.set("sidecar.note.send", "保存独用笔记");
    dict.set("sidecar.note.saved", "已保存独用笔记。");
    dict.set("sidecar.note.refresh", "笔记已接纳，等待私人历史同步。");
    dict.set("sidecar.action.pin", "置顶");
    dict.set("sidecar.action.unpin", "取消置顶");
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
}
