use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("applets.feedback.configure_forbidden", "你无权配置此应用。");
    dict.set(
        "applets.feedback.configure_rate_limited",
        "配置请求已限流，请 {seconds} 秒后重试。",
    );
    dict.set(
        "applets.feedback.configure_conflict",
        "配置状态已变更，请先恢复原请求。",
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
    dict.set("applets.audit.revoke_plan_digest", "撤销计划摘要");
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
}
