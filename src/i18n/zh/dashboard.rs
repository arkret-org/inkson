use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("dashboard.notifications_label", "通知");
    dict.set("dashboard.notifications_delta_unread", "未读与待审批");
    dict.set("dashboard.notifications_delta_signin", "需要登录");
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
    dict.set("dashboard.recent_strands", "最近的 Strand");
    dict.set("dashboard.strand_title", "标题");
    dict.set("dashboard.strand_state", "状态");
    dict.set("dashboard.strand_updated", "更新时间");
    dict.set("dashboard.client_status", "客户端状态");
    dict.set("dashboard.sync_frontier", "同步前沿");
    dict.set("dashboard.loaded", "已加载");
    dict.set("dashboard.not_connected", "未连接");
    dict.set("dashboard.event_frontier", "事件前沿");
    dict.set("dashboard.station_reported", "Station 已报告");
    dict.set("dashboard.queued_writes", "排队的写入");
    dict.set("dashboard.local_replay_queue", "本地重放队列");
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
    dict.set("dashboard.health.api", "API");
    dict.set("dashboard.health.service", "{service} v{version}");
    dict.set("dashboard.health.profiles", "{count} 个配置档");
    dict.set("dashboard.health.error", "错误：{error}");
}
