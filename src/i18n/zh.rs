//! Chinese (`zh`) translation dictionary plus its private helper
//! string sets. The localized string values are intentionally non-ASCII;
//! only identifiers and comments stay in English.

mod applets;
mod chat;
mod dashboard;
mod general;
mod kanban;
mod realm;
mod realm_admin;
mod recovery;
mod settings;

mod setup;
use setup::setup_strings;
mod prompts;
use prompts::prompt_copy_strings;
mod contacts;
use contacts::add_contacts_keys_zh;

use super::{BuiltinTranslationDict, TranslationDict, UiLocale};

/// R3 spec sync — Chinese error toast strings.
fn add_r3_error_keys_zh(dict: &mut BuiltinTranslationDict) {
    dict.set("owned.allowed", "本地授权预判允许");
    dict.set("owned.unknown", "本地授权预判未知");
    dict.set("owned.pending", "撤回结果尚未确认");
    dict.set("owned.verified", "当前成员绑定已核对");
    dict.set("owned.used", "被本次判定采用");
    dict.set("owned.unused", "未被本次判定采用");
    dict.set("owned.verifying", "正在核对成员关系并签发新授权…");
    dict.set(
        "owned.changed",
        "成员绑定已变化；请刷新并重新明确确认，旧选择不会用于新的 join generation",
    );
    dict.set("owned.unreachable", "所选 Strand 已不可达");
    dict.set("owned.mismatch", "接纳授权绑定不一致");
    dict.set("owned.create", "发送消息");
    dict.set("owned.add", "添加回应");
    dict.set("owned.remove", "移除回应");
    dict.set("owned.edit", "修改自己消息");
    dict.set("owned.withdraw_message", "撤回自己消息");
    dict.set("owned.strand", "读取 Strand");
    dict.set("owned.events", "读取事件");
    dict.set("owned.objects", "读取对象");
    dict.set("owned.info", "读取对象信息");
    dict.set("owned.content", "读取对象内容");
    dict.set("owned.history", "读取对象历史");
    dict.set("owned.offline", "账号未连接");
    dict.set("owned.rules", "当前返回的 Agent 治理规则");
    dict.set("owned.scope", "实际范围：仅所选 Strand");
    dict.set("owned.hint", "此次确认只签发上述动作和范围；群模式与参与偏好分别设置。当前管理限制及主人的权限在接纳和后续执行时重新检查。");
    dict.set("owned.confirm", "确认签发新的授权");
    dict.set("owned.grant", "明确授权自有 Agent");
    dict.set("owned.refresh", "刷新当前权限与管理限制");
    dict.set("owned.withdraw", "撤回此授权");
    dict.set(
        "owned.withdrawn",
        "已撤回；再次授权需要重新确认并签发新记录",
    );
    dict.set(
        "owned.records",
        "我签发的自有 Agent 授权（离群或停用后仍可撤回）",
    );
    dict.set("owned.reload", "重读原授权记录");
    dict.set("owned.withdraw_rejected", "撤回未接纳：{reason}");
    dict.set("owned.rejected", "授权未接纳：{reason}");
    dict.set("owned.policy", "规则记录 {id}；scope {scope}；默认 {effect}；生效 {start}；到期 {end}；接纳版本 {revision}");
    dict.set(
        "owned.rule",
        "{id}：{effect}；操作 {ops}；动作 {actions}；范围 {scope}",
    );
    dict.set("owned.decision", "{action}：{result}；此记录{used}");
    dict.set("owned.accepted", "已接纳新授权 {id}；正在重读当前有效性");
    dict.set("owned.status", "已接纳：{id}；状态：{status}");
    dict.set("owned.actions", "原签动作：{actions}");
    dict.set("owned.resources", "原签范围：{scope}");
    dict.set("owned.effective", "当前权限与管理预检：{effective}");
    dict.set("owned.subject", "Agent 完整身份：{identity}");
    dict.set("owned.preview", "{action}：主人{owner}；Agent{agent}");
    dict.set("owned.move.pending", "待提交");
    dict.set("owned.move.active", "已生效");
    dict.set("owned.move.rejected_move", "治理方拒绝");
    dict.set("owned.move.binding", "MLS 绑定待覆盖");
    dict.set("app.switch_view", "切换视图");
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
    general::populate(&mut dict);
    realm::populate(&mut dict);
    kanban::populate(&mut dict);
    chat::populate(&mut dict);
    dashboard::populate(&mut dict);
    realm_admin::populate(&mut dict);
    settings::populate(&mut dict);
    recovery::populate(&mut dict);
    applets::populate(&mut dict);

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

    add_r3_error_keys_zh(&mut dict);
    add_generic_error_keys_zh(&mut dict);

    add_contacts_keys_zh(&mut dict);

    add_feedback_keys_zh(&mut dict);

    setup_strings(&mut dict);
    route_label_strings(&mut dict);
    prompt_copy_strings(&mut dict);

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
