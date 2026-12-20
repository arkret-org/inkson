use super::BuiltinTranslationDict;

pub(super) fn setup_strings(dict: &mut BuiltinTranslationDict) {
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
