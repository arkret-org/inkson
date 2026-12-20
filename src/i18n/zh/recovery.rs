use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("recovery.recovery_key_section", "恢复密钥（24 词）");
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
}
