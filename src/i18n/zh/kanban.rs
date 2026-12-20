use super::BuiltinTranslationDict;

pub(super) fn populate(dict: &mut BuiltinTranslationDict) {
    dict.set("kanban.ui.members_loading", "正在加载成员身份…");
    dict.set("kanban.ui.members_unavailable", "暂时无法读取成员身份。");
    dict.set("kanban.ui.actions", "操作");
    dict.set("kanban.ui.add_a_card_to_this_list", "向此列表添加卡片");
    dict.set("kanban.ui.add_a_list_to_this_board", "向此看板添加列表");
    dict.set("kanban.ui.add_a_location", "添加地点");
    dict.set("kanban.ui.add_assignees", "添加负责人");
    dict.set("kanban.ui.add_due_date", "添加截止日期");
    dict.set("kanban.ui.add_or_remove_assignees", "添加或移除负责人");
    dict.set("kanban.ui.add_schedule", "添加日程");
    dict.set("kanban.ui.advanced_calendar_settings", "高级日程设置");
    dict.set("kanban.ui.agenda_unavailable", "日程不可用：{error}");
    dict.set("kanban.ui.all_day", "全天");
    dict.set("kanban.ui.archive_card", "归档卡片");
    dict.set("kanban.ui.archived_cards", "{count} 张卡片");
    dict.set("kanban.ui.archived_lists", "{count} 个列表");
    dict.set("kanban.ui.asia_shanghai", "例如：Asia/Shanghai");
    dict.set("kanban.ui.assignees", "负责人");
    dict.set("kanban.ui.move_board", "移动看板");
    dict.set("kanban.ui.board_options", "看板选项");
    dict.set("kanban.ui.board_title", "看板标题");
    dict.set("kanban.ui.boards", "看板");
    dict.set("kanban.ui.call_id", "关联通话");
    dict.set("kanban.ui.edit_this_occurrence", "编辑本次日程");
    dict.set(
        "kanban.ui.only_this_occurrence",
        "仅修改本次日程，其他实例的 RSVP 保持不变。",
    );
    dict.set("kanban.ui.reschedule_this_occurrence", "本次改期");
    dict.set("kanban.ui.cancel_this_occurrence", "取消本次日程");
    dict.set("kanban.ui.restore_series_occurrence", "恢复系列安排");
    dict.set("kanban.ui.calendar", "日程");
    dict.set("kanban.ui.calendar_status", "日程状态");
    dict.set("kanban.ui.cancel_card", "取消卡片");
    dict.set("kanban.ui.cancelled", "已取消");
    dict.set(
        "kanban.ui.canonical_lifecycle_state_is_unavailable",
        "无法读取生命周期状态",
    );
    dict.set(
        "kanban.ui.canonical_position_is_unavailable",
        "无法读取卡片位置",
    );
    dict.set(
        "kanban.ui.canonical_space_state_is_unavailable_refresh_to_retry",
        "无法读取空间状态，请刷新重试。",
    );
    dict.set("kanban.ui.card_pages", "卡片分页");
    dict.set("kanban.editor.formatting", "Markdown 格式");
    dict.set("kanban.editor.bold", "加粗");
    dict.set("kanban.editor.italic", "斜体");
    dict.set("kanban.editor.strikethrough", "删除线");
    dict.set("kanban.editor.inline_code", "行内代码");
    dict.set("kanban.editor.undo", "撤销");
    dict.set("kanban.editor.redo", "重做");
    dict.set("kanban.editor.insert_markdown", "插入 Markdown");
    dict.set("kanban.editor.insert", "插入");
    dict.set("kanban.editor.heading_1", "一级标题");
    dict.set("kanban.editor.heading_2", "二级标题");
    dict.set("kanban.editor.heading_3", "三级标题");
    dict.set("kanban.editor.paragraph", "正文");
    dict.set("kanban.editor.quote", "引用");
    dict.set("kanban.editor.bullet_list", "无序列表");
    dict.set("kanban.editor.numbered_list", "有序列表");
    dict.set("kanban.editor.task_list", "任务列表");
    dict.set("kanban.editor.table", "表格");
    dict.set("kanban.editor.code_block", "代码块");
    dict.set("kanban.editor.horizontal_rule", "分隔线");
    dict.set("kanban.editor.link", "链接");
    dict.set("kanban.editor.image", "图片");
    dict.set("kanban.editor.indent", "增加缩进");
    dict.set("kanban.editor.outdent", "减少缩进");
    dict.set("kanban.editor.insert_link", "插入链接");
    dict.set("kanban.editor.insert_image", "插入图片");
    dict.set("kanban.editor.url", "网址");
    dict.set(
        "kanban.editor.source_changed",
        "内容已更改，请重新打开插入窗口。",
    );
    dict.set("kanban.editor.source", "源码");
    dict.set("kanban.editor.live", "实时预览");
    dict.set("kanban.editor.preview", "预览");
    dict.set("kanban.editor.placeholder", "使用 Markdown 编写…");
    dict.set("kanban.editor.upload_image", "上传图片");
    dict.set("kanban.ui.card_title", "卡片标题");
    dict.set(
        "kanban.ui.choose_a_date_for_this_card",
        "为此卡片选择日期。",
    );
    dict.set("kanban.ui.clear", "清除");
    dict.set("kanban.ui.clear_assignees", "清除负责人");
    dict.set("kanban.ui.clear_due_date", "清除截止日期");
    dict.set("kanban.ui.close_calendar_schedule_dialog", "关闭日程对话框");
    dict.set("kanban.ui.close_card_detail", "关闭卡片详情");
    dict.set("kanban.ui.close_due_date_dialog", "关闭截止日期对话框");
    dict.set("kanban.ui.confirmed", "已确认");
    dict.set("kanban.ui.copy_strand_link", "复制卡片链接");
    dict.set("kanban.ui.create_board", "创建看板");
    dict.set("kanban.create.preparing", "创建中");
    dict.set("kanban.create.waiting", "等待服务器确认");
    dict.set("kanban.create.interrupted", "创建已中断");
    dict.set("kanban.create.failed", "创建失败");
    dict.set("kanban.create.unconfirmed", "提交状态待核实");
    dict.set("kanban.create.retry", "重试创建");
    dict.set("kanban.create.preparing_hint", "正在准备提交看板…");
    dict.set("kanban.create.waiting_hint", "服务器确认后即可添加列表。");
    dict.set(
        "kanban.create.interrupted_hint",
        "创建请求在发送前中断，看板名称已保留。",
    );
    dict.set(
        "kanban.create.unconfirmed_hint",
        "暂时无法确认原创建请求的结果。",
    );
    dict.set(
        "kanban.ui.custom_repeat_rules_are_configured",
        "已设置自定义重复规则",
    );
    dict.set("kanban.ui.customize_recurrence", "自定义重复规则");
    dict.set("kanban.ui.daily", "每天");
    dict.set("kanban.ui.days_of_month", "每月的日期");
    dict.set("kanban.ui.days_of_week", "每周的星期");
    dict.set("kanban.ui.description", "描述");
    dict.set("kanban.ui.details", "详情");
    dict.set("kanban.ui.discussion", "讨论");
    dict.set(
        "kanban.ui.discussion_will_be_available_when_this_card_finishes_syncing",
        "卡片同步完成后即可参与讨论。",
    );
    dict.set("kanban.ui.dock_to_side", "停靠至侧边");
    dict.set("kanban.ui.does_not_repeat", "不重复");
    dict.set("kanban.ui.drag_column", "拖动列表 {title}");
    dict.set("kanban.ui.drop_column", "将列表放在 {title} 之前");
    dict.set("kanban.ui.due", "截止日期");
    dict.set("kanban.ui.due_date", "截止日期");
    dict.set("kanban.ui.due_date_calendar", "截止日期日历");
    dict.set("kanban.ui.edit_due_date", "编辑截止日期");
    dict.set("kanban.ui.edit_schedule", "编辑日程");
    dict.set("kanban.ui.end", "结束");
    dict.set("kanban.ui.end_after_occurrences", "重复指定次数后结束");
    dict.set("kanban.ui.end_on", "结束日期");
    dict.set("kanban.ui.expand_to_dialog", "展开为对话框");
    dict.set("kanban.ui.filter_members", "筛选成员");
    dict.set("kanban.ui.fri", "周五");
    dict.set("kanban.ui.source_list", "来自列表：{title}");
    dict.set("kanban.ui.hide_details", "隐藏详情");
    dict.set("kanban.ui.historical_version", "历史版本");
    dict.set("kanban.ui.history", "历史");
    dict.set(
        "kanban.ui.intervals_selected_days_and_an_optional_end",
        "设置间隔、重复日期及可选的结束条件",
    );
    dict.set("kanban.ui.labels", "标签");
    dict.set("kanban.ui.latest", "最新");
    dict.set("kanban.ui.unavailable_lifecycle_cards", "{count} 张卡片");
    dict.set("kanban.ui.lifecycle_unavailable", "生命周期状态不可用");
    dict.set("kanban.ui.location", "地点");
    dict.set("kanban.ui.member_count", "成员（{count}）");
    dict.set("kanban.ui.mention_member", "提及 {name}");
    dict.set("kanban.ui.mo", "例如：MO（周一）");
    dict.set("kanban.ui.mo_we_fr", "例如：MO, WE, FR（周一、周三、周五）");
    dict.set("kanban.ui.mode", "模式");
    dict.set("kanban.ui.mon", "周一");
    dict.set("kanban.ui.monthly", "每月");
    dict.set("kanban.ui.months", "月份");
    dict.set("kanban.ui.new", "新建");
    dict.set("kanban.ui.new_board", "新建看板");
    dict.set("kanban.ui.new_list_title", "新列表标题");
    dict.set("kanban.ui.next_cards", "下一页卡片");
    dict.set("kanban.ui.next_month", "下个月");
    dict.set("kanban.ui.no_board_selected", "尚未选择看板");
    dict.set("kanban.ui.no_description", "暂无描述");
    dict.set("kanban.ui.no_lists_yet", "暂无列表");
    dict.set(
        "kanban.ui.choose_realm_hint",
        "选择一个 Realm，查看其中的看板。",
    );
    dict.set("kanban.ui.choose_board_hint", "在上方选择或创建看板。");
    dict.set("kanban.ui.add_list_hint", "添加列表后即可创建卡片。");
    dict.set("kanban.ui.no_members_match", "没有匹配的成员");
    dict.set(
        "kanban.ui.no_occurrences_in_the_next_90_days",
        "未来 90 天内没有日程",
    );
    dict.set("kanban.ui.no_schedule", "暂无日程");
    dict.set("kanban.ui.no_summary", "暂无摘要");
    dict.set("kanban.ui.no_synthesis_yet", "暂无总结。");
    dict.set("kanban.ui.card_page", "第 {page} / {total} 页");
    dict.set("kanban.ui.position_in_period", "周期内的顺序");
    dict.set("kanban.ui.position_unavailable", "位置不可用");
    dict.set("kanban.ui.previous_cards", "上一页卡片");
    dict.set("kanban.ui.previous_month", "上个月");
    dict.set("kanban.ui.list_card_count", "排序 {rank} / {count} 张卡片");
    dict.set("kanban.ui.recurrence", "重复规则");
    dict.set("kanban.ui.refresh_to_retry", "请刷新重试。");
    dict.set("kanban.ui.release_ops", "例如：发布、运维");
    dict.set("kanban.ui.repeat", "重复");
    dict.set("kanban.ui.repeat_every", "重复间隔");
    dict.set("kanban.ui.sat", "周六");
    dict.set("kanban.ui.save_card", "保存卡片");
    dict.set("kanban.ui.select_board", "选择看板");
    dict.set("kanban.ui.loading_realm", "正在加载 Realm…");
    dict.set("kanban.ui.invalid_realm", "Realm 标识无效。");
    dict.set("kanban.ui.set_due_date", "设置截止日期");
    dict.set(
        "kanban.ui.set_the_event_time_recurrence_and_calendar_details",
        "设置日程时间、重复规则及详情。",
    );
    dict.set("kanban.ui.show_details", "显示详情");
    dict.set("kanban.ui.sidebar_views", "侧栏视图");
    dict.set("kanban.ui.start", "开始");
    dict.set("kanban.ui.status", "状态");
    dict.set(
        "kanban.ui.status_and_timezone_database_version",
        "状态与时区数据库版本",
    );
    dict.set("kanban.ui.strand_content_sections", "卡片内容分区");
    dict.set("kanban.ui.strand_id", "Strand ID");
    dict.set("kanban.ui.sun", "周日");
    dict.set("kanban.sync.pending", "正在保存更改");
    dict.set("kanban.sync.placing", "正在将卡片放入列表");
    dict.set("kanban.sync.complete", "更改已保存");
    dict.set("kanban.sync.failed", "更改保存失败");
    dict.set("kanban.ui.manage_boards", "管理看板");
    dict.set("kanban.ui.switch_board", "切换看板");
    dict.set("kanban.ui.switch_board_title", "切换看板：{title}");
    dict.set("kanban.ui.synthesis", "总结");
    dict.set("kanban.ui.tentative", "暂定");
    dict.set("kanban.ui.thu", "周四");
    dict.set("kanban.ui.timezone", "时区");
    dict.set("kanban.ui.tue", "周二");
    dict.set("kanban.ui.tzdb_version", "时区数据库版本");
    dict.set("kanban.ui.unavailable_cards", "{count} 张卡片");
    dict.set("kanban.ui.unavailable_lists", "列表状态不可用（{count}）");
    dict.set("kanban.ui.unknown_author", "未知作者");
    dict.set("kanban.ui.upcoming", "即将到来");
    dict.set("kanban.ui.waiting_for_realm_sync", "正在等待 Realm 同步");
    dict.set(
        "kanban.ui.waiting_for_sync_and_encryption_setup",
        "正在等待同步与加密设置完成",
    );
    dict.set(
        "kanban.ui.waiting_for_the_board_to_be_accepted",
        "正在等待服务器确认看板",
    );
    dict.set(
        "kanban.ui.waiting_for_the_list_to_be_accepted",
        "正在等待服务器确认列表",
    );
    dict.set("kanban.ui.wed", "周三");
    dict.set("kanban.ui.week_starts_on", "一周起始日");
    dict.set("kanban.ui.weekly", "每周");
    dict.set("kanban.ui.yearly", "每年");
    dict.set("kanban.ui.yyyy_mm_dd", "年-月-日（YYYY-MM-DD）");
    dict.set("kanban.board_header", "看板");
    dict.set("kanban.add_card", "添加卡片");
    dict.set("kanban.add_list", "添加列表");
    dict.set("kanban.save_card", "保存");
    dict.set("kanban.cancel_card", "取消");
    dict.set("kanban.rename_list_hint", "双击重命名");
    dict.set("kanban.remove_from_board", "从当前看板移出");
    dict.set("kanban.archive_action", "归档");
    dict.set("kanban.title_pending", "标题待同步");
    dict.set("kanban.title_before_join", "加入前的加密标题不可读");
    dict.set("kanban.card.draft", "草稿");
    dict.set(
        "kanban.card.draft_hint",
        "已在本地排队;正在等待服务器确认该卡片。",
    );
    dict.set(
        "kanban.archive_draft_blocked",
        "该卡片仍是本地草稿;请等待同步完成后再归档。",
    );
    dict.set("kanban.archive_board_action", "归档看板");
    dict.set(
        "kanban.direct_conversation_unavailable",
        "私聊不支持看板或列表，请在协作 Realm 中创建。",
    );
    dict.set("kanban.archive_board_pending", "正在归档看板及其全部卡片…");
    dict.set("kanban.archive_board_done", "看板已归档;卡片已级联归档。");
    dict.set("kanban.archive_board_confirm_title", "归档此看板？");
    dict.set(
        "kanban.archive_board_confirm_scope",
        "这将归档该看板及其 {lists} 个活动列表和 {cards} 张活动卡片。",
    );
    dict.set(
        "kanban.archive_board_confirm_recover",
        "已归档的列表和卡片之后可从「已归档」区恢复。",
    );
    dict.set("kanban.archive_board_confirm_confirm", "归档看板");
    dict.set("kanban.archive_board_confirm_cancel", "取消");
    dict.set("kanban.archive_list_confirm_title", "归档此列表？");
    dict.set(
        "kanban.archive_list_confirm_body",
        "归档「{title}」后，该列表及其 {cards} 张活动卡片将从看板中隐藏，可从「已归档列表」区恢复。",
    );
    dict.set("kanban.archive_list_confirm_confirm", "归档列表");
    dict.set("kanban.archive_list_confirm_cancel", "取消");
    dict.set("kanban.restore_action", "恢复");
    dict.set("kanban.archived_lists_header", "已归档列表");
    dict.set("kanban.list_actions", "列表操作");
    dict.set("kanban.board_actions", "看板操作");
    dict.set("kanban.archive.menu", "归档");
    dict.set("kanban.cleared_cards", "已从本看板移出");
    dict.set("kanban.place_here", "放入此列表");
    dict.set("kanban.archive.open", "已归档内容");
    dict.set("kanban.archive.empty", "此看板还没有已归档的卡片或列表。");
    dict.set("kanban.archived_lists_empty", "暂无已归档列表。");
    dict.set("kanban.archived_cards_header", "已归档卡片");
    dict.set("kanban.archived_cards_empty", "暂无已归档卡片。");
    dict.set("kanban.ui.no_boards", "暂无看板");
}
