import { byClass } from "./strandsHarness";
import { expect, test } from "@playwright/test";
import { BOB_ACCOUNT_ID } from "./mockArkretApi";
import {
  gotoAndDismissRecovery,
  openSettings,
  refreshServer,
  registerStrandsBeforeEach,
} from "./strandsHarness";

registerStrandsBeforeEach();

test("Direct structure local controls preserve action values and refuse writes without complete Current across public language navigation", async ({ page }) => {
  const writes: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (request.method() !== "GET" && (
      path === "/_arkret/self/events" ||
      path.startsWith("/_arkret/self/contacts/") ||
      path.endsWith("/realm-joins/prepare") ||
      path.endsWith("/direct-conversations/prepare") ||
      (path === "/_arkret/self/actor-private-events" && request.postDataJSON()?.event?.kind === "ak.agent.participation.set")
    )) {
      writes.push(`${request.method()} ${path}`);
    }
  });
  await refreshServer(page);
  const actions = [
    "new_chat", "new_topic", "rename_chat", "archive_chat", "restore_chat", "place",
    "unplace", "reorder", "rename_topic_target", "reorder_topic", "archive_topic_target",
    "restore_topic_target", "delete_topic_target",
  ];
  const english = [
    "New Chat", "New Topic", "Rename Chat", "Archive Chat", "Restore Chat", "Move Chat to Topic",
    "Remove Chat from Topic", "Move Chat to end of Topic", "Rename Topic", "Move Topic to end",
    "Archive Topic", "Restore Topic", "Delete empty Topic",
  ];
  const chinese = [
    "新建聊天", "新建话题", "重命名聊天", "归档聊天", "恢复聊天", "将聊天移入话题",
    "将聊天移出话题", "将聊天移到话题末尾", "重命名话题", "将话题移到末尾",
    "归档话题", "恢复话题", "删除空话题",
  ];
  const literalTitle = "chat.direct_structure.new_chat {count} 原文";
  const bobIdentity = `Principal: ${BOB_ACCOUNT_ID.principal_id} · Station: ${BOB_ACCOUNT_ID.station_id}`;

  for (const language of ["en", "zh", "en"] as const) {
    await openSettings(page);
    await byClass(page, "settings-nav-item-theme").click();
    await byClass(page, "settings-language-choice").filter({ hasText: language === "zh" ? "中文" : "English" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    // Navigate through the direct chat list. Found supplies coordinates;
    // this fixture has no complete typed Current or restorable MLS state.
    await gotoAndDismissRecovery(page, "/contacts/manage");
    const shell = page.locator(".shell.app");
    await shell.getByRole("link", { name: language === "zh" ? "私聊" : "Chats", exact: true }).click();
    const bobRow = byClass(shell, "direct-conversation-row").filter({ hasText: bobIdentity });
    await expect(bobRow).toHaveAccessibleDescription(bobIdentity);
    await bobRow.click();
    await expect(page).toHaveURL(/\/direct\/ak:realm:AUEAoXMJeJWBETvkqm7gk4imduk7g-l8bim19OPFQDaO\/ak:strand:Ae9PN2rTd0Dojs9yS8iLnfheJtjSEZ3mgDDyONpztHUd$/);
    const panel = byClass(page, "direct-structure");
    await expect(panel).toBeVisible();
    const zh = language === "zh";
    const manage = panel.getByRole("button", { name: zh ? "管理聊天和话题" : "Manage chats and topics", exact: true });
    await manage.click();
    const action = panel.getByLabel(zh ? "操作" : "Action", { exact: true });
    await expect(action).toHaveValue("new_chat");
    // The host keeps one hidden, disabled placeholder outside the real choices.
    await expect(action.locator('option[hidden][disabled][value=""]')).toHaveCount(1);
    await expect(action.locator("option[hidden]")).toHaveText("");
    await expect(action.locator("option:not([hidden])")).toHaveText(zh ? chinese : english);
    expect(await action.locator("option:not([hidden])").evaluateAll((options) => options.map((option) => (option as HTMLOptionElement).value))).toEqual(actions);
    const title = panel.getByLabel(zh ? "标题" : "Title", { exact: true });
    const save = panel.getByRole("button", { name: zh ? "保存" : "Save", exact: true });
    await expect(title).toHaveValue("");
    await expect(panel.locator(".direct-title-field > .sapid-field-label")).toHaveText(zh ? "标题" : "Title");
    await expect(title).toHaveAccessibleName(zh ? "标题" : "Title");
    await expect(save).toBeDisabled();
    await title.fill(literalTitle);
    await expect(save).toBeDisabled();
    for (const value of actions) {
      await action.selectOption(value);
      await expect(action).toHaveValue(value);
      const metadata = ["new_chat", "new_topic", "rename_chat", "rename_topic_target"].includes(value);
      if (metadata) {
        await expect(title).toHaveValue(literalTitle);
        await expect(title).toHaveAccessibleName(zh ? "标题" : "Title");
      } else {
        await expect(title).toHaveCount(0);
      }
      const requiresTopic = ["place", "reorder", "rename_topic_target", "reorder_topic", "archive_topic_target", "restore_topic_target", "delete_topic_target"].includes(value);
      const topic = panel.getByLabel(zh ? "话题" : "Topic", { exact: true });
      if (requiresTopic) {
        await expect(topic).toHaveValue("");
        await expect(topic.locator('option[value=""]:not([hidden])')).toHaveText(zh ? "选择话题" : "Select Topic");
      } else {
        await expect(topic).toHaveCount(0);
      }
      // Every write requires complete Current and proven joined membership.
      // Localized controls remain usable without inventing authoring authority.
      await expect(save).toBeDisabled();
    }
    await action.selectOption("rename_chat");
    await manage.click();
    await expect(action).toHaveCount(0);
    await manage.click();
    await expect(action).toHaveValue("rename_chat");
    await expect(title).toHaveValue(literalTitle);
    await expect(save).toBeDisabled();
    await expect(byClass(panel, "direct-structure-status")).toHaveText("");
    expect(writes).toEqual([]);
  }
  expect(writes).toEqual([]);
});
