import { inputByClass } from "./uiControl";
import { byClass } from "./strandsHarness";
import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  observedAccountSubscribeDeliveries,
  openDiscussion,
  openKanban,
  openSettings,
  refreshServer,
  registerStrandsBeforeEach,
  selectRealmChat,
} from "./strandsHarness";

registerStrandsBeforeEach();

async function expectEmptyPrompt(input: Locator, text: string) {
  await expect(input).toHaveAccessibleName(text);
  await expect(input).toHaveAttribute("placeholder", text);
}

async function expectSendReady(composer: Locator, send: Locator) {
  await expect(send).toBeEnabled();
  await expect(send).toHaveAttribute("aria-busy", "false");
  await expect(composer.locator(".composer-send-diagnostic")).toHaveText("");
}

async function chooseScheduledDate(page: Page, schedule: Locator) {
  await schedule.getByRole("button", { name: "Choose date and time", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Date and time", exact: true });
  await expect(dialog).toBeVisible();
  const month = dialog.locator(".sapid-calendar-month");
  const monthNames = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const visibleMonth = (await month.innerText()).trim();
  const chinese = visibleMonth.match(/^(\d{4})年(\d{1,2})月$/);
  const english = visibleMonth.match(/^([A-Za-z]+) (\d{4})$/);
  expect(chinese !== null || english !== null).toBe(true);
  const year = chinese ? Number(chinese[1]) : Number(english![2]);
  const monthNumber = chinese ? Number(chinese[2]) : monthNames.indexOf(english![1]) + 1;
  expect(monthNumber).toBeGreaterThanOrEqual(1);
  let distance = (2030 - year) * 12 + 12 - monthNumber;
  expect(Math.abs(distance)).toBeLessThanOrEqual(120);
  while (Math.abs(distance) >= 12) {
    const backwards = distance < 0;
    await dialog.getByRole("button", { name: backwards ? "Previous year" : "Next year", exact: true }).click();
    distance += backwards ? 12 : -12;
  }
  while (distance !== 0) {
    const backwards = distance < 0;
    await dialog.getByRole("button", { name: backwards ? "Previous month" : "Next month", exact: true }).click();
    distance += backwards ? 1 : -1;
  }
  await expect(month).toHaveText(/^(December 2030|2030年12月)$/);
  await dialog.getByRole("button", { name: /^(Tuesday, December 31, 2030|2030年12月31日 星期二)$/ }).click();
  await dialog.locator("input.sapid-time-hour").fill("12");
  await dialog.locator("input.sapid-time-minute").fill("30");
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await expect(dialog).toBeHidden();
}

test("chat composer copy follows the active language while original drafts and send gates stay intact", async ({ page }) => {
  const writes: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST" && (path === "/_arkret/self/events" || path.endsWith("/realm-joins/prepare"))) {
      writes.push(path);
    }
  });
  await refreshServer(page);
  const literalDraft = "chat.composer.sending {strand} {member} 原文\n#task-123";

  for (const language of ["en", "zh", "en"] as const) {
    await openSettings(page);
    await byClass(page, "settings-nav-item-theme").click();
    await byClass(page, "settings-language-choice").filter({ hasText: language === "zh" ? "中文" : "English" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    // Settings and normal card navigation remount the discussion. Draft
    // retention below is checked within each mount, not across navigation.
    await openDiscussion(page);
    const zh = language === "zh";
    const composer = byClass(page, "chat-composer");
    await expect(composer).toBeVisible();
    const input = inputByClass(composer, "chat-input");
    await input.fill("");
    await expect(byClass(composer, "chat-input-hint")).toHaveText(zh
      ? "输入消息…"
      : "Write a message…");
    const scope = byClass(composer, "composer-send-scope");
    await expect(scope).toHaveCount(0);
    const send = byClass(composer, "send-chat-button");
    await expect(send).toHaveText(zh ? "发送" : "Send");
    // This test title selects the unchanged harness's ordinary plaintext
    // Realm. The public primary action is ready; no encryption gate is pending.
    await expect(send).toBeDisabled();
    await expect(byClass(page, "chat-message")).toHaveCount(0);
    await input.fill(literalDraft);
    await expect(input).toHaveValue(literalDraft);

    const attachment = byClass(composer, "attachment-menu-button");
    await expect(attachment).toHaveAccessibleName(zh ? "更多操作" : "More actions");
    await attachment.click();
    const mention = byClass(composer, "mention-trigger-button");
    await expect(mention).toHaveAccessibleName(zh ? "提及成员" : "Mention member");
    await mention.click();
    const picker = byClass(composer, "mention-picker");
    await expect(picker).toBeVisible();
    await expect(input).toBeFocused();
    await page.keyboard.insertText("no_such_member");
    await expect(picker.getByText(zh ? "没有匹配的成员" : "No matches", {exact: true})).toBeVisible();
    await input.press("Enter");
    await expect(picker).toBeVisible();
    await input.press("Escape");
    await expect(picker).toHaveCount(0);
    await input.fill(literalDraft);

    await attachment.click();
    await expect(composer.locator(".attachment-menu")).toBeVisible();
    const menuPoll = byClass(composer, "attachment-menu-poll");
    await expect(menuPoll).toHaveText(zh ? "创建投票" : "Create poll");
    await expect(menuPoll).toBeEnabled();
    await attachment.click();
    // The official file owner remains mounted for any accepted in-flight read.
    await expect(composer.locator(".attachment-menu")).toBeHidden();
    await expect(input).toHaveValue(literalDraft);
    await expect(scope).toHaveCount(0);
    await expectSendReady(composer, send);

    await attachment.click();
    await menuPoll.click();
    const poll = byClass(composer, "poll-composer");
    await expect(poll).toBeVisible();
    const question = inputByClass(poll, "poll-question-input");
    const options = inputByClass(poll, "poll-option-input");
    await expectEmptyPrompt(question, zh ? "问题" : "Question");
    await expect(options).toHaveCount(2);
    for (let index = 0; index < 2; index += 1) {
      await expectEmptyPrompt(options.nth(index), zh ? `选项 ${index + 1}` : `Option ${index + 1}`);
    }
    const sendPoll = byClass(poll, "send-poll-button");
    await expect(sendPoll).toHaveText(zh ? "发送投票" : "Send poll");
    await expect(sendPoll).toBeDisabled();
    const literalQuestion = "chat.composer.poll_question {number} 原文";
    const literalOptions = ["chat.composer.poll_option {number} 选项原文", "second {member} option"];
    await question.fill(literalQuestion);
    await options.nth(0).fill(literalOptions[0]);
    await expect(sendPoll).toBeDisabled();
    await options.nth(1).fill(literalOptions[1]);
    await expect(sendPoll).toBeEnabled();
    await expect(question).toHaveValue(literalQuestion);
    for (let index = 0; index < 2; index += 1) {
      await expect(options.nth(index)).toHaveValue(literalOptions[index]);
    }
    const addOption = byClass(poll, "poll-add-option-button");
    await expect(addOption).toHaveText(zh ? "添加选项" : "Add option");
    await addOption.click();
    await expect(options).toHaveCount(3);
    await expectEmptyPrompt(options.nth(2), zh ? "选项 3" : "Option 3");
    await expect(options.nth(2)).toHaveValue("");
    await expect(question).toHaveValue(literalQuestion);
    await expect(options.nth(0)).toHaveValue(literalOptions[0]);
    await expect(options.nth(1)).toHaveValue(literalOptions[1]);
    await expect(sendPoll).toBeEnabled();
    await poll.getByRole("button", { name: zh ? "取消" : "Cancel", exact: true }).click();
    await expect(poll).toHaveCount(0);
    await expect(input).toHaveValue(literalDraft);

    const scheduleToggle = byClass(composer, "open-scheduled-send-panel-button");
    await attachment.click();
    await expect(scheduleToggle).toHaveAccessibleName(zh ? "定时发送消息" : "Schedule message");
    await scheduleToggle.click();
    const schedule = byClass(composer, "scheduled-send-panel");
    await expect(schedule).toBeVisible();
    const scheduledAt = schedule.getByRole("textbox", { name: zh ? "发送时间" : "Send at", exact: true });
    const scheduledId = await scheduledAt.getAttribute("id");
    expect(scheduledId).toBeTruthy();
    await expect(schedule.locator(`label[for="${scheduledId}"]`)).toHaveText(zh ? "发送时间" : "Send at");
    await expect(byClass(schedule, "scheduled-send-empty")).toHaveText(zh ? "此讨论暂无定时消息。" : "No scheduled messages for this discussion.");
    const scheduleCreate = byClass(schedule, "scheduled-send-create-button");
    await expect(scheduleCreate).toHaveText(zh ? "定时发送" : "Schedule message");
    await expect(scheduleCreate).toBeDisabled();
    await expect(scheduledAt).toHaveJSProperty("readOnly", true);
    await chooseScheduledDate(page, schedule);
    await expect(scheduledAt).toHaveValue(/^2030-12-31T12:30(?::00)?$/);
    await expect(scheduleCreate).toBeEnabled();
    await expect(input).toHaveValue(literalDraft);
    // Do not create a scheduled plan or send a poll/message. Only the public
    // local forms change; no account-data write or accepted Event is authored.
    await attachment.click();
    await scheduleToggle.click();
    await expect(schedule).toHaveCount(0);
    await expect(input).toHaveValue(literalDraft);
    await expect(scope).toHaveCount(0);
    await expectSendReady(composer, send);
    await expect(byClass(page, "chat-message")).toHaveCount(0);
    await byClass(page, "card-detail-close-button").click();
    await expect(byClass(page, "card-detail-modal")).toHaveCount(0);
  }
  expect(writes).toEqual([]);
});

test("composer keeps the caret in a Chinese sentence when choosing a member", async ({ page }, testInfo) => {
  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  await page.getByRole("radiogroup", {name: "Theme"}).getByText("Dark", {exact:true}).click();
  await byClass(page, "settings-language-choice").filter({hasText:"中文"}).click();
  await expect(page.locator("html")).toHaveAttribute("lang","zh");
  await openDiscussion(page);
  const composer = byClass(page, "chat-composer");
  const input = composer.locator("textarea.chat-input");
  const bar = composer.locator(".composer-input-surface");
  const popup = composer.locator(".mention-picker");
  const send = composer.locator(".send-chat-button");
  const sentence = "💬 这个改动请看一下。";
  const prefix = "💬 这个改动请";
  await input.fill("");
  await expect(send).toBeDisabled();
  const idle = (await bar.boundingBox())!;
  expect(idle.height).toBeLessThanOrEqual(54);
  const clip = {x: idle.x - 6, y: idle.y - 155, width: idle.width + 12, height: idle.height + 163};
  const capture = (name: string) => page.screenshot({path:testInfo.outputPath(name), clip});
  await capture("composer-frame-idle.png");
  await bar.screenshot({path: testInfo.outputPath("composer-idle.png")});
  await input.fill(sentence);
  await input.evaluate((el: HTMLTextAreaElement, offset) => el.setSelectionRange(offset, offset), prefix.length);
  await page.keyboard.insertText("@");
  await expect(popup).toBeVisible();
  const rows = popup.locator(".mention-suggestion");
  await expect(rows.first()).toBeVisible();
  await capture("composer-frame-open.png");
  await input.press("ArrowDown");
  const selected = popup.locator('[aria-selected="true"]');
  await expect(selected).toHaveCount(1);
  const after = (await bar.boundingBox())!;
  expect(after.y).toBeCloseTo(idle.y, 0);
  const panel = (await popup.boundingBox())!;
  await page.screenshot({path: testInfo.outputPath("composer-mentions.png"), clip: {
    x: Math.max(0, after.x - 6), y: panel.y - 8, width: after.width + 12, height: after.y + after.height - panel.y + 16,
  }});
  await capture("composer-frame-highlight.png");
  await input.dispatchEvent("compositionstart");
  await input.dispatchEvent("keydown", {key:"Enter", isComposing:true});
  await expect(popup).toBeVisible();
  await input.dispatchEvent("compositionend");
  await input.press("Enter");
  await expect(popup).toHaveCount(0);
  await expect(input).toBeFocused();
  const draft = await input.inputValue();
  expect(draft).toMatch(/^💬 这个改动请 @.+ 看一下。$/);
  await page.keyboard.insertText("再");
  await expect(input).toHaveValue(draft.replace("看一下", "再看一下"));
  await expect(composer.locator(".mention-chip")).toHaveCount(1);
  await capture("composer-frame-inserted.png");
  await input.press("Shift+Enter");
  await expect(input).toHaveValue(/再\n看一下。$/);
  await input.fill(Array(10).fill("一行消息").join("\n"));
  expect((await bar.boundingBox())!.height).toBeGreaterThan(idle.height + 50);
  expect((await bar.boundingBox())!.height).toBeLessThan(165);
  await page.setViewportSize({width:390,height:780});
  await input.fill("@");
  await expect(popup).toBeVisible();
  await expect(send).toBeInViewport();
  const narrow = (await popup.boundingBox())!;
  expect(narrow.x).toBeGreaterThanOrEqual(0);
  expect(narrow.x + narrow.width).toBeLessThanOrEqual(390);
  await page.screenshot({path:testInfo.outputPath("composer-mobile.png")});
  await rows.first().click();
  await expect(input).toBeFocused();
  await expect(popup).toHaveCount(0);
  await input.fill("第一版输入栏验证");
  await expect(send).toBeEnabled();
  await input.press("Enter");
  await expect(input).toHaveValue("");
  await expect(byClass(page, "chat-message").filter({hasText:"第一版输入栏验证"})).toBeVisible();

});

test("rendered mention chips keep their controls separate on desktop and narrow screens", async ({ page }) => {
  await expect.poll(() => observedAccountSubscribeDeliveries(page).some(
    ({ body }) => body.includes('"kind":"catchup_complete"'),
  )).toBe(true);
  await expect(byClass(page, "status-label").last()).toContainText("Online");
  await openKanban(page);
  await selectRealmChat(page, "Team discussion");
  const composer = byClass(page, "chat-composer");
  await expect(composer).toBeVisible();
  const input = inputByClass(composer, "chat-input");
  const suggestions = composer.locator(".mention-picker .mention-suggestion");

  await input.fill("@");
  await expect(suggestions.first()).toBeVisible();
  const selfChoice = suggestions.filter({ has: page.locator(".mention-self-label") });
  await expect(selfChoice).toHaveCount(1);
  await selfChoice.click();
  await expect(composer.locator(".mention-chip-label").filter({ hasText: /^@me$/ })).toBeVisible();

  await input.press("End");
  await page.keyboard.insertText("@");
  await expect(suggestions.first()).toBeVisible();
  const candidate = await suggestions.evaluateAll((rows) => {
    const labels = rows.map((row) => (row.querySelector(".mention-suggestion-subtitle") ?? row.querySelector(".mention-suggestion-name"))?.textContent?.trim() ?? "");
    const self = rows.findIndex((row) => row.querySelector(".mention-self-label") !== null);
    return labels.reduce((best, label, index) =>
      index !== self && label.length > (labels[best]?.length ?? 0) ? index : best, -1);
  });
  expect(candidate).toBeGreaterThanOrEqual(0);
  await suggestions.nth(candidate).click();
  const chips = composer.locator(".mention-chip");
  await expect(chips).toHaveCount(2);
  const self = chips.filter({ has: page.locator(".mention-chip-label").filter({ hasText: /^@me$/ }) });
  const removeSelf = self.getByRole("button");
  await expect(self.locator(".mention-chip-subtitle")).toBeVisible();

  for (const width of [900, 360]) {
    await page.setViewportSize({ width, height: 780 });
    // The sidebar can animate on resize. Sample every boundary in the same
    // frame and require containment by the real composer, not only the row.
    await expect.poll(() => composer.evaluate((root) => {
      const row = root.querySelector(".mention-chip-row");
      if (!row) return false;
      const chips = Array.from(row.querySelectorAll(".mention-chip"));
      const self = chips.find((chip) => chip.querySelector(".mention-chip-label")?.textContent?.trim() === "@me");
      const label = self?.querySelector(".mention-chip-label");
      const subtitle = self?.querySelector(".mention-chip-subtitle");
      const remove = self?.querySelector(".mention-chip-remove");
      if (chips.length !== 2 || !label || !subtitle || !remove) return false;
      const outer = root.getBoundingClientRect();
      const inner = row.getBoundingClientRect();
      const tag = label.getBoundingClientRect();
      const hint = subtitle.getBoundingClientRect();
      const button = remove.getBoundingClientRect();
      const epsilon = 1;
      const contained = (box: DOMRect, bounds: DOMRect) =>
        box.width > 0 && box.height > 0 &&
        box.left >= bounds.left - epsilon && box.right <= bounds.right + epsilon &&
        box.top >= bounds.top - epsilon && box.bottom <= bounds.bottom + epsilon;
      return contained(inner, outer) &&
        outer.left >= -epsilon && outer.right <= window.innerWidth + epsilon &&
        chips.every((chip) => contained(chip.getBoundingClientRect(), inner) &&
          contained(chip.getBoundingClientRect(), outer)) &&
        tag.width > 0 && hint.width > 0 &&
        hint.left - tag.right >= 5 && button.left - hint.right >= 5 &&
        button.width === 24 && button.height === 24;
    })).toBe(true);
    await removeSelf.focus();
    await expect(removeSelf).toBeFocused();
  }
  await removeSelf.press("Enter");
  await expect(chips).toHaveCount(1);
});
