import { writeFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import {
  byClass, dismissBlockingRecoveryModal, dismissHistoryRecoveryModal, openKanban, openSettings,
  registerStrandsBeforeEach, selectRealmChat,
} from "./strandsHarness";

registerStrandsBeforeEach();

async function openFormattingChat(page: Page) {
  await page.setViewportSize({width: 1240, height: 1000});
  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  await page.getByRole("radiogroup", {name: "Theme"}).getByText("Dark", {exact: true}).click();
  await byClass(page, "settings-language-choice").filter({hasText: "中文"}).click();
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split("/")[2];
  await page.goto(`/chat/${realm}`);
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await page.locator(".realm-header:visible").getByRole("button", {name:"切换看板或聊天"}).click();
  await page.locator(".realm-content-menu:visible").getByRole("menuitem", {name:"Team discussion", exact:true}).click();
  await expect(page).toHaveURL(/\/chat\/[^/]+\/ak(?:%3A|:)strand/);
  await expect(page.locator(".discussion-title-row h1")).toHaveText("Team discussion");
}

test("selection tools and live Markdown preview share the draft without sending it", async ({page}, info) => {
  await openFormattingChat(page);
  const composer = page.locator(".chat-composer");
  const input = composer.locator("textarea.chat-input");
  const toolbar = composer.locator(".composer-format-tools");
  const preview = composer.locator(".composer-markdown-preview");
  const surface = composer.locator(".composer-input-surface");
  await expect(surface).toBeVisible();
  await expect(input).toBeEnabled();
  const select = async (phrase: string) => {
    await input.focus();
    await input.evaluate((field: HTMLTextAreaElement, phrase) => {
      const start = field.value.indexOf(phrase);
      if (start < 0) throw new Error("Missing selection: " + phrase);
      field.setSelectionRange(start, start + phrase.length);
    }, phrase);
    await expect(toolbar).toBeVisible();
  };
  const screenshot = async (name: string, top: typeof toolbar) => {
    const box = (await surface.boundingBox())!;
    const y = (await top.boundingBox())!.y - 6;
    await page.screenshot({path: info.outputPath(name), clip: {
      x: box.x - 4, y, width: box.width + 8, height: box.y + box.height - y + 5,
    }});
  };
  await expect(toolbar).toBeHidden();
  await expect(preview).toBeHidden();
  await screenshot("format-idle.png", surface);
  const title = "本周发布安排";
  const source = "📌 " + title + "\n\n请在周五前运行 cargo test。";
  const messages: string[] = [];
  page.on("request", req => {
    if (req.method() === "POST" && new URL(req.url()).pathname === "/_arkret/self/events" && req.postData()?.includes('"ak.message.create"')) messages.push(req.postData()!);
  });
  await input.fill(source);
  await select(title);
  await screenshot("format-selection.png", toolbar);
  await toolbar.getByRole("button", {name:"加粗"}).click();
  await expect(input).toHaveValue(source.replace(title, "**" + title + "**"));
  await input.press("Control+z");
  await expect(input).toHaveValue(source);
  await select(title);
  await input.press("Control+b");
  await expect(input).toHaveValue(source.replace(title, "**" + title + "**"));
  await input.press("Control+b");
  await expect(input).toHaveValue(source);
  await input.press("Control+b");
  await expect(input).toHaveValue(source.replace(title, "**" + title + "**"));
  await select("周五");
  await toolbar.getByRole("button", {name:"斜体"}).click();
  await expect(input).toHaveValue(/请在\*周五\*前运行/);
  await select("cargo test");
  await toolbar.getByRole("button", {name:"代码"}).click();
  const formatted = "📌 **本周发布安排**\n\n请在*周五*前运行 `cargo test`。";
  await expect(input).toHaveValue(formatted);
  await input.press("Control+End");
  await expect(toolbar).toBeHidden();
  const openPreview = async () => {
    await composer.locator(".attachment-menu-button").click();
    await composer.getByRole("button", {name: "Markdown 预览"}).click();
    await expect(preview).toBeVisible();
  };
  await openPreview();
  await expect(preview.locator(".content-html-strong")).toHaveText(title);
  await expect(preview.locator(".content-html-em")).toHaveText("周五");
  await expect(preview.locator(".content-html-code")).toHaveText("cargo test");
  await input.focus();
  await page.keyboard.insertText("通过后即可发布。");
  await expect(preview).toContainText("通过后即可发布。");
  await screenshot("format-preview.png", preview);
  await preview.getByRole("button", {name:"关闭"}).click();
  await expect(preview).toBeHidden();
  await expect(input).toHaveValue(formatted + "通过后即可发布。");
  await openPreview();
  expect(messages).toHaveLength(0);
  await input.press("Enter");
  await expect(input).toHaveValue("");
  await expect(preview).toBeHidden();
  const sent = page.locator(".chat-message").filter({hasText:title});
  await expect(sent.locator(".content-html-strong")).toHaveText(title);
  await expect(sent.locator(".content-html-em")).toHaveText("周五");
  await expect(sent.locator(".content-html-code")).toHaveText("cargo test");
  await expect.poll(() => messages.length).toBe(1);

  await page.setViewportSize({width: 390, height: 800});
  const snippet = "echo `date`\ncargo check";
  await input.fill(snippet);
  await select(snippet);
  await toolbar.getByRole("button", {name:"代码"}).click();
  await input.press("Control+End");
  await openPreview();
  await expect(preview.locator(".content-html-pre")).toContainText(snippet);
  const box = (await preview.boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
});

test("chat sends the original Markdown source and renders its formatting", async ({ page }, info) => {
  await page.setViewportSize({ width: 1280, height: 1260 });
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split("/")[2];
  await page.goto(`/chat/${realm}`);
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await selectRealmChat(page, "Team discussion");
  const input = page.locator(".chat-composer textarea.chat-input");
  const source = [
    "    cargo test",
    "",
    "### 发送区改动",
    "**已完成** · *待复核* · ~~旧版~~",
    "",
    "- 支持 `Shift+Enter` 换行",
    "- [项目文档](https://example.com/docs)",
    "",
    "> 保留原始缩进和换行。",
    "",
    "```rust",
    "let ready = true;",
    "```",
    "",
  ].join("\n");

  const submitted = page.waitForRequest(request =>
    request.method() === "POST" &&
    new URL(request.url()).pathname === "/_arkret/self/events" &&
    (request.postData() ?? "").includes("cargo test"));
  await input.fill(source);
  await input.press("Enter");
  const payload = JSON.stringify((await submitted).postDataJSON());
  expect(payload).toContain(JSON.stringify(source));
  expect(payload).toContain('"format":"markdown"');
  await expect(input).toHaveValue("");

  const message = page.locator(".chat-message").filter({hasText:"发送区改动"});
  const markdown = message.locator(".content-block-markdown");
  await expect(markdown.getByRole("heading", {name:"发送区改动"})).toBeVisible();
  await expect(markdown.locator(".content-html-strong")).toHaveCSS("font-weight", "700");
  await expect(markdown.locator(".content-html-em")).toHaveCSS("font-style", "italic");
  await expect(markdown.locator(".content-html-del")).toHaveCSS("text-decoration-line", "line-through");
  await expect(markdown.getByRole("listitem")).toHaveCount(2);
  await expect(markdown.getByRole("link", {name:"项目文档"})).toHaveAttribute("href","https://example.com/docs");
  await expect(markdown.locator(".content-html-blockquote")).toContainText("保留原始缩进和换行。");
  await expect(markdown.locator(".content-html-pre")).toHaveCount(2);
  await expect(markdown.locator(".content-html-pre").first()).toHaveText("cargo test");
  await expect(markdown.locator(".content-html-pre").last()).toContainText("let ready = true;");
  await markdown.screenshot({path:info.outputPath("markdown-chat.png")});

  await markdown.locator(".content-html-strong").click({button:"right"});
  await page.getByRole("menuitem", {name:"Edit", exact:true}).click();
  const editor = page.locator("textarea.chat-edit-draft");
  await expect(editor).toHaveValue(source);
  const revised = "    cargo check\n\n**编辑后的消息**  \n第二行\n";
  await editor.fill(revised);
  const revision = page.waitForRequest(request =>
    request.method() === "POST" &&
    new URL(request.url()).pathname === "/_arkret/self/events" &&
    (request.postData() ?? "").includes("cargo check"));
  await page.locator(".chat-save-edit-button").click();
  const request = await revision;
  expect(JSON.stringify(request.postDataJSON())).toContain(JSON.stringify(revised));
  expect((await request.response())?.ok()).toBe(true);
  await page.reload();
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  const updated = page.locator(".chat-message").filter({ hasText: "编辑后的消息" });
  await expect(updated.locator(".content-html-pre")).toHaveText("cargo check");
  await expect(updated.locator(".content-html-strong")).toHaveText("编辑后的消息");
});

test("format toolbar follows the selected line and clears the attachment notice", async ({page}, info) => {
  await openFormattingChat(page);
  const composer = page.locator(".chat-composer");
  const field = composer.locator("textarea.chat-input");
  const tools = composer.locator(".composer-format-tools");
  const surface = composer.locator(".composer-input-surface");
  await expect(field).toBeEnabled();
  const path = info.outputPath("发布说明.txt");
  await writeFile(path, "本周更新");
  const cdp = await page.context().newCDPSession(page);
  const area = (await field.boundingBox())!;
  const point = {x: area.x + area.width / 2, y: area.y + area.height / 2};
  const data = {items: [], files: [path], dragOperationsMask: 1};
  for (const type of ["dragEnter", "dragOver", "drop"] as const) {
    await cdp.send("Input.dispatchDragEvent", {type, ...point, data});
  }
  await cdp.detach();
  const notice = composer.locator(".compose-attachments, .compose-upload-progress").filter({hasText: /\S/}).last();
  await expect(notice).toBeVisible();

  const select = async (phrase: string) => {
    await field.focus();
    await field.evaluate((el: HTMLTextAreaElement, phrase) => {
      const index = el.value.indexOf(phrase);
      if (index === -1) throw Error("Missing selection");
      el.setSelectionRange(index, index + phrase.length);
    }, phrase);
    await expect(tools).toBeVisible();
  };
  const text = "给发布小组：附件里是这次的界面改动，请确认发布说明。";
  await field.fill(text);
  const captureSelection = async (file: string) => {
    const bar = (await surface.boundingBox())!, status = (await notice.boundingBox())!;
    await page.screenshot({path:info.outputPath(file), clip: {
      x:bar.x - 3, y:status.y - 3, width:bar.width + 6, height:bar.y + bar.height - status.y + 6,
    }});
  };
  await select("发布小组");
  const first = (await tools.boundingBox())!;
  await captureSelection("anchored-format-first.png");
  await select("发布说明");
  await expect.poll(async () => (await tools.boundingBox())!.x).toBeGreaterThan(first.x + 120);
  const toolbar = (await tools.boundingBox())!, status = (await notice.boundingBox())!;
  expect(toolbar.y).toBeGreaterThanOrEqual(status.y + status.height);
  await captureSelection("anchored-format-web.png");
  await page.setViewportSize({width:390,height:800});
  await field.fill(text + "\n" + "检查移动端自动换行。".repeat(3) + "最后一项");
  await select("最后一项");
  await expect.poll(() => surface.evaluate(el => {
    const bar = el.getBoundingClientRect();
    const popup = el.querySelector(".composer-format-tools")!.getBoundingClientRect();
    return popup.width > 0 && popup.left >= Math.max(bar.left, 0) &&
      popup.right <= Math.min(bar.right, window.innerWidth);
  })).toBe(true);
  await tools.getByRole("button", {name:"加粗"}).click();
  await expect(field).toHaveValue(/\*\*最后一项\*\*$/);
});
