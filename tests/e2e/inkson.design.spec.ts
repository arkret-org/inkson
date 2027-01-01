import { selectRealmChat } from "./strandsHarness";
import { buildMockProblem } from "./mockArkretApi";
import { expect, test } from "@playwright/test";
import { writeFileSync } from "node:fs";
import { registerStrandsBeforeEach, openKanban, dismissBlockingRecoveryModal, dismissHistoryRecoveryModal } from "./strandsHarness";

registerStrandsBeforeEach();
async function setSystemTheme(page: import("@playwright/test").Page, colorScheme: "light" | "dark") {
  await page.emulateMedia({ colorScheme });
  await expect(page.locator(".inkson-root")).toHaveClass(new RegExp(`inkson-theme-${colorScheme}`));
}

test("theme text and action colors retain contrast on their surfaces", async ({ page }, testInfo) => {
  await openKanban(page);
  const measurements: unknown[] = [];
  for (const scheme of ["light", "dark"] as const) {
    await setSystemTheme(page, scheme);
    const palette = await page.locator(".realm-header:visible").evaluate(element => {
      const style = getComputedStyle(element);
      const read = (name: string) => style.getPropertyValue(name).trim();
      return Object.fromEntries(["--text-3", "--surface-solid", "--surface-2", "--surface-3", "--accent", "--accent-2", "--text-on-accent", "--nav-muted", "--nav-bg-2", "--success", "--warning", "--danger", "--info"].map(name => [name, read(name)]));
    });
    const luminance = (hex: string) => {
      expect(hex).toMatch(/^#[\da-f]{6}$/i);
      return [1, 3, 5].map(offset => parseInt(hex.slice(offset, offset + 2), 16) / 255)
        .map(channel => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4)
        .reduce((sum, channel, channelIndex) => sum + channel * [0.2126, 0.7152, 0.0722][channelIndex], 0);
    };
    const check = (foreground: string, background: string) => {
      const [low, high] = [luminance(palette[foreground]), luminance(palette[background])].sort((a, b) => a - b);
      const ratio = (high + 0.05) / (low + 0.05);
      measurements.push({ palette: scheme, foreground, background, ratio });
      expect(ratio, `${foreground} against ${background}`).toBeGreaterThanOrEqual(4.5);
    };
    for (const surface of ["--surface-solid", "--surface-2", "--surface-3"]) {
      check("--text-3", surface);
      for (const foreground of ["--accent", "--success", "--warning", "--danger", "--info"]) check(foreground, surface);
    }
    check("--text-on-accent", "--accent");
    check("--text-on-accent", "--accent-2");
    check("--nav-muted", "--nav-bg-2");
  }
  await testInfo.attach("computed-palette-contrast", { body: JSON.stringify(measurements, null, 2), contentType: "application/json" });
});

for (const width of [1280, 390]) {
  test(`work surfaces prioritize content and retain drafts at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 720 });
    await openKanban(page);
    await setSystemTheme(page, "dark");
    const options = page.locator(".board-select .sapid-select");
    const addList = page.locator(".board-toolbar-add-list .sapid-popover-trigger");
    const title = page.locator(".new-column-input");
    await expect(options).toHaveAttribute("aria-expanded", "false");
    await expect(title).toBeHidden();
    await addList.click();
    await title.fill("Retained list draft");
    await addList.click();
    await expect(title).toBeHidden();
    await addList.click();
    await expect(title).toBeVisible();
    await expect(title).toHaveValue("Retained list draft");
    await addList.click();
    await page.screenshot({ path: testInfo.outputPath(`board-dark-${width}.png`) });
    await setSystemTheme(page, "light");
    await page.screenshot({ path: testInfo.outputPath(`board-alternate-${width}.png`) });
    const realm = decodeURIComponent(new URL(page.url()).pathname.split("/")[2]);
    await page.goto(`/chat/${encodeURIComponent(realm)}`);
    await dismissHistoryRecoveryModal(page);
    await dismissBlockingRecoveryModal(page);
    const shell = page.locator(".discussion-shell:not(.embedded)");
    await expect(shell).toHaveClass(/right-collapsed/);
    await selectRealmChat(page, "Team discussion");
    const input = shell.locator("textarea");
    await expect(input).toBeVisible();
    await expect(shell.locator(".retry-attachment-upload")).toHaveCount(0);
    await expect(shell.locator(".compose-upload-progress")).toBeHidden();
    await input.fill("A draft that must survive opening conversation details");
    await expect(shell.locator(".discussion-users-toggle")).toHaveCount(0);
    await page.locator(".realm-header:visible .realm-members-toggle").click();
    await expect(page.locator(".realm-members-drawer:visible")).toBeVisible();
    await page.locator(".realm-members-drawer:visible").getByRole("button", { name: "Close", exact: true }).click();
    await expect(shell.locator(".discussion-details-panel")).toBeHidden();
    await expect(shell).toHaveClass(/right-collapsed/);
    await expect(input).toHaveValue("A draft that must survive opening conversation details");
    const area = await shell.locator(".discussion-main-panel").boundingBox();
    const composer = await shell.locator(".discussion-composer").boundingBox();
    expect(area).not.toBeNull();
    if (width >= 1280) expect(area!.width).toBeGreaterThan(600);
    const paint = await input.evaluate(element => ({ bg: getComputedStyle(element).backgroundColor, color: getComputedStyle(element).color }));
    expect(paint.bg).not.toBe(paint.color);
    await page.screenshot({ path: testInfo.outputPath(`discussion-${width}.png`) });
    await testInfo.attach(`layout-${width}`, {
      body: JSON.stringify({ viewport: page.viewportSize(), discussion: area, composer }),
      contentType: "application/json",
    });
    await setSystemTheme(page, "dark");
    await expect(input).toHaveValue("A draft that must survive opening conversation details");
    await page.screenshot({ path: testInfo.outputPath(`discussion-alternate-${width}.png`) });
  });
}

test("attachment failures expose retry while preserving the message draft", async ({ page }, testInfo) => {
  const diagnostics: string[] = [];
  page.on("console", message => {
    if (/file|attachment|panic|retired/i.test(message.text())) diagnostics.push(message.text().slice(0, 1000));
  });
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split("/")[2];
  await page.goto(`/chat/${realm}`);
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  const shell = page.locator(".discussion-shell:not(.embedded)");
  await selectRealmChat(page, "Team discussion");
  const input = shell.locator("textarea");
  await input.fill("Keep this draft when the attachment service is unavailable");
  const retry = shell.locator(".retry-attachment-upload");
  await expect(retry).toHaveCount(0);
  const zone = shell.locator(".compose-drop-zone");
  await expect(zone).toBeHidden();
  const transfer = await page.evaluateHandle(() => {
    const data = new DataTransfer();
    data.items.add(new File(["drag fixture"], "dropped.txt", {type: "text/plain"}));
    return data;
  });
  await input.dispatchEvent("dragenter", {dataTransfer:transfer});
  await expect(zone).toBeVisible();
  const bar = (await shell.locator(".composer-input-surface").boundingBox())!;
  expect((await zone.boundingBox())!.width).toBeGreaterThan(bar.width - 5);
  await zone.dispatchEvent("dragleave", {dataTransfer:transfer});
  await expect(zone).toBeHidden();
  await transfer.dispose();

  const uploadKeys: string[] = [];
  await page.route(/\/_arkret\/self\/blobs\/upload(?:\?.*)?$/, async route => {
    const key = route.request().headers()["idempotency-key"];
    expect(key).toMatch(/^inkson-attachment-\S+$/);
    uploadKeys.push(key);
    if (uploadKeys.length === 1 || uploadKeys.length === 3) {
      await route.abort("connectionreset");
      return;
    }
    const problem = buildMockProblem(
      "quota_exceeded", "The test account storage quota is exhausted.", "blob_quota_exceeded",
    );
    await route.fulfill({ status: problem.status, contentType: "application/problem+json", body: JSON.stringify(problem) });
  });
  await shell.locator(".attachment-menu-button").click();
  const chooser = page.waitForEvent("filechooser");
  await shell.locator("button.attachment-file-picker").click();
  const attachmentPath = testInfo.outputPath("draft.txt");
  writeFileSync(attachmentPath, "Retain exact attachment input");
  await (await chooser).setFiles(attachmentPath);
  try {
    await expect.poll(() => uploadKeys.length).toBe(1);
  } catch (error) {
    writeFileSync(testInfo.outputPath("attachment-diagnostics.json"), JSON.stringify({
      diagnostics, status: await shell.locator(".compose-upload-progress").allTextContents(),
      files: await page.locator("input[type=file]").evaluateAll(inputs => inputs.map(input => ({ files: (input as HTMLInputElement).files?.length, disabled: (input as HTMLInputElement).disabled }))),
    }, null, 2));
    throw error;
  }
  await expect(retry).toBeVisible();
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect.poll(() => uploadKeys.length).toBe(2);
  expect(uploadKeys[1]).toBe(uploadKeys[0]);
  await expect(retry).toBeVisible();
  const remove = shell.locator(".remove-compose-attachment");
  await remove.click();
  await expect(remove).toHaveCount(0);
  await shell.locator(".attachment-menu-button").click();
  const nextChooser = page.waitForEvent("filechooser");
  await shell.locator("button.attachment-file-picker").click();
  await (await nextChooser).setFiles(attachmentPath);
  await expect.poll(() => uploadKeys.length).toBe(3);
  expect(uploadKeys[2]).not.toBe(uploadKeys[0]);
  await expect(input).toHaveValue("Keep this draft when the attachment service is unavailable");
  await expect(retry).toBeVisible();

  // Reopen the same route with a lost response. Session hydration can change
  // readiness more than once, but must not replay a definite quota rejection.
  await page.reload();
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(shell.locator(".discussion-title-row h1")).toHaveText("Team discussion");
  await expect(retry).toBeEnabled();
  await expect(remove).toHaveCount(1);
  expect(uploadKeys.slice(3)).toEqual([uploadKeys[2]]);
  await retry.click();
  await expect.poll(() => uploadKeys.length).toBe(5);
  await expect(retry).toBeVisible();
  expect(uploadKeys.slice(3)).toEqual([uploadKeys[2], uploadKeys[2]]);
});
