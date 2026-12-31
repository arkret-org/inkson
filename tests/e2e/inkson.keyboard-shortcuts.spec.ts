import { expect, test } from "@playwright/test";
import { gotoAndDismissRecovery, openKanban, registerStrandsBeforeEach, selectRealmChat } from "./strandsHarness";

registerStrandsBeforeEach();

test("global shortcuts ignore non-keyboard keydown events", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/setup/realms");
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  const unhandled = await page.evaluate(() =>
    document.body.dispatchEvent(new Event("keydown", { bubbles: true, cancelable: true }))
  );
  expect(unhandled).toBe(true);
  await page.keyboard.press("Control+/");
  await expect(page.locator(".shortcut-help-card")).toBeVisible();
  expect(errors).toEqual([]);
});

test("shortcut help groups implemented actions and reflows with the window", async ({ page }, info) => {
  for (const [width, columns] of [[1440, 3], [900, 2], [390, 1], [320, 1]]) {
    await page.emulateMedia({ colorScheme: width === 900 ? "dark" : "light" });
    await page.setViewportSize({ width, height: 720 });
    await gotoAndDismissRecovery(page, "/settings/notifications");
    await page.keyboard.press("Control+/");
    const help = page.locator(".shortcut-help-card");
    await expect(help).toBeVisible();
    await expect(help.getByRole("heading", { name: "General", exact: true })).toBeVisible();
    await expect(help.locator("kbd").filter({ hasText: /^Shift \+ Enter$/ })).toBeVisible();
    await expect(help.locator("kbd").filter({ hasText: /^Ctrl \+ K$/ })).toHaveCount(1);
    await expect(help.locator("kbd").filter({ hasText: /^Cmd \+/ })).toHaveCount(0);
    const layout = await help.evaluate(element => {
      const grid = element.querySelector(".shortcut-help-list")!;
      const scroll = element.querySelector(".shortcut-help-scroll")!;
      return {
        columns: getComputedStyle(grid).gridTemplateColumns.split(" ").length,
        overflow: element.scrollWidth - element.clientWidth,
        edgeGap: element.getBoundingClientRect().right - scroll.getBoundingClientRect().right,
        windowOverflow: document.documentElement.scrollWidth - innerWidth,
      };
    });
    expect(layout.columns).toBe(columns);
    expect(layout.overflow).toBeLessThanOrEqual(1);
    expect(layout.windowOverflow).toBeLessThanOrEqual(1);
    expect(Math.abs(layout.edgeGap)).toBeLessThanOrEqual(2);
    await page.screenshot({ path: info.outputPath(`shortcuts-${width}.png`) });
    await page.keyboard.press("Control+Shift+f");
    await expect(page).toHaveURL(/\/settings\/notifications$/);
    await help.locator(".shortcut-help-close").click();
    await expect(help).toHaveCount(0);
  }
});

test("global message search works from a draft and leaves composition and draft content intact", async ({ page }) => {
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split("/")[2];
  await gotoAndDismissRecovery(page, `/chat/${realm}`);
  await selectRealmChat(page, "Team discussion");
  const chatUrl = page.url();
  const input = page.locator(".discussion-shell:not(.embedded) textarea.chat-input");
  const draft = "Keep this draft while searching";
  await input.fill(draft);
  await input.evaluate(element => {
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "F", ctrlKey: true, shiftKey: true, isComposing: true, bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "F", ctrlKey: true, shiftKey: true, keyCode: 229, bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "F", ctrlKey: true, shiftKey: true, repeat: true, bubbles: true }));
  });
  await expect(page).toHaveURL(chatUrl);
  await expect(input).toHaveValue(draft);
  for (const binding of ["Control+Shift+f", "Meta+Shift+f"]) {
    await input.press(binding);
    await expect(page).toHaveURL(/\/search$/);
    await expect(page.locator(".global-search-input")).toBeVisible();
    await expect(page.locator(".global-search-input")).toBeFocused();
    await page.goBack();
    await expect(page).toHaveURL(chatUrl);
    await expect(input).toHaveValue(draft);
  }
});

test("Mac shortcut labels use one Command chord rather than duplicated Control rows", async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "MacIntel" }));
  await gotoAndDismissRecovery(page, "/settings/notifications");
  await page.keyboard.press("Control+/");
  const help = page.locator(".shortcut-help-card");
  await expect(help).toBeVisible();
  await expect(help.locator("kbd").filter({ hasText: /^Cmd \+ K$/ })).toHaveCount(1);
  await expect(help.locator("kbd").filter({ hasText: /^Ctrl \+/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(help).toHaveCount(0);
});
