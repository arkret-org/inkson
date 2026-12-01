import { expect, test } from "@playwright/test";
import { byClass, DEMO_REALM, gotoAndDismissRecovery, registerStrandsBeforeEach, selectRealmChat, submittedEvent } from "./strandsHarness";

registerStrandsBeforeEach();

test("Conversation notification choices keep a fixed trigger width after acceptance", async ({ page }, info) => {
  test.setTimeout(300_000);
  await gotoAndDismissRecovery(page, `/chat/${DEMO_REALM}`);
  await selectRealmChat(page, "Team discussion");
  const trigger = byClass(page, "watch-level-toggle");
  const choices = ["Participating and @mentions", "Muted", "Use default (mentions only)"];
  for (const choice of choices) {
    await page.setViewportSize({ width: 1440, height: 850 });
    await expect(trigger).toBeEnabled();
    await trigger.click();
    const accepted = page.waitForResponse(response => response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/events"
      && submittedEvent(response.request().postDataJSON())?.kind === "ak.strand.watch.set");
    await byClass(page, "watch-level-menu").getByRole("menuitem", { name: choice, exact: true }).click();
    expect((await accepted).status()).toBe(200);
    await expect(trigger).toBeEnabled();
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 850 });
      await expect(trigger).toHaveCSS("width", width > 860 ? "244px" : "52px");
      await expect(trigger).not.toContainText("Notifications");
      await expect(trigger).toHaveAccessibleName(/^Notifications:/);
      await expect(byClass(page, "watch-level-menu")).toBeHidden();
      await page.screenshot({ path: info.outputPath(`notification-width-${choices.indexOf(choice)}-${width}.png`) });
    }
  }
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test("Chat receipt settings inherit Realm preferences and reset only the current chat", async ({ page }, info) => {
  test.setTimeout(300_000);
  const preferenceWrites: any[] = [];
  const preferencePath = "/_arkret/self/account-data/ak.read_receipt.preferences";
  page.on("request", request => {
    if (request.method() !== "PUT" || decodeURIComponent(new URL(request.url()).pathname) !== preferencePath) return;
    const event = submittedEvent(request.postDataJSON().set_event);
    if (event?.kind === "ak.account_data.set" && event.payload?.key === "ak.read_receipt.preferences") preferenceWrites.push(event);
  });
  const save = async (action: () => Promise<unknown>) => {
    const committed = page.waitForResponse(response => response.request().method() === "PUT"
      && decodeURIComponent(new URL(response.url()).pathname) === preferencePath
      && submittedEvent(response.request().postDataJSON().set_event)?.kind === "ak.account_data.set", { timeout: 25_000 });
    await action();
    expect((await committed).status()).toBe(200);
  };
  await gotoAndDismissRecovery(page, "/settings/privacy");
  const settings = page.locator(".settings-content-column");
  await expect(settings.getByText("Realm remarks", { exact: true })).toBeVisible();
  for (const title of ["Contact petnames", "Handle"]) {
    await expect(settings.getByText(title, { exact: true })).toHaveCount(0);
  }
  await expect(byClass(page, "read-receipts-default-toggle").getByRole("switch")).toBeChecked();
  await byClass(page, "read-receipt-realm-select").click();
  await page.getByRole("option", { name: /^Arkret Demo Realm ·/ }).click();
  await save(() => byClass(page, "read-receipt-add-override-skip").click());
  await expect(byClass(page, "read-receipt-override-row")).toHaveCount(1);

  await gotoAndDismissRecovery(page, `/chat/${DEMO_REALM}`);
  await selectRealmChat(page, "Team discussion");
  await byClass(page, "discussion-settings-toggle").click();
  const panel = byClass(page, "discussion-settings-panel");
  const send = panel.getByRole("switch", { name: "Send read receipts", exact: true });
  const display = panel.getByRole("switch", { name: "Show others' read receipts", exact: true });
  const reset = byClass(panel, "discussion-settings-reset-receipts");
  await expect(send).toBeEnabled();
  await expect(send).not.toBeChecked();
  await expect(display).toBeChecked();
  await expect(reset).toBeDisabled();
  await expect(panel.getByRole("switch")).toHaveCount(2);
  await expect(byClass(panel, "discussion-settings-mute")).toHaveCount(0);
  await expect(panel.locator(".detail-row")).toHaveCount(0);
  await save(() => send.click());
  await save(() => display.click());
  await expect(send).toBeChecked();
  await expect(display).not.toBeChecked();
  await expect(reset).toBeEnabled();
  await save(() => reset.click());
  await expect(send).not.toBeChecked();
  await expect(display).toBeChecked();
  await expect(reset).toBeDisabled();
  await save(() => send.click());
  await selectRealmChat(page, "Operations");
  if (!(await panel.isVisible())) await byClass(page, "discussion-settings-toggle").click();
  await expect(send).not.toBeChecked();
  await selectRealmChat(page, "Team discussion");
  if (!(await panel.isVisible())) await byClass(page, "discussion-settings-toggle").click();
  await expect(send).toBeChecked();
  await page.reload();
  await byClass(page, "discussion-settings-toggle").click();
  await expect(send).toBeChecked();
  await expect(display).toBeChecked();
  await save(() => reset.click());
  await expect(send).not.toBeChecked();
  await expect(reset).toBeDisabled();
  await expect.poll(() => preferenceWrites.length).toBeGreaterThanOrEqual(3);
  for (const event of preferenceWrites) {
    expect(event.payload.encrypted_payload.ciphertext).toEqual(expect.any(String));
    expect(event.payload.body).toBeUndefined();
  }
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 850 });
    for (const theme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: theme });
      await panel.locator(".help-tip").hover();
      await expect(page.getByRole("tooltip")).toContainText("These preferences apply to this chat.");
      await page.mouse.move(0, 0);
      await expect(page.getByRole("tooltip")).toBeHidden();
      for (const control of [byClass(panel, "discussion-settings-read-receipts"), byClass(panel, "discussion-settings-read-receipts-display"), reset]) {
        await expect(control).toBeInViewport({ ratio: 1 });
        if (await control.isEnabled()) expect(await control.evaluate(el => {
          const box = el.getBoundingClientRect();
          const top = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
          return top === el || (top !== null && el.contains(top));
        })).toBe(true);
      }
      if (width <= 860) {
        const rail = (await page.locator(".navigation-rail").boundingBox())!;
        const bounds = (await panel.boundingBox())!;
        expect(bounds.y + bounds.height).toBeLessThanOrEqual(rail.y + 1);
      }
      await page.screenshot({ path: info.outputPath(`chat-preferences-${theme}-${width}.png`) });
    }
  }
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});
