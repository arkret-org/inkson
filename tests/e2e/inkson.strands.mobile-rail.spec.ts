import { expect, test } from "@playwright/test";
import { DEMO_REALM, gotoAndDismissRecovery, registerStrandsBeforeEach, selectRealmChat } from "./strandsHarness";

registerStrandsBeforeEach();

test("Mobile navigation omits Home and uses an account icon while desktop retains the avatar", async ({ page }, info) => {
  await gotoAndDismissRecovery(page, "/");
  const rail = page.locator(".navigation-rail");
  const brand = rail.locator(".rail-brand");
  const account = rail.locator(".rail-account");
  const avatar = account.locator(".rail-account-avatar");
  const icon = account.locator(".rail-account-mobile-icon");
  await page.setViewportSize({ width: 1440, height: 850 });
  await expect(brand).toBeVisible();
  await expect(avatar).toBeVisible();
  await expect(icon).toBeHidden();

  for (const width of [860, 520, 390, 320]) {
    await page.setViewportSize({ width, height: 850 });
    await expect(brand).toBeHidden();
    await expect(avatar).toBeHidden();
    await expect(icon).toBeVisible();
    await expect(account.locator(".dot-online")).toBeVisible();
    await expect(rail.getByRole("link")).toHaveCount(5);
    const vector = (await icon.locator("svg").boundingBox())!;
    expect(vector.width).toBe(24);
    expect(vector.height).toBe(24);
    const box = (await account.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
  }
  await page.setViewportSize({ width: 390, height: 850 });
  for (const theme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: theme });
    await page.locator(".shell.app").evaluate(el => Promise.all(el.getAnimations({ subtree: true })
      .filter(animation => animation instanceof CSSTransition).map(animation => animation.finished.catch(() => {}))));
    await page.screenshot({ path: info.outputPath(`mobile-rail-${theme}.png`) });
  }
  await gotoAndDismissRecovery(page, `/chat/${DEMO_REALM}`);
  await selectRealmChat(page, "Team discussion");
  await page.locator(".discussion-settings-toggle").click();
  const settings = page.locator(".discussion-settings-panel");
  await expect(settings).toBeVisible();
  const settingsBounds = (await settings.boundingBox())!;
  const railBounds = (await rail.boundingBox())!;
  expect(settingsBounds.y + settingsBounds.height).toBeLessThanOrEqual(railBounds.y + 1);
  for (const selector of [".discussion-settings-read-receipts", ".discussion-settings-read-receipts-display", ".discussion-settings-reset-receipts"]) {
    await expect(settings.locator(selector)).toBeInViewport({ ratio: 1 });
  }
  await page.screenshot({ path: info.outputPath("mobile-rail-settings.png") });
  await account.click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(account).toHaveAttribute("aria-current", "page");
  await page.setViewportSize({ width: 1440, height: 850 });
  await expect(brand).toBeVisible();
  await expect(avatar).toBeVisible();
  await expect(icon).toBeHidden();
  await page.screenshot({ path: info.outputPath("desktop-account-avatar.png") });
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});
