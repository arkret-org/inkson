import { expect, test } from "@playwright/test";
import { inputByClass } from "./uiControl";
import { gotoAndDismissRecovery, openKanban, registerStrandsBeforeEach } from "./strandsHarness";

registerStrandsBeforeEach();

test("activity combines local operations and access audit with reusable disclosure details", async ({ page }) => {
  await openKanban(page);
  await gotoAndDismissRecovery(page, "/developer");
  await expect(page.locator(".settings-nav-item-developer")).toHaveText("Activity & diagnostics");
  await expect(page.locator(".settings-nav-item-audit")).toHaveCount(0);
  await expect(page.locator(".developer-protocol-version, .audit-metric-label")).toHaveCount(0);
  const session = page.locator(".diagnostics-session > .sapid-collapsible-trigger");
  await session.click();
  await expect(page.locator(".check-health-button")).toBeVisible();
  await session.click();
  const rows = page.locator(".diagnostics-event-row");
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeLessThanOrEqual(50);
  const trigger = rows.first().locator(".sapid-collapsible-trigger");
  const payload = rows.first().locator(".diagnostics-payload");
  await expect(payload).not.toBeVisible();
  await trigger.click();
  await expect(payload).toBeVisible();
  const recorded = await payload.innerText();
  const operationId = await rows.first().locator(".diagnostics-detail-value").first().innerText();
  expect(JSON.parse(recorded)).toHaveProperty("kind");
  await trigger.click();
  await expect(payload).not.toBeVisible();
  await trigger.click();
  await expect(payload).toBeVisible();
  await expect(payload).toHaveText(recorded);

  const query = inputByClass(page, "diagnostics-search");
  await query.fill("no-such-operation-in-this-fixture");
  await expect(page.locator(".diagnostics-empty")).toBeVisible();
  await query.fill(operationId);
  await expect(rows.first().locator(".diagnostics-payload")).toBeVisible();
  await query.fill("");
  await expect(rows.first()).toBeVisible();
  await page.getByRole("combobox", { name: "Show", exact: true }).click();
  await page.getByRole("option", { name: "Access audit", exact: true }).click();
  await expect.poll(async () => (await page.locator(".diagnostics-event-kind").allTextContents()).every(kind => kind === "ak.audit.accessed")).toBe(true);
  await gotoAndDismissRecovery(page, "/audit");
  await expect(page.locator(".settings-nav-item-developer")).toHaveClass(/active/);
  await expect(page.getByRole("combobox", { name: "Show", exact: true })).toContainText("Access audit");
});

test("detail scrollports stay at the pane edge on desktop and mobile", async ({ page }, info) => {
  await openKanban(page);
  for (const width of [1440, 900, 390]) {
    await page.emulateMedia({ colorScheme: width === 900 ? "dark" : "light" });
    await page.setViewportSize({ width, height: 720 });
    await gotoAndDismissRecovery(page, "/developer");
    const scrollport = page.locator(".workspace-detail-content:visible");
    await expect(scrollport).toBeVisible();
    const firstRow = page.locator(".diagnostics-event-row").first();
    await expect(firstRow).toBeVisible();
    await firstRow.locator(".sapid-collapsible-trigger").click();
    const geometry = await scrollport.evaluate(element => {
      const pane = element.closest(".workspace-pane-detail")!;
      return {
        edgeGap: pane.getBoundingClientRect().right - element.getBoundingClientRect().right,
        pageOverflow: document.documentElement.scrollWidth - innerWidth,
        nestedScrollports: [...element.querySelectorAll("*")].filter(node => {
          const style = getComputedStyle(node);
          return /auto|scroll/.test(style.overflowY) && node.scrollHeight > node.clientHeight + 1;
        }).map(node => node.className),
      };
    });
    expect(Math.abs(geometry.edgeGap)).toBeLessThanOrEqual(1);
    expect(geometry.pageOverflow).toBeLessThanOrEqual(1);
    expect(geometry.nestedScrollports).toEqual([]);
    await page.screenshot({ path: info.outputPath(`activity-${width}.png`) });
  }
  for (const route of ["/settings/account", "/settings/theme", "/settings/storage", "/settings/recovery", "/agents", "/contacts"]) {
    await page.setViewportSize({ width: 1280, height: 620 });
    await gotoAndDismissRecovery(page, route);
    const scrollport = page.locator(".workspace-detail-content:visible");
    await expect(scrollport).toBeVisible();
    expect(await scrollport.evaluate(element => Math.abs(element.getBoundingClientRect().right - element.closest(".workspace-pane-detail")!.getBoundingClientRect().right))).toBeLessThanOrEqual(1);
  }
});
