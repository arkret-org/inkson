import { expect, test } from '@playwright/test';
import { buildMockProblem } from './mockArkretApi';
import { openKanban, registerStrandsBeforeEach } from './strandsHarness';

registerStrandsBeforeEach();

test('Realm Settings navigation stays available without a successful write permission check', async ({ page }) => {
  await openKanban(page);
  await page.route('**/_arkret/self/authz/check', route => route.fulfill({
    status: 503,
    contentType: 'application/problem+json',
    body: JSON.stringify(buildMockProblem('service_unavailable', 'permission probe unavailable')),
  }));
  const row = page.locator('.realm-action-row').filter({ hasText: 'Arkret Demo Realm' }).first();
  await row.hover();
  await row.getByRole('button', { name: 'Realm actions', exact: true }).click();
  const settings = page.locator('.realm-row-actions-panel:visible').getByRole('link', { name: 'Settings', exact: true });
  await expect(settings).toBeVisible();
  await settings.click();
  await expect(page).toHaveURL(/\/realms\/[^/]+\/settings(?:\/overview)?$/);
  await expect(page.locator('.realm-settings-content')).toBeVisible();
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test('Logo hints clear workspace headers and notifications in tall and short windows', async ({ page }, info) => {
  await openKanban(page);
  await page.locator('.rail-brand').click();
  await page.emulateMedia({ colorScheme: 'dark' });
  const brand = page.locator('.rail-brand');
  const hint = brand.locator('.rail-brand-tooltip');
  const checkHint = async () => {
    await brand.hover();
    await expect(hint).toBeVisible();
    expect(await hint.evaluate(element => {
      const previous = (element as HTMLElement).style.pointerEvents;
      (element as HTMLElement).style.pointerEvents = 'auto';
      try {
        const box = element.getBoundingClientRect();
        const y = box.y + box.height / 2;
        return [box.x + 8, box.x + box.width / 2, box.right - 8].every(x => {
          const top = element.ownerDocument.elementFromPoint(x, y);
          return top === element || (top !== null && element.contains(top));
        });
      } finally {
        (element as HTMLElement).style.pointerEvents = previous;
      }
    })).toBe(true);
    const brandBox = (await brand.boundingBox())!;
    const hintBox = (await hint.boundingBox())!;
    expect(hintBox.y).toBeGreaterThanOrEqual(0);
    expect(hintBox.y).toBeLessThan(brandBox.y + brandBox.height);
    expect(hintBox.x + hintBox.width).toBeLessThanOrEqual(page.viewportSize()!.width);
  };
  for (const height of [850, 420]) {
    await page.setViewportSize({ width: 1280, height });
    await checkHint();
    await page.screenshot({ path: info.outputPath(`logo-hint-${height}.png`) });
  }
  await page.locator('.rail-notifications').click();
  await expect(page.locator('.notifications-drawer-panel')).toBeVisible();
  await checkHint();
  await page.screenshot({ path: info.outputPath('logo-hint-over-notifications.png') });
  await page.locator('.notifications-drawer-panel').getByRole('button', { name: 'Close', exact: true }).click();
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});
