import { expect, test, type Page, type Locator } from '@playwright/test';
import { openKanban, registerStrandsBeforeEach, selectRealmChat, svgDrawingMarkup } from './strandsHarness';

async function checkPlacement(page: Page, row: Locator, state: 'encrypted' | 'plaintext', label: string) {
  const side = row.locator('.realm-encryption-indicator');
  const header = page.locator('.realm-header:visible');
  const top = header.locator('.realm-encryption-indicator');
  await expect(side).toHaveClass(new RegExp(`security-state-badge--${state}`));
  await expect(top).toHaveClass(new RegExp(`security-state-badge--${state}`));
  await expect(top.locator('.security-state-badge-label')).toHaveText(label);
  for (const [name, marker] of [[row.locator('.realm-sidebar-name'), side], [header.locator('.topbar-context-title'), top]] as const) {
    const nameBox = (await name.boundingBox())!;
    const iconBox = (await marker.boundingBox())!;
    expect(iconBox.x).toBeGreaterThanOrEqual(nameBox.x + nameBox.width);
    expect(Math.abs(iconBox.y + iconBox.height / 2 - nameBox.y - nameBox.height / 2)).toBeLessThanOrEqual(1);
    await expect(marker.locator('.ui-icon')).toHaveCSS('width', '16px');
    await expect(marker.locator('.ui-icon')).toHaveCSS('height', '16px');
  }
  expect(await svgDrawingMarkup(side.locator('.ui-icon'))).toBe(await svgDrawingMarkup(top.locator('.ui-icon')));
}

test.describe('Unencrypted and unverified Realms', () => {
  registerStrandsBeforeEach();

  test('Realm security icons share one vocabulary and follow the name on wide and narrow screens', async ({ page }, info) => {
    await openKanban(page);
    const row = page.locator('.realm-tree-item').filter({ hasText: 'Arkret Demo Realm' });
    await checkPlacement(page, row, 'plaintext', 'Unencrypted');
    const unknownRow = page.locator('.realm-tree-item').filter({ hasText: 'Launch Realm' });
    const unknown = unknownRow.locator('.realm-encryption-indicator');
    await expect(unknown).toHaveClass(/security-state-badge--unknown/);
    expect(await svgDrawingMarkup(unknown.locator('.ui-icon'))).not.toBe(
      await svgDrawingMarkup(row.locator('.realm-encryption-indicator .ui-icon')));
    const nameBox = (await unknownRow.locator('.realm-sidebar-name').boundingBox())!;
    expect((await unknown.boundingBox())!.x).toBeGreaterThanOrEqual(nameBox.x + nameBox.width);
    await unknown.hover();
    await expect(page.getByRole('tooltip').filter({ hasText: /not been verified/i })).toBeVisible();
    await page.screenshot({ path: info.outputPath('unencrypted-and-unknown.png') });
    await page.mouse.move(700, 600);
    await selectRealmChat(page, 'Legal review for public beta');
    await checkPlacement(page, row, 'plaintext', 'Unencrypted');
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.screenshot({ path: info.outputPath('realm-security-dark.png') });
    await page.setViewportSize({ width: 390, height: 850 });
    const header = page.locator('.realm-header:visible');
    const badge = header.locator('.realm-encryption-indicator');
    const titleBox = (await header.locator('.topbar-context-title').boundingBox())!;
    const badgeBox = (await badge.boundingBox())!;
    expect(titleBox.width).toBeGreaterThanOrEqual(64);
    await expect(badge.locator('.security-state-badge-label')).toBeHidden();
    await expect(badge).toHaveAccessibleName('Unencrypted Realm');
    expect(badgeBox.x).toBeGreaterThanOrEqual(titleBox.x + titleBox.width);
    expect(badgeBox.x + badgeBox.width).toBeLessThanOrEqual(390);
    await page.screenshot({ path: info.outputPath('realm-security-mobile.png') });
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});

test.describe('Verified encrypted Realm', () => {
  registerStrandsBeforeEach({ encryptedDemoRealm: true });

  test('Encrypted Realm uses the same shield in the sidebar, header and Chat', async ({ page }, info) => {
    await openKanban(page);
    const row = page.locator('.realm-tree-item').filter({ hasText: 'Arkret Demo Realm' });
    await checkPlacement(page, row, 'encrypted', 'Encrypted');
    await row.locator('.realm-encryption-indicator').hover();
    await expect(page.getByRole('tooltip').filter({ hasText: 'Encrypted Realm' })).toBeVisible();
    await page.screenshot({ path: info.outputPath('encrypted-realm.png') });
    await page.mouse.move(700, 600);
    await selectRealmChat(page, 'Legal review for public beta');
    await checkPlacement(page, row, 'encrypted', 'Encrypted');
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});
