import { expect, test } from '@playwright/test';
import { byClass, gotoAndDismissRecovery, openKanban, registerStrandsBeforeEach, selectRealmChat, submittedEvent } from './strandsHarness';

test.describe('Realm content navigation', () => {
  registerStrandsBeforeEach();

  test('Boards and Chats use one shallow indentation and retain authored titles', async ({ page }, info) => {
    await openKanban(page);
    const group = page.locator('.sidebar-realm-group').filter({ has: page.getByText('Arkret Demo Realm', { exact: true }) });
    const name = group.locator('.realm-sidebar-name');
    for (const width of [1440, 900]) {
      await page.setViewportSize({ width, height: 850 });
      const boards = group.locator('.sidebar-board-link .sidebar-realm-content-name');
      const chats = group.locator('.sidebar-chat-link .sidebar-realm-content-name');
      await expect(boards.first()).toBeVisible();
      await expect(chats.first()).toBeVisible();
      await expect.poll(async () => {
        const [realmBox, boardBox, chatBox] = await Promise.all([
          name.boundingBox(), boards.first().boundingBox(), chats.first().boundingBox(),
        ]);
        return !!realmBox && !!boardBox && !!chatBox && boardBox.x === chatBox.x
          && boardBox.x - realmBox.x >= 12 && boardBox.x - realmBox.x <= 28;
      }).toBe(true);
    }
    await selectRealmChat(page, 'Team discussion');
    await expect(page.locator('.discussion-title')).toHaveText('Team discussion');
    await expect(page.locator('.realm-header').getByRole('button', { name: 'Switch board or chat', exact: true })).toHaveText('Team discussion');
    const notifications = byClass(page, 'watch-level-toggle');
    await expect(notifications).not.toContainText('Notifications');
    await expect(notifications).toHaveAccessibleName(/^Notifications:/);
    await notifications.click();
    await expect(byClass(page, 'watch-level-menu')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(byClass(page, 'watch-level-menu')).toBeHidden();
    await page.screenshot({ path: info.outputPath('content-alignment.png') });
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});

test.describe('Metadata-free default discussion', () => {
  registerStrandsBeforeEach({ includeDemoRealms: false, seedDefaultActiveAgent: false, preseedRecoveryMaterial: true });

  test('new Realm bootstraps one discussion with readable localized names and no plaintext metadata', async ({ page }, info) => {
    test.setTimeout(300_000);
    const creates = new Map<string, any>();
    page.on('request', request => {
      if (request.method() !== 'POST' || new URL(request.url()).pathname !== '/_arkret/self/events') return;
      const event = submittedEvent(request.postDataJSON());
      if (event?.kind === 'ak.strand.create') creates.set(event.event_id, event);
    });
    await gotoAndDismissRecovery(page, '/setup/realms');
    await page.locator('.realm-title-input input').fill('Fresh Realm discussion');
    await byClass(page, 'new-realm-next-button').click();
    await byClass(page, 'realm-mls-activation-input').click();
    await page.getByRole('option', { name: 'Not now', exact: true }).click();
    await byClass(page, 'new-realm-next-button').click();
    await byClass(page, 'create-realm-button').click();
    const done = byClass(page, 'realm-setup-done');
    await expect(done).toBeVisible();
    await done.getByRole('link', { name: 'Open Realm', exact: true }).click();
    const group = page.locator('.sidebar-realm-group').filter({ has: page.getByText('Fresh Realm discussion', { exact: true }) });
    const chat = group.locator('.sidebar-chat-link');
    await expect(chat).toHaveCount(1);
    await expect(chat).toHaveText('Discussion');
    await chat.click();
    await expect(page.locator('.discussion-title')).toHaveText('Discussion');
    await expect(page.locator('.realm-header').getByRole('button', { name: 'Switch board or chat', exact: true })).toHaveText('Discussion');
    await page.screenshot({ path: info.outputPath('default-discussion-en.png') });
    expect(creates.size).toBe(1);
    const created = [...creates.values()][0];
    expect(typeof created.event_id).toBe('string');
    expect(created.payload.object.metadata).toBeUndefined();
    await gotoAndDismissRecovery(page, `/realms/${created.payload.object.realm_id}/settings/chats`);
    await byClass(page, 'navigation-order-default').click();
    await expect(page.locator('.realm-chat-management .realm-order-name')).toHaveText('Discussion');

    await page.locator('.rail-settings').click();
    await page.locator('.settings-nav-list a[href="/settings/theme"]').click();
    await byClass(page, 'settings-language-choice').filter({ hasText: '中文' }).click();
    await page.locator('.rail-realms').click();
    await expect(chat).toHaveText('讨论');
    await chat.click();
    await expect(page.locator('.discussion-title')).toHaveText('讨论');
    await expect(page.locator('.realm-header').getByRole('button', { name: '切换看板或聊天', exact: true })).toHaveText('讨论');
    await page.screenshot({ path: info.outputPath('default-discussion-zh.png') });
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});
