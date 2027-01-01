import { expect, test, type Page } from '@playwright/test';
import { byClass, gotoAndDismissRecovery, openKanban, openSettings, registerStrandsBeforeEach, selectRealmChat, submittedEvent } from './strandsHarness';

test.describe('Realm content navigation', () => {
  registerStrandsBeforeEach();

  test('Content menus open the selected board archive and chat settings', async ({ page }, info) => {
    await page.setViewportSize({ width: 1440, height: 850 });
    await openKanban(page);
    const group = page.locator('.sidebar-realm-group').filter({ has: page.getByText('Arkret Demo Realm', { exact: true }) });
    const board = group.locator('.sidebar-content-row').filter({ has: page.locator('.sidebar-board-link') }).first();
    await expect(group.locator('.sidebar-board-link')).toHaveCount(2);
    const originalOrder = await group.locator('.sidebar-board-link').allTextContents();
    await board.hover();
    await board.getByRole('button').click();
    await page.getByRole('menuitem', { name: 'Move down in my list', exact: true }).click();
    await expect(group.locator('.sidebar-board-link').nth(1)).toHaveText(originalOrder[0]);
    await board.hover();
    const trigger = board.getByRole('button', { name: /^Actions for / });
    await expect(trigger).toHaveCSS('opacity', '1');
    await trigger.focus();
    await page.keyboard.press('Enter');
    await page.getByRole('menuitem', { name: 'Archived items', exact: true }).click();
    const archive = page.getByRole('dialog', { name: 'Archived items', exact: true });
    await expect(archive).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(archive).toBeHidden();

    const chat = group.locator('.sidebar-content-row').filter({ has: page.getByRole('link', { name: 'Team discussion', exact: true }) });
    await chat.hover();
    await chat.getByRole('button').click();
    await page.getByRole('menuitem', { name: 'Settings', exact: true }).click();
    const settings = page.locator('.discussion-settings-panel');
    await expect(page.locator('.discussion-title')).toHaveText('Team discussion');
    await expect(settings.getByRole('switch', { name: 'Send read receipts', exact: true })).toBeInViewport();
    await page.screenshot({ path: info.outputPath('realm-content-settings-desktop.png') });
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.screenshot({ path: info.outputPath('realm-content-settings-dark.png') });
    await settings.getByRole('button', { name: 'Close', exact: true }).click();
    await expect(settings).toBeHidden();
    await page.setViewportSize({ width: 390, height: 800 });
    await page.getByRole('button', { name: 'Back to list', exact: true }).click();
    const mobileActions = chat.getByRole('button');
    await expect(mobileActions).toHaveCSS('opacity', '1');
    await expect(mobileActions).toHaveCSS('height', '44px');
    await mobileActions.click();
    await page.getByRole('menuitem', { name: 'Settings', exact: true }).click();
    await expect(settings.getByRole('button', { name: 'Close', exact: true })).toBeInViewport({ ratio: 1 });
    await expect(settings.getByRole('switch', { name: 'Send read receipts', exact: true })).toBeInViewport({ ratio: 1 });
    await page.screenshot({ path: info.outputPath('realm-content-settings-mobile.png') });
    expect(await page.pageErrors()).toEqual([]);
  });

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

test.describe('Empty Realm', () => {
  registerStrandsBeforeEach({ includeDemoRealms: false, seedDefaultActiveAgent: false });

  async function createEmptyRealm(page: Page) {
    const events: Record<string, any>[] = [];
    page.on('request', request => {
      if (request.method() !== 'POST' || new URL(request.url()).pathname !== '/_arkret/self/events') return;
      const body = request.postDataJSON();
      for (const item of body.events ?? [body]) events.push(submittedEvent(item));
    });
    await gotoAndDismissRecovery(page, '/setup/realms');
    await page.locator('.realm-title-input input').fill('Fresh Realm');
    await byClass(page, 'new-realm-next-button').click();
    await byClass(page, 'realm-mls-activation-input').click();
    await page.getByRole('option', { name: 'Not now', exact: true }).click();
    await byClass(page, 'new-realm-next-button').click();
    await byClass(page, 'create-realm-button').click();
    const done = byClass(page, 'realm-setup-done');
    await expect(done).toBeVisible();
    await done.getByRole('link', { name: 'Open Realm', exact: true }).click();
    const guide = page.locator('.realm-start');
    await expect(guide).toBeVisible();
    await expect(page.locator('.realm-content-switcher, .kanban-panel, .sidebar-chat-link, .sidebar-board-link')).toHaveCount(0);
    await expect(guide.locator('.realm-start-label')).toHaveText(['Create a chat', 'Create a board', 'Invite members']);
    const settings = events.find(event => event.kind === 'ak.realm.settings.update');
    expect(settings?.payload.settings.default_strand_id).toBeNull();
    expect(events.filter(event => ['ak.strand.create', 'ak.space.create'].includes(event.kind))).toHaveLength(0);
    return { guide, events, path: new URL(page.url()).pathname };
  }

  test('the guide opens invitations and follows the active language on mobile', async ({ page }, info) => {
    const { guide } = await createEmptyRealm(page);
    await page.screenshot({ path: info.outputPath('realm-guide.png') });
    await guide.getByRole('button', { name: 'Invite members', exact: true }).click();
    await expect(page.locator('.invite-target-input')).toBeVisible();
    await page.locator('.invite-modal-close').click();
    await expect(guide).toBeVisible();
    await openSettings(page);
    await page.locator('.settings-nav-list a[href="/settings/theme"]').click();
    await byClass(page, 'settings-language-choice').filter({ hasText: '中文' }).click();
    await expect(page.locator('html')).toHaveAttribute('lang', 'zh');
    await page.goBack();
    await page.goBack();
    await expect(guide).toBeVisible();
    await page.setViewportSize({ width: 390, height: 810 });
    await expect(guide.locator('.realm-start-label')).toHaveText(['创建聊天', '创建看板', '邀请成员']);
    await expect(guide.locator('.realm-start-invite')).toBeInViewport();
    await expect(page.locator('.realm-content-switcher')).toHaveCount(0);
    await page.screenshot({ path: info.outputPath('realm-guide-mobile-zh.png') });
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });

  for (const kind of ['chat', 'board'] as const) {
    test(`creating the first ${kind} replaces the guide and enables the switcher`, async ({ page }) => {
      const { guide, events, path } = await createEmptyRealm(page);
      const board = kind === 'board';
      await guide.getByRole('button', { name: `Create a ${kind}`, exact: true }).click();
      const dialog = page.getByRole('dialog', { name: board ? 'New Board' : 'New Chat', exact: true });
      await expect(dialog).toBeVisible();
      const title = board ? 'Design board' : 'Planning';
      await dialog.getByRole('textbox', { name: board ? 'Board title' : 'Title', exact: true }).fill(title);
      await dialog.locator(board ? '.create-board-space-button' : '.create-channel-button').click();
      await expect(dialog).toBeHidden();
      const switcher = page.getByRole('button', { name: 'Switch board or chat', exact: true });
      await expect(switcher).toBeVisible();
      await expect(page.locator(`.sidebar-${kind}-link`)).toHaveText(title);
      expect(events.some(event => event.kind === (board ? 'ak.strand.create' : 'ak.space.create'))).toBe(false);
      await gotoAndDismissRecovery(page, path);
      await expect(board ? page.locator('.kanban-panel') : page.locator('.realm-home-chat')).toBeVisible();
      await expect(guide).toHaveCount(0);
      await expect(switcher).toBeVisible();
      expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
    });
  }
});
