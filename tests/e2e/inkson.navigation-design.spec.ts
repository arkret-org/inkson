import { expect, test } from '@playwright/test';
import { byClass, gotoAndDismissRecovery, registerStrandsBeforeEach, readLocalConfig } from './strandsHarness';

registerStrandsBeforeEach();

test('settings rows stay readable and the sidebar scrolls at the pane edge', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 560 });
  await gotoAndDismissRecovery(page, '/settings/notifications');
  const list = page.locator('.settings-nav-list');
  const sidebar = page.locator('.settings-sidebar-column');
  const heading = sidebar.locator('.workspace-list-heading');
  const row = list.getByRole('link').first();
  const listBox = (await list.boundingBox())!;
  const sidebarBox = (await sidebar.boundingBox())!;
  expect(Math.abs(sidebarBox.x + sidebarBox.width - listBox.x - listBox.width)).toBeLessThanOrEqual(1);
  expect((await row.boundingBox())!.height).toBeGreaterThanOrEqual(40);
  const headingBox = await heading.boundingBox();
  const last = list.getByRole('link').last();
  await last.focus();
  await expect(last).toBeInViewport();
  expect(await list.evaluate(el => el.scrollTop)).toBeGreaterThan(0);
  expect(await heading.boundingBox()).toEqual(headingBox);
});

test('Settings sections use the detail pane width and notification switches reflow', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.route('**/_arkret/self/consent/results', route => route.fulfill({ json: { consents: [] } }));
  await page.setViewportSize({ width: 1500, height: 900 });
  await gotoAndDismissRecovery(page, '/settings/privacy');
  const links = page.locator('.settings-nav-list a');
  const destinations = await links.evaluateAll(items => items.map(item => item.getAttribute('href')!));
  expect(destinations).toContain('/settings/blocklist');
  const column = page.locator('.settings-content-column');
  await page.getByRole('button', { name: 'Collapse list', exact: true }).click();
  await expect(column).toHaveCSS('padding', '12px 16px');
  await page.getByRole('button', { name: 'Expand list', exact: true }).click();
  // Pairing and MIMI have detail pages reachable outside the settings menu.
  for (const href of [...destinations, '/settings/devices/pair', '/settings/mimi']) {
    if (destinations.includes(href)) {
      await links.and(page.locator(`[href="${href}"]`)).click();
    } else {
      await gotoAndDismissRecovery(page, href);
    }
    await expect(page).toHaveURL(new RegExp(href + '$'));
    await expect(column).toBeVisible();
    await expect(column).toHaveCSS('padding', '12px 16px');
    const widths = await column.evaluate(el => {
      const css = getComputedStyle(el);
      const width = el.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight);
      return Array.from(el.children).filter(child => child.getBoundingClientRect().height > 0)
        .map(child => Math.abs(child.getBoundingClientRect().width - Math.min(width, 60 * parseFloat(getComputedStyle(document.documentElement).fontSize))));
    });
    expect(widths.length, href).toBeGreaterThan(0);
    for (const difference of widths) expect(difference, href).toBeLessThanOrEqual(1);
  }
  await page.locator('.settings-nav-list [href="/settings/notifications"]').click();
  const cards = page.locator('.settings-notification-kinds > .metric');
  await expect(cards).toHaveCount(4);
  for (const [width, columns] of [[1500, 2], [1100, 2], [980, 2], [900, 1], [390, 1], [320, 1]]) {
    await page.setViewportSize({ width, height: 780 });
    await expect(cards.first()).toBeVisible();
    await expect(column).toHaveCSS('padding', width <= 1000 ? '10px 12px' : '12px 16px');
    const boxes = await cards.evaluateAll(items => items.map(item => {
      const rect = item.getBoundingClientRect();
      return { x: rect.x, right: rect.right, y: rect.y, overflow: item.scrollWidth - item.clientWidth };
    }));
    expect(new Set(boxes.map(box => box.x)).size, String(width)).toBe(columns);
    expect(new Set(boxes.map(box => box.y)).size, String(width)).toBe(4 / columns);
    for (const box of boxes) {
      expect(box.right).toBeLessThanOrEqual(width);
      expect(box.overflow).toBeLessThanOrEqual(1);
    }
    await expect(cards.getByRole('switch')).toHaveCount(4);
    if (width === 1500 || width === 320) {
      await page.screenshot({ animations: 'disabled', path: test.info().outputPath(`notification-defaults-${width}.png`) });
    }
  }
});

test('one theme selector follows system appearance and translates in place on narrow screens', async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 720 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await gotoAndDismissRecovery(page, '/settings/theme');
  await expect(page.locator('.theme-switcher.sapid-segmented-control').getByRole('radio')).toHaveCount(3);
  await expect(page.locator('.settings-theme-choice, .text-direction')).toHaveCount(0);
  await page.getByRole('radiogroup', { name: 'Theme' }).getByText('Follow system', { exact: true }).click();
  await expect(page.locator('.theme-effective-description')).toContainText('Dark');
  await page.emulateMedia({ colorScheme: 'light' });
  await expect(page.locator('.theme-effective-description')).toContainText('Light');
  await byClass(page, 'settings-language-choice').filter({ hasText: '中文' }).click();
  await expect(page.getByRole('radio', { name: '跟随系统', exact: true })).toBeChecked();
  await expect(page.getByRole('radiogroup', { name: '主题' }).getByText('深色', { exact: true })).toBeVisible();
  await expect(page.locator('.theme-effective-description')).toContainText('浅色');
  await expect(page.locator('a.rail-link:not(.rail-brand):not(.rail-account):visible .rail-label:visible')).toHaveCount(4);
  const shortcuts = page.locator('.rail-shortcuts');
  const search = page.locator('.navigation-rail .command-palette-trigger');
  const notifications = page.locator('.rail-notifications');
  await expect(shortcuts).toBeHidden();
  await expect(search).toBeHidden();
  await expect(notifications).toHaveCount(0);
  await expect(page.locator('.topbar .theme-switcher, .theme-toggle-button')).toHaveCount(0);
  await expect(page.locator('.topbar-context-title')).toBeVisible();
  await expect.poll(async () => (await page.locator('.topbar-context-title').boundingBox())?.width ?? 0).toBeGreaterThan(40);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath('theme-navigation-320-zh.png') });
  await byClass(page, 'rail-contacts').press('Control+/');
  await expect(page.locator('.shortcut-help-card')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('.shortcut-help-card')).toBeHidden();
  await page.setViewportSize({ width: 861, height: 720 });
  await expect(search).toBeVisible();
  await expect(shortcuts).toBeVisible();
  await page.setViewportSize({ width: 860, height: 720 });
  await expect(search).toBeHidden();
  await expect(shortcuts).toBeHidden();
  await expect(notifications).toHaveCount(0);
});

test('agent loading, failure and first-use states expose only the appropriate next action', async ({ page }, info) => {
  let release: () => void = () => {};
  const gate = new Promise<void>(resolve => { release = resolve; });
  let fails = true;
  await page.route('**/_arkret/self/agents', async route => {
    await gate;
    return fails ? route.fulfill({ status: 503, contentType: 'application/problem+json', body: JSON.stringify({ type: 'https://arkret.org/problems/service_unavailable', title: 'Service unavailable', status: 503, detail: 'Try again.' }) }) : route.fulfill({ json: { agents: [], has_more: false } });
  });
  await gotoAndDismissRecovery(page, '/agents');
  await expect(page.locator('.agent-list-state')).toContainText('Loading');
  await expect(byClass(page, 'agent-empty-create')).toHaveCount(0);
  release();
  await expect(byClass(page, 'agent-empty-retry')).toBeVisible();
  await expect(byClass(page, 'agent-empty-create')).toHaveCount(0);
  fails = false;
  await byClass(page, 'agent-empty-retry').click();
  await expect(byClass(page, 'agent-empty-create')).toBeVisible();
  await expect(byClass(page, 'agent-empty-retry')).toHaveCount(0);
  await expect(page.locator('.agent-list-state')).toHaveCount(1);
  await expect(page.locator('.agent-admin-detail-content .agent-list-state')).toBeVisible();
  await page.screenshot({ path: info.outputPath('agents-first-use.png') });
  await page.setViewportSize({ width: 320, height: 720 });
  await expect(page.locator('.agent-admin-list-pane .agent-list-state')).toBeVisible();
  await expect(page.locator('.agent-list-state')).toHaveCount(1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath('agents-first-use-320.png') });
  await byClass(page, 'agent-empty-create').click();
  await expect(byClass(page, 'agent-admin-detail-pane')).toBeVisible();
  const slug = byClass(page, 'agent-admin-provision-agent-slug').getByRole('textbox');
  await slug.fill('invalid/name');
  await expect(byClass(page, 'agent-admin-provision-button')).toBeDisabled();
  await expect(page.locator('.agent-admin-field-hint')).toBeVisible();
  await slug.fill('draft-agent');
  await expect(page.locator('.agent-admin-field-hint')).toHaveCount(0);
  await page.getByRole('button', { name: 'Back to list', exact: true }).click();
  await byClass(page, 'agent-admin-create-open-button').click();
  await expect(slug).toHaveValue('draft-agent');
});

test('an empty agent filter can be cleared without creating or changing an agent', async ({ page }, info) => {
  let writes = 0;
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/_arkret/self/agents') && request.method() !== 'GET') writes++; });
  await gotoAndDismissRecovery(page, '/agents');
  await expect(page.locator('.agent-admin-list-rows')).not.toBeEmpty();
  await page.getByRole('button', { name: /Search agents/ }).click();
  await page.locator('.agent-admin-list-pane input.workspace-navigation-search-input').fill('no-agent-can-have-this-name');
  await expect(byClass(page, 'agent-empty-clear')).toBeVisible();
  await expect(page.locator('.agent-admin-detail')).toHaveCount(0);
  await expect(page.locator('.agent-list-state')).toHaveCount(1);
  await page.screenshot({ path: info.outputPath('agents-filtered.png') });
  await byClass(page, 'agent-empty-clear').click();
  await expect(page.locator('.agent-admin-list-pane input.workspace-navigation-search-input')).toHaveValue('');
  await expect(page.locator('.agent-admin-list-rows')).not.toBeEmpty();
  await expect(page.locator('.agent-admin-detail')).toBeVisible();
  const filters = byClass(page, 'agent-admin-filter-bar');
  const all = filters.getByRole('radio', { name: 'All', exact: true });
  const paused = filters.getByRole('radio', { name: 'Paused', exact: true });
  await all.focus();
  await page.keyboard.press('ArrowRight');
  await expect(filters.getByRole('radio', { name: 'Active', exact: true })).toBeChecked();
  await page.keyboard.press('ArrowRight');
  await expect(paused).toBeChecked();
  await expect(paused).toBeFocused();
  await expect(page).toHaveURL(/\/agents\?filter=paused$/);
  expect(writes).toBe(0);
});

test('contacts distinguish loading, failure, first use and filtered results in the list pane', async ({ page }, info) => {
  let release: () => void = () => {};
  const gate = new Promise<void>(resolve => { release = resolve; });
  let fail = true;
  await page.route(/\/_arkret\/self\/contacts(?:\?.*)?$/, async route => {
    await gate;
    return fail ? route.fulfill({ status: 503, contentType: 'application/problem+json', body: JSON.stringify({ type: 'https://arkret.org/problems/service_unavailable', title: 'Service unavailable', status: 503, detail: 'Try again.' }) }) : route.fulfill({ json: { contacts: [], has_more: false } });
  });
  await page.route('**/_arkret/self/agents', route => route.fulfill({ json: { agents: [], has_more: false } }));
  await gotoAndDismissRecovery(page, '/contacts');
  const list = page.locator('.contacts-list-pane');
  await expect(list.locator('.contacts-loading')).toBeVisible();
  release();
  await expect(list.locator('.contacts-retry-button')).toBeVisible();
  fail = false;
  await list.locator('.contacts-retry-button').click();
  await expect(page.locator('.contacts-detail-add-button')).toBeVisible();
  await page.screenshot({ path: info.outputPath('contacts-first-use.png') });
  await page.setViewportSize({ width: 390, height: 780 });
  await list.locator('.contacts-empty-add-button').click();
  await expect(page.locator('.add-contact-modal')).toBeVisible();
});

test('shortcut help and command search close from their top row', async ({ page }) => {
  await gotoAndDismissRecovery(page, '/settings/notifications');
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 720 });
    if (width === 320) await page.keyboard.press('Control+/');
    else await page.locator('.rail-shortcuts').click();
    const help = page.locator('.shortcut-help-card');
    const dismiss = help.getByRole('button', { name: 'Close', exact: true });
    await expect(dismiss.locator('.ui-icon')).toBeVisible();
    await expect(help).not.toContainText('shortcuts.dismiss');
    await dismiss.click();
    await expect(help).toBeHidden();

    if (width === 320) await page.keyboard.press('Control+k');
    else await page.locator('.command-palette-trigger').click();
    const palette = page.getByRole('dialog', { name: 'Command palette' });
    const input = palette.getByRole('combobox');
    await expect(input).toBeFocused();
    await input.fill('Contacts');
    const close = palette.getByRole('button', { name: 'Close commands' });
    const box = (await close.boundingBox())!;
    const search = (await input.boundingBox())!;
    expect(box.x).toBeGreaterThan(search.x + search.width);
    expect(box.y + box.height / 2).toBeCloseTo(search.y + search.height / 2, 0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
    await close.screenshot({ path: test.info().outputPath(`command-close-${width}.png`) });
    await close.click();
    await expect(palette).toBeHidden();
    await page.keyboard.press('Control+k');
    await expect(input).toHaveValue('');
    await page.keyboard.press('Escape');
    await expect(palette).toBeHidden();
  }
});

test('global search focuses on its shortcut and leaves focus alone on reload', async ({ page }) => {
  await gotoAndDismissRecovery(page, '/settings/notifications');
  await page.keyboard.press('Control+/');
  const dismiss = page.locator('.shortcut-help-card button').last();
  await dismiss.focus();
  await dismiss.press('Control+f');
  await expect(page).toHaveURL(/settings\/notifications$/);
  await expect(dismiss).toBeFocused();
  await dismiss.press('Escape');
  await expect(dismiss).toBeHidden();
  await page.keyboard.press('Control+f');
  const input = page.locator('.global-search-input');
  await expect(input).toBeFocused();
  await page.reload();
  await expect(input).toBeVisible();
  await expect(input).not.toBeFocused();
  await page.keyboard.press('Control+f');
  await expect(input).toBeFocused();
});

test('navigation search keeps disclosure focus and paints the focused field inward', async ({ page }) => {
  for (const route of ['/realms/manage', '/settings']) {
    await gotoAndDismissRecovery(page, route);
    const disclosure = page.locator('.workspace-search-disclosure');
    const trigger = disclosure.getByRole('button');
    const input = disclosure.getByRole('textbox');
    await expect(trigger).toHaveAttribute('aria-expanded', 'false');
    await trigger.click();
    await expect(input).toBeVisible();
    await expect(trigger).toBeFocused();
    await expect(input).toHaveCSS('box-shadow', 'none');
    const bounds = await input.boundingBox();

    await input.click();
    await expect(input).toBeFocused();
    await expect(input).toHaveCSS('outline-style', 'none');
    await expect(input).toHaveCSS('box-shadow', /inset/);
    expect(await input.boundingBox()).toEqual(bounds);
    await input.fill('sample');
    await page.keyboard.press('Escape');
    await expect(input).toHaveCount(0);
    await expect(trigger).toBeFocused();
    await expect(trigger).toHaveCSS('outline-style', 'solid');

    await page.keyboard.press('Enter');
    await expect(input).toBeVisible();
    await expect(trigger).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(input).toBeFocused();
    await expect(input).toHaveValue('');
    await expect(input).toHaveCSS('outline-style', 'none');
    await expect(input).toHaveCSS('box-shadow', /inset/);
    await page.emulateMedia({ forcedColors: 'active' });
    await expect(input).toHaveCSS('outline-style', 'solid');
    await expect(input).toHaveCSS('outline-offset', '-2px');
    await page.emulateMedia({ forcedColors: 'none' });
  }
});

test('contact search has an actionable no-results state', async ({ page }, info) => {
  await gotoAndDismissRecovery(page, '/contacts');
  const search = page.locator('.contacts-list-pane input.workspace-navigation-search-input');
  await expect(page.locator('.contact-list-item').first()).toBeVisible();
  await page.getByRole('button', { name: /Search contacts/ }).click();
  await search.fill('no-contact-can-have-this-name');
  await expect(page.locator('.contacts-clear-filter')).toBeVisible();
  await page.screenshot({ path: info.outputPath('contacts-filtered.png') });
  await page.locator('.contacts-clear-filter').click();
  await expect(search).toHaveValue('');
  await expect(page.locator('.contact-list-item').first()).toBeVisible();
});

test('completed identity setup survives reload and explains the separate recovery materials', async ({ page }, info) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await gotoAndDismissRecovery(page, '/onboarding');
  const panel = page.locator('.onboarding-panel');
  await expect(panel).toContainText("You're all set");
  const before = (await readLocalConfig(page)).active_account.authority;
  const guide = page.locator('.onboarding-material-guide');
  const help = panel.locator('.onboarding-help').getByRole('button', { name: 'What each recovery method restores', exact: true });
  await expect(guide).toBeHidden();
  await expect(help).toHaveText('');
  await expect(help.locator('.ui-icon')).toHaveCount(1);
  await expect(help).toHaveCSS('width', '28px');
  await expect(help).toHaveCSS('height', '28px');
  const card = panel.locator('.onboarding-card');
  const cardBox = (await card.boundingBox())!;
  const continueBox = (await card.getByRole('button', { name: 'Continue', exact: true }).boundingBox())!;
  expect(Math.abs(continueBox.x + continueBox.width / 2 - cardBox.x - cardBox.width / 2)).toBeLessThanOrEqual(1);
  const helpBox = (await help.boundingBox())!;
  expect(helpBox.x).toBeGreaterThan(cardBox.x + cardBox.width / 2);
  expect(helpBox.y).toBeLessThan(cardBox.y + 40);
  await page.screenshot({ path: info.outputPath('onboarding-complete.png') });
  await help.click();
  await expect(guide).toContainText('Password or Passkey');
  await expect(guide).toContainText('current policy and eligibility checks');
  await expect(guide).toContainText('does not automatically supply historical keys or new access');
  expect((await guide.boundingBox())!.width).toBeLessThanOrEqual(360);
  const closeHelp = guide.getByRole('button', { name: 'Close', exact: true });
  await expect(closeHelp.locator('svg')).toBeVisible();
  await expect(closeHelp).toHaveCSS('width', '24px');
  await expect(closeHelp).toHaveCSS('height', '24px');
  await page.screenshot({ path: info.outputPath('onboarding-recovery-materials.png') });
  await page.keyboard.press('Escape');
  await expect(guide).toBeHidden();
  await expect(help).toBeFocused();
  await help.click();
  await expect(guide).toContainText('Password or Passkey');
  await guide.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(guide).toBeHidden();
  await page.setViewportSize({ width: 390, height: 850 });
  await help.click();
  await expect(guide).toBeVisible();
  const guideBox = (await guide.boundingBox())!;
  expect(guideBox.x).toBeGreaterThanOrEqual(0);
  expect(guideBox.x + guideBox.width).toBeLessThanOrEqual(390);
  await page.screenshot({ path: info.outputPath('onboarding-recovery-mobile.png') });
  await page.getByRole('heading', { name: "You're all set", exact: true }).click();
  await expect(guide).toBeHidden();
  await page.reload();
  await expect(panel).toContainText("You're all set");
  expect((await readLocalConfig(page)).active_account.authority).toEqual(before);
  await expect(guide).toBeHidden();
});
