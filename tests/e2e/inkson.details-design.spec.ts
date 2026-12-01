import { selectRealmChat } from "./strandsHarness";
import { expect, test, type Locator, type Route } from '@playwright/test';
import { BOB_ACCOUNT_ID } from "./mockArkretApi";
import { inputByClass } from './uiControl';
import { byClass, openKanban, refreshServer, strandWatchTargets, submittedEvent, gotoAndDismissRecovery, dismissBlockingRecoveryModal, dismissHistoryRecoveryModal, registerStrandsBeforeEach } from './strandsHarness';
registerStrandsBeforeEach({ personalAgentPairingExpiresAt: '2000-01-01T00:00:00.000Z' });

test('card editor themes formatting, selection and empty previews', async ({ page }, info) => {
  await openKanban(page);
  await byClass(page, 'kanban-card').first().click();
  const detail = byClass(page, 'card-detail-modal');
  await byClass(detail, 'card-detail-tab-description').click();
  await byClass(detail, 'card-detail-edit-description-button').click();
  const editor = detail.getByRole('textbox', { name: 'Description', exact: true });
  const area = detail.locator('.card-rich-editor');
  const toolbar = area.getByRole('toolbar', { name: 'Markdown formatting' });
  await editor.fill('');
  await expect(area.locator('.card-rich-editor-preview')).toBeHidden();
  for (const [theme, width] of [['light', 1280], ['dark', 390]] as const) {
    await page.setViewportSize({ width, height: 850 });
    await page.emulateMedia({ colorScheme: theme });
    await expect(page.locator('.inkson-root')).toHaveClass(new RegExp('inkson-theme-' + theme));
    await expect(toolbar.getByRole('button').first()).toHaveCSS('border-top-width', '0px');
    await expect(toolbar.getByRole('button').first()).toHaveCSS('border-radius', '4px');
    await editor.fill('Selected text');
    await editor.press('Control+a');
    expect(await editor.evaluate(el => {
      const input = el as HTMLTextAreaElement;
      return input.value.slice(input.selectionStart, input.selectionEnd);
    })).toBe('Selected text');
    expect(await editor.evaluate(el => getComputedStyle(el, '::selection').backgroundColor)).toEqual(
      theme === 'dark' ? 'rgb(51, 89, 117)' : 'rgb(200, 219, 238)');
    await expect(area.locator('.card-rich-editor-preview')).toBeVisible();
    expect(await area.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    await area.screenshot({ path: info.outputPath(`card-editor-${theme}.png`) });
    await area.getByRole('button', { name: 'Source', exact: true }).click();
    await expect(area.locator('textarea')).toHaveValue('Selected text');
    await area.getByRole('button', { name: 'Live preview', exact: true }).click();
  }
});

test('Realm discussion has no inner list and New Chat opens from the Realm sidebar', async ({ page }, info) => {
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split('/')[2];
  await gotoAndDismissRecovery(page, `/chat/${realm}`);
  await selectRealmChat(page, 'Team discussion');
  const chat = page.locator('.discussion-shell:not(.embedded)');
  for (const width of [1380, 1000, 390]) {
    await page.setViewportSize({ width, height: 880 });
    await selectRealmChat(page, 'Team discussion');
    await expect(chat.locator('.discussion-composer')).toBeVisible();
    if (width === 1380) {
      await expect(chat.locator('.discussion-status-slot')).toBeHidden();
      const body = (await page.locator('.realm-body').filter({ has: chat }).boundingBox())!;
      const composer = (await chat.locator('.discussion-composer').boundingBox())!;
      const bottomInset = body.y + body.height - composer.y - composer.height;
      expect(Math.round(bottomInset)).toBe(12);
      expect(Math.round(composer.x - body.x)).toBe(16);
    }
    await expect(chat.locator('.discussion-sidebar-panel, .discussion-left-rail, .discussion-filter, .channel-list')).toHaveCount(0);
    await expect(chat).not.toHaveClass(/left-collapsed/);
    const inset = await chat.locator('.discussion-main-panel').evaluate(element =>
      element.getBoundingClientRect().left - element.closest('.discussion-shell')!.getBoundingClientRect().left);
    expect(inset).toBeLessThanOrEqual(13);
    expect(await chat.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    await expect(chat.locator('.discussion-users-toggle')).toHaveCount(0);
    await page.locator('.realm-header:visible .realm-members-toggle').click();
    await expect(page.locator('.realm-members-drawer:visible')).toBeVisible();
    await chat.screenshot({ path: info.outputPath(`chat-without-inner-list-${width}.png`) });
    await page.locator('.realm-members-drawer:visible').getByRole('button', { name: 'Close', exact: true }).click();
    await expect(chat.locator('.discussion-details-panel')).toHaveCount(0);
    const row = page.locator('.shell.app').last().locator('.sidebar-row').filter({ hasText: 'Arkret Demo Realm' }).first();
    if (!await row.isVisible()) await page.locator('.realm-header:visible .workspace-navigation-button').click();
    await row.hover();
    await row.getByRole('button', { name: 'Realm actions', exact: true }).click();
    await page.locator('.realm-row-actions-panel:visible').getByRole('button', { name: 'New Chat', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: 'New Chat' });
    await expect(dialog).toBeVisible();
    const title = dialog.getByRole('textbox', { name: 'Title' });
    const summary = dialog.getByRole('textbox', { name: 'Summary' });
    const titleBox = (await title.boundingBox())!;
    const summaryBox = (await summary.boundingBox())!;
    expect(summaryBox.y).toBeGreaterThan(titleBox.y + titleBox.height);
    expect(Math.abs(titleBox.width - summaryBox.width)).toBeLessThan(2);
    expect(summaryBox.x + summaryBox.width).toBeLessThanOrEqual(width);
    await expect(dialog.getByRole('button', { name: 'Create', exact: true })).toBeDisabled();
    await title.fill('Design discussion');
    await expect(dialog.getByRole('button', { name: 'Create', exact: true })).toBeEnabled();
    await dialog.screenshot({ path: info.outputPath(`new-chat-${width}.png`) });
    await title.fill('');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
  }
});

async function expectComposerLayout(composer: Locator) {
  const input = composer.locator('textarea');
  const send = composer.locator('.send-chat-button');
  const attachment = composer.locator('.attachment-menu-button');
  await expect(send).toBeVisible();
  await expect(attachment).toBeVisible();
  const field = (await input.boundingBox())!;
  const action = (await send.boundingBox())!;
  const actions = (await composer.locator('.composer-send-actions').boundingBox())!;
  const tool = (await attachment.boundingBox())!;
  expect(action.y - (field.y + field.height), 'gap between input and Send').toBeGreaterThanOrEqual(6);
  expect(tool.y - (field.y + field.height), 'gap between input and attachment button').toBeGreaterThanOrEqual(6);
  expect(Math.abs(actions.x + actions.width - field.x - field.width), 'trailing edge of send actions').toBeLessThanOrEqual(1);
  if (action.y < tool.y + tool.height) {
    expect(tool.x + tool.width).toBeLessThanOrEqual(action.x);
    expect(Math.abs(action.y + action.height / 2 - tool.y - tool.height / 2)).toBeLessThanOrEqual(1);
  }
}

for (const width of [1280, 1029, 390]) {
  test(`card discussion composer controls clear the input at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 677 });
    await openKanban(page);
    await byClass(page, 'kanban-card').first().click();
    const detail = byClass(page, 'card-detail-modal');
    await byClass(detail, 'card-detail-tab-discussion').click();
    const composer = detail.locator('.discussion-composer');
    await expectComposerLayout(composer);
    const input = composer.locator('textarea');
    const hint = composer.locator('.chat-input-hint');
    await expect(hint).toBeVisible();
    const hintBox = (await hint.boundingBox())!;
    const field = (await input.boundingBox())!;
    expect(hintBox.y + hintBox.height).toBeLessThanOrEqual(field.y + field.height + 1);
    await input.fill('Draft to check toolbar positioning');
    const attachments = composer.locator('.attachment-menu-button');
    await attachments.click();
    await expect(composer.locator('.attachment-menu')).toBeVisible();
    await attachments.click();
    await expect(input).toHaveValue('Draft to check toolbar positioning');
    await expectComposerLayout(composer);
    await input.fill('');
    const send = composer.locator('.send-chat-button');
    await send.scrollIntoViewIfNeeded();
    const panel = (await detail.locator('.card-detail-discussion-panel').boundingBox())!;
    const button = (await send.boundingBox())!;
    expect(button.y + button.height).toBeLessThanOrEqual(panel.y + panel.height + 1);
    if (width === 390) {
      const label = detail.locator('.card-detail-title-meta .write-state-label');
      expect(await label.evaluate(el => {
        const range = document.createRange();
        range.selectNodeContents(el);
        return range.getClientRects().length;
      })).toBe(1);
    }
    await detail.screenshot({ path: info.outputPath(`discussion-${width}.png`) });
  });
}

test('empty card summary uses the lightweight action and opens its editor from the keyboard', async ({ page }, info) => {
  await openKanban(page);
  await byClass(page, 'add-card-button').first().click();
  await inputByClass(page, 'new-card-title-input').fill('Card without a summary');
  await byClass(page, 'save-card-button').click();
  await byClass(page, 'kanban-card').filter({ hasText: 'Card without a summary' }).click();
  const detail = byClass(page, 'card-detail-modal');
  const add = detail.getByRole('button', { name: 'Add summary', exact: true });
  await expect(add).toBeEnabled();
  await expect(add).toHaveCSS('appearance', 'none');
  await expect(add).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
  await expect(add).toHaveCSS('border-top-color', 'rgba(0, 0, 0, 0)');
  await add.hover();
  await expect(add).not.toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
  await add.focus();
  await page.keyboard.press('Tab');
  await page.keyboard.press('Shift+Tab');
  await expect(add).toBeFocused();
  await expect(add).toHaveCSS('outline-style', 'solid');
  await page.keyboard.press('Enter');
  await expect(inputByClass(detail, 'card-detail-summary-input')).toBeVisible();
  const status = byClass(detail, 'card-detail-edit-status');
  await expect(status).toBeHidden();
  await expect(detail.locator('.card-detail-title-input, .card-detail-edit-labels')).toHaveCount(0);
  const editor = detail.locator('.card-detail-summary-editor');
  const viewport = page.viewportSize()!;
  for (const width of [viewport.width, 390]) {
    await page.setViewportSize({ ...viewport, width });
    const bounds = (await editor.boundingBox())!;
    const tabs = (await detail.locator('.card-detail-tabs-section').boundingBox())!;
    expect(Math.abs(bounds.x - tabs.x)).toBeLessThanOrEqual(2);
    expect(Math.abs(bounds.x + bounds.width - tabs.x - tabs.width)).toBeLessThanOrEqual(2);
  }
  await page.setViewportSize(viewport);
  await inputByClass(detail, 'card-detail-summary-input').fill('Only the summary changed');
  await byClass(detail, 'card-detail-save-button').click();
  await expect(detail.locator('.card-detail-summary')).toHaveText('Only the summary changed');
  await byClass(detail, 'card-detail-tab-discussion').click();
  await expect(detail.locator('.discussion-composer')).toBeVisible();
  await detail.screenshot({ path: info.outputPath('empty-summary-and-discussion.png') });
});

for (const width of [1280, 390]) {
  test(`card details separate reading, scheduling and technical scope at ${width}px`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 720 });
    await openKanban(page);
    await byClass(page, 'kanban-card').first().click();
    const detail = byClass(page, 'card-detail-modal');
    await expect(detail).toBeVisible();
    if (width === 390) {
      const title = detail.locator('.card-detail-title-row h2');
      await expect(title).toBeVisible();
      expect((await title.boundingBox())!.width).toBeGreaterThan(200);
      expect(await title.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
    }
    for (const track of ['description', 'synthesis', 'discussion']) await expect(byClass(detail, `card-detail-tab-${track}`)).toBeVisible();
    const sidebar = detail.locator('.card-detail-sidebar');
    if (!await sidebar.isVisible()) await byClass(detail, 'card-detail-sidebar-toggle').click();
    await expect(sidebar).toContainText('People and time');
    await expect(sidebar).toContainText('Labels');
    const technical = sidebar.locator('.card-detail-access > .sapid-collapsible-trigger');
    await expect(technical).toHaveAttribute('aria-expanded', 'false');
    await technical.click();await expect(sidebar.locator('.card-detail-strand-identity')).toBeVisible();
    await technical.click();
    await expect(byClass(detail, 'card-detail-calendar-edit')).toHaveText(/Add schedule|Edit schedule/);
    await byClass(detail, 'card-detail-calendar-edit').click();
    await expect(byClass(page, 'card-detail-calendar-editor-dialog')).toBeVisible();
    await byClass(page, 'card-detail-cancel-edit-button').click();
    await byClass(detail, 'card-detail-tab-description').click();
    await expect(byClass(detail, 'card-detail-edit-description-button')).toHaveText(/Add description|Edit description/);
    await byClass(detail, 'card-detail-edit-description-button').click();
    const input = detail.getByRole('textbox', { name: 'Description', exact: true });
    await input.fill('Long draft that must remain independent of schedule and discussion\n'.repeat(60));
    await byClass(detail, 'card-detail-tab-synthesis').click();
    await byClass(detail, 'card-detail-tab-description').click();
    await expect(input).toContainText('Long draft that must remain independent of schedule and discussion');
    await byClass(detail, 'card-detail-cancel-edit-button').click();
    await page.screenshot({ path: info.outputPath(`card-detail-${width}.png`) });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}

test('agent permission overview distinguishes configured ceiling, runtime readiness and disclosed source', async ({ page }, info) => {
  await gotoAndDismissRecovery(page, '/agents');
  await byClass(page, 'agent-admin-row').filter({ hasText: 'assistant' }).click();
  const overview = page.locator('.agent-permission-overview');
  await expect(overview).toContainText('configured ceilings, not current effective access');
  await expect(overview).toContainText('Read ceiling');
  await expect(overview).toContainText('Write and proposal ceiling');
  await expect(overview).toContainText('does not disclose physical location');
  await expect(page.locator('.agent-admin-pairing-card')).toHaveCount(0);
  const exact = page.locator('.agent-admin-exact-permissions > .sapid-collapsible-trigger');
  await expect(exact).toHaveAttribute('aria-expanded', 'false');await exact.click();
  await expect(page.locator('.agent-admin-content-capability-list')).toBeVisible();
  const source = overview.locator('.permission-source > .sapid-collapsible-trigger');await source.click();
  const json = JSON.parse(await overview.locator('.permission-source-json').textContent() || '{}');
  expect(json.requested_scope.actions.length).toBeGreaterThan(0);
  expect(json).not.toHaveProperty('pairing_code');expect(json).not.toHaveProperty('pairing_request_id');
  await page.screenshot({ path: info.outputPath('agent-permission-overview.png'), fullPage: true });
  await source.click();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await overview.screenshot({ path: info.outputPath('agent-permission-overview-mobile.png') });
  await page.setViewportSize({ width: 1280, height: 720 });
  await byClass(page, 'agent-admin-row').filter({ hasText: 'summary' }).click();
  await expect(page.locator('.agent-permission-state')).toContainText('Pairing expired');
  await expect(page.locator('.agent-permission-expiry')).toContainText('No runtime key authorization');
});

test('group calls select participants in the conversation before dialing', async ({ page }) => {
  await refreshServer(page);
  const realm = strandWatchTargets(page).realmId;
  await gotoAndDismissRecovery(page, `/chat/${encodeURIComponent(realm)}`);
  const chat = page.url();
  const creates: Route[] = [];
  // Keep creation in flight so a late transport failure can be delivered after cancellation.
  await page.route('**/_arkret/self/events', async route => {
    if (route.request().method() === 'POST'
      && submittedEvent(route.request().postDataJSON()).kind === 'ak.call.create') {
      creates.push(route);
      return;
    }
    await route.fallback();
  });
  const picker = page.locator('.chat-call-picker');
  for (const mode of ['voice', 'video']) {
    await page.locator(`.chat-call-${mode}-button`).click();
    await expect(page).toHaveURL(chat);
    await expect(picker).toContainText(mode === 'voice' ? 'Voice call' : 'Video call');
    await expect(page.getByRole('dialog', { name: mode === 'voice' ? 'Voice call' : 'Video call' })).toBeVisible();
    expect((await picker.boundingBox())!.width).toBeLessThanOrEqual(400);
    const choice = picker.getByRole('checkbox').first();
    const start = picker.locator('.chat-call-start');
    await expect(start).toBeDisabled();
    await choice.check();
    await expect(start).toHaveText('Call 1 member');
    await expect(start).toBeEnabled();
    expect(creates).toHaveLength(0);
    if (mode === 'voice') {
      await picker.getByRole('button', { name: 'Cancel' }).click();
      await expect(picker).toHaveCount(0);
    } else {
      await start.click();
      await expect(page).toHaveURL(url => url.pathname === '/call'
        && url.searchParams.get('realm_id') === realm && url.searchParams.get('video') === '1');
      await expect(page.locator('.call-panel')).toBeVisible();
      await expect(page.locator('.call-dialer')).toHaveCount(0);
      await expect.poll(() => creates.length).toBe(1);
      await page.locator('.call-cancel-button').click();
      await creates[0].abort('connectionreset');
      await expect(page.locator('.call-ended-panel')).toBeVisible();
      await expect(page.locator('.call-back-to-chat')).toBeVisible();
    }
  }
  await page.reload();
  await expect(page.locator('.call-dialer')).toBeVisible();
  expect(creates).toHaveLength(1);
  await page.goto('/call?peer=ak%3Adid_core%3Aweb%3Abob.example');
  await expect(page.locator('.call-realm-input')).toHaveValue('');
  await expect(page.locator('.call-start-voice-button')).toBeDisabled();
});

test('direct chat voice and video actions enter the outgoing call without a dialer', async ({ page }) => {
  await refreshServer(page);
  const realm = 'ak:realm:AUEAoXMJeJWBETvkqm7gk4imduk7g-l8bim19OPFQDaO';
  const strand = 'ak:strand:Ae9PN2rTd0Dojs9yS8iLnfheJtjSEZ3mgDDyONpztHUd';
  for (const mode of ['voice', 'video']) {
    await gotoAndDismissRecovery(page, `/direct/${realm}/${strand}`);
    await page.locator(`.chat-call-${mode}-button`).click();
    await expect(page).toHaveURL(url => url.pathname === '/call'
      && url.searchParams.get('realm_id') === realm
      && JSON.parse(url.searchParams.get('peer') || 'null')?.account_id?.station_id === BOB_ACCOUNT_ID.station_id
      && JSON.parse(url.searchParams.get('peer') || 'null')?.account_id?.principal_id === BOB_ACCOUNT_ID.principal_id
      && url.searchParams.get('video') === (mode === 'video' ? '1' : '0'));
    await expect(page.locator('.call-panel')).toBeVisible();
    await expect(page.locator('.call-dialer, .chat-call-picker')).toHaveCount(0);
    await expect(page.locator('.call-outgoing-banner, .call-connecting-panel, .call-ended-panel')).toBeVisible();
  }
});

test('unresolved direct recipient stays in chat and can retry or dismiss', async ({ page }) => {
  await refreshServer(page);
  const realm = strandWatchTargets(page).realmId;
  const strand = 'ak:strand:Ae9PN2rTd0Dojs9yS8iLnfheJtjSEZ3mgDDyONpztHUd';
  await gotoAndDismissRecovery(page, `/direct/${realm}/${strand}`);
  const chat = page.url();
  await page.locator('.chat-call-voice-button').click();
  const picker = page.locator('.chat-call-picker');
  await expect(picker).toContainText('This contact’s call details are unavailable.');
  const response = page.waitForResponse(response => new URL(response.url()).pathname.endsWith('/contacts')
    && response.request().method() === 'GET');
  await picker.getByRole('button', { name: 'Retry' }).click();
  await response;
  await picker.getByRole('button', { name: 'Cancel' }).click();
  await expect(picker).toHaveCount(0);
  await expect(page).toHaveURL(chat);
});

test('discussion composer keeps the input and actions without protocol details', async ({ page }, info) => {
  await openKanban(page);const realm = decodeURIComponent(new URL(page.url()).pathname.split('/')[2]);
  await page.goto(`/chat/${encodeURIComponent(realm)}`);await dismissHistoryRecoveryModal(page);await dismissBlockingRecoveryModal(page);
  const shell=page.locator('.discussion-shell:not(.embedded)');await selectRealmChat(page, "Team discussion");
  await expect(shell.locator('.composer-send-scope, .composer-scope-details')).toHaveCount(0);
  await expectComposerLayout(shell.locator('.discussion-composer'));
  await expect(shell.locator('.chat-input-hint')).toHaveText('Write a message…');
  await page.screenshot({path:info.outputPath('composer-audience.png')});
});

test('ordinary discussion send reaches the Station and becomes canonical', async ({ page }, info) => {
  await openKanban(page);
  const realm = decodeURIComponent(new URL(page.url()).pathname.split('/')[2]);
  await page.goto(`/chat/${encodeURIComponent(realm)}`);
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  const shell = page.locator('.discussion-shell:not(.embedded)');
  await selectRealmChat(page, "Team discussion");
  const composer = shell.locator('.discussion-composer');
  const message = 'Discussion send timing probe';
  await composer.locator('textarea').fill(message);
  const send = composer.locator('.send-chat-button');
  await expect(send).toBeEnabled();
  await send.evaluate(node => node.addEventListener('click', () => performance.mark('discussion-send-click'), { once: true }));
  const isMessage = (request: import('@playwright/test').Request) =>
    request.method() === 'POST' && new URL(request.url()).pathname === '/_arkret/self/events'
    && request.postData()?.includes('"ak.message.create"') === true;
  let requestAt = 0;
  page.on('request', request => {
    if (isMessage(request) && !requestAt) requestAt = Date.now();
  });
  const receipt = page.waitForResponse(response => isMessage(response.request())).then(response => ({ response, at: Date.now() }));
  await send.click();
  const { response, at: responseAt } = await receipt;
  expect(response.ok()).toBe(true);
  await response.finished();
  await expect(shell.locator('.chat-message.is-canonical-message').filter({ hasText: message })).toHaveCount(1);
  const canonicalAt = Date.now();
  const click = await page.evaluate(() => performance.timeOrigin + performance.getEntriesByName('discussion-send-click')[0].startTime);
  const measured = { clickToRequestMs: Math.round(requestAt - click), httpMs: responseAt - requestAt, clickToCanonicalMs: Math.round(canonicalAt - click) };
  console.log('Mock Station send timing', measured);
  await info.attach('discussion-send-timing.json', {
    contentType: 'application/json',
    body: JSON.stringify(measured),
  });
});
