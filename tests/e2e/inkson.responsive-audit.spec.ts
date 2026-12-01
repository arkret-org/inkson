import { expect, test, type Page } from '@playwright/test';
import { gotoAndDismissRecovery, openKanban, registerStrandsBeforeEach, selectRealmChat } from './strandsHarness';

async function layoutSnapshot(page: Page, width: number) {
  return page.evaluate(width => ({ width, nodes: Object.fromEntries([
    '.shell.app', '.workspace', '.workspace-pane-list', '.workspace-pane-detail', '.realm-body',
    '.discussion-shell', '.discussion-main-panel', '.discussion-composer',
  ].map(selector => {
    const el = document.querySelector(selector) as HTMLElement | null;
    if (!el) return [selector, null];
    const rect = el.getBoundingClientRect(), css = getComputedStyle(el);
    return [selector, { className: el.className, x: rect.x, right: rect.right, width: rect.width,
      display: css.display, visibility: css.visibility, columns: css.gridTemplateColumns,
      gridColumn: css.gridColumn, inline: el.getAttribute('style') }];
  })) }), width);
}

function rgb(color: string): number[] {
  if (color.startsWith('#')) return color.slice(1).match(/../g)!.map(value => parseInt(value, 16));
  return color.match(/[\d.]+/g)!.slice(0, 3).map(Number);
}
function contrast(a: string, b: string): number {
  const luminance = (color: string) => rgb(color).map(channel => {
    const value = channel / 255; return value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4;
  }).reduce((sum, value, index) => sum + value * [.2126, .7152, .0722][index], 0);
  const [x, y] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (x + .05) / (y + .05);
}
async function palette(page: Page) {
  return page.locator('.shell.app').evaluate(el => {
    const css = getComputedStyle(el);
    return Object.fromEntries(['bg', 'surface-solid', 'surface-2', 'text', 'text-2', 'text-3',
      'accent', 'text-on-accent', 'selection-bg', 'selection-ink', 'focus', 'field-border',
      ...['success', 'warning', 'danger', 'info'].flatMap(state => [`${state}-soft`, `${state}-ink`])]
      .map(name => [name, css.getPropertyValue(`--${name}`).trim()]));
  });
}
async function auditPalette(page: Page) {
  const colors = await palette(page);
  for (const [ink, background] of [['text', 'surface-solid'], ['text-2', 'surface-solid'],
    ['text-3', 'surface-solid'], ['text-on-accent', 'accent'], ['selection-ink', 'selection-bg'],
    ...['success', 'warning', 'danger', 'info'].map(state => [`${state}-ink`, `${state}-soft`])]) {
    expect(contrast(colors[ink], colors[background]), `${ink} on ${background}`).toBeGreaterThanOrEqual(4.5);
  }
  for (const ink of ['focus', 'field-border']) expect(contrast(colors[ink], colors['surface-solid']), ink).toBeGreaterThanOrEqual(3);
  return colors;
}

async function controlColors(page: Page) {
  return page.evaluate(() => {
    const parse = (color: string): number[] => {
      if (color.startsWith('#')) return [...color.slice(1).match(/../g)!].map(value => parseInt(value, 16)).concat(1);
      const channels = color.match(/[\d.]+/g)?.map(Number) ?? [0, 0, 0];
      if (color.startsWith('color(srgb')) return channels.slice(0, 3).map(value => value * 255).concat(channels[3] ?? 1);
      return channels.slice(0, 3).concat(channels[3] ?? 1);
    };
    const over = (top: number[], base: number[]) => top.slice(0, 3).map((value, i) => value * top[3] + base[i] * (1 - top[3])).concat(1);
    return [...document.querySelectorAll<HTMLElement>('button, a.btn, input, textarea, select')].flatMap(el => {
      const rect = el.getBoundingClientRect(), css = getComputedStyle(el);
      if (!rect.width || !rect.height || css.visibility === 'hidden' || el.matches(':disabled,[aria-disabled="true"]')) return [];
      const field = el.matches('textarea,select,input:not([type=checkbox],[type=radio],[type=file],[type=range],[type=color],[type=hidden])');
      if (!field && !el.innerText.trim()) return [];
      const backgrounds: number[][] = [];
      for (let ancestor: HTMLElement | null = el; ancestor; ancestor = ancestor.parentElement) backgrounds.push(parse(getComputedStyle(ancestor).backgroundColor));
      const background = backgrounds.reverse().reduce((base, layer) => over(layer, base), [255, 255, 255, 1]);
      const ink = over(parse(field ? css.webkitTextFillColor || css.color : css.color), background);
      return [{ kind: el.tagName, className: el.className, label: el.getAttribute('aria-label') ?? (field ? el.id : el.innerText.slice(0, 80)),
        ink: `rgb(${ink.slice(0, 3).join(', ')})`, background: `rgb(${background.slice(0, 3).join(', ')})`,
        x: rect.x, right: rect.right,
        clipped: !el.closest('.board-grid, table') && (rect.x < -1 || rect.right > innerWidth + 1),
        stretched: innerWidth > 860 && el.matches('.btn,.primary,.secondary,.destructive') && !el.matches('.full,.icon,.icon-button')
          && !!el.parentElement?.matches('.event,.workflow-form,.settings-content-stack')
          && el.parentElement.clientWidth > 500 && rect.width > el.parentElement.clientWidth * .9 }];
    });
  });
}
async function settleLayout(page: Page) {
  await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await page.evaluate(() => Promise.all(document.getAnimations()
    .filter(animation => animation.effect?.getTiming().iterations !== Infinity)
    .map(animation => animation.finished.catch(() => {}))));
}
async function auditPageStates(page: Page, label: string, records: object[]) {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await settleLayout(page);
    for (const theme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme: theme });
      await expect.poll(async () => (await palette(page)).bg).toBe(theme === 'dark' ? '#1e1e1d' : '#f5f4f1');
      await page.locator('.shell.app').evaluate(el => Promise.all(el.getAnimations({ subtree: true })
        .filter(animation => animation instanceof CSSTransition).map(animation => animation.finished.catch(() => {}))));
      await auditPalette(page);
      const controls = await controlColors(page);
      const failures = controls.filter(control => contrast(control.ink, control.background) < 4.5);
      const clipped = controls.filter(control => control.clipped);
      const stretched = controls.filter(control => control.stretched);
      records.push({ label, width, theme, checked: controls.length, failures, clipped, stretched });
      expect(failures, `${label}, ${width}px, ${theme}`).toEqual([]);
      expect(clipped, `${label}, ${width}px, clipped controls`).toEqual([]);
      expect(stretched, `${label}, ${width}px, stretched desktop actions`).toEqual([]);
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await settleLayout(page);
}

test.describe('Shared responsive layout', () => {
  registerStrandsBeforeEach();

  test('Board and Chat use the same compact content inset', async ({ page }) => {
    await openKanban(page);
    for (const surface of ['.board-column', '.discussion-main-panel']) {
      if (surface === '.discussion-main-panel') await selectRealmChat(page, 'Team discussion');
      const first = page.locator(surface).first();
      for (const width of [1440, 390, 1440]) {
        await page.setViewportSize({ width, height: 850 });
        await expect(first).toBeVisible();
        await expect.poll(() => first.evaluate(node => {
          const body = node.closest('.realm-body')!;
          const bounds = body.getBoundingClientRect();
          const content = node.getBoundingClientRect();
          const style = getComputedStyle(body);
          return [Math.round(content.left - bounds.left), Math.round(content.top - bounds.top),
            parseFloat(style.paddingRight), parseFloat(style.paddingBottom)];
        })).toEqual(width <= 1000 ? [12, 10, 12, 10] : [16, 12, 16, 12]);
        if (surface === '.discussion-main-panel' && width === 390) {
          const composer = page.locator('.discussion-shell:not(.embedded) .discussion-composer');
          for (const height of [850, 480]) {
            await page.setViewportSize({ width, height });
            await expect.poll(() => composer.evaluate(el => {
              const body = el.closest('.realm-body')!;
              return Math.round(body.getBoundingClientRect().bottom - el.getBoundingClientRect().bottom);
            })).toBe(10);
          }
        }
      }
    }
  });

  test('workspace tracks desktop and mobile widths in both directions', async ({ page }, info) => {
    await openKanban(page);
    await selectRealmChat(page, 'Team discussion');
    const snapshots: Awaited<ReturnType<typeof layoutSnapshot>>[] = [];
    for (const width of [1440, 900, 861, 860, 768, 390, 320, 1440]) {
      await page.setViewportSize({ width, height: 850 });
      await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
      await page.locator('.realm-body').evaluate(el => Promise.all(el.getAnimations().map(animation => animation.finished.catch(() => {}))));
      snapshots.push(await layoutSnapshot(page, width));
      if (width === 390 || width === 1440) await page.screenshot({ path: info.outputPath(`chat-${width}.png`) });
    }
    await info.attach('responsive-layout.json', { body: Buffer.from(JSON.stringify(snapshots, null, 2)), contentType: 'application/json' });
    for (const snapshot of snapshots) {
      const root = snapshot.nodes['.shell.app']!;
      expect(root.width, JSON.stringify(snapshot)).toBeLessThanOrEqual(snapshot.width);
      expect(root.className.includes('workspace-mobile'), JSON.stringify(snapshot)).toBe(snapshot.width <= 860);
      const chat = snapshot.nodes['.discussion-main-panel']!;
      expect(chat.right, JSON.stringify(snapshot)).toBeLessThanOrEqual(snapshot.width);
      if (snapshot.width <= 860) expect(chat.x, JSON.stringify(snapshot)).toBeLessThanOrEqual(20);
    }
  });

  test('Realm title autofill and selected text follow both live theme palettes', async ({ page }, info) => {
    await gotoAndDismissRecovery(page, '/setup/realms');
    const field = page.getByRole('textbox', { name: /^Realm title/ });
    await field.fill('Theme review');
    await field.evaluate(el => el.setAttribute('data-e2e-autofill', 'realm-title'));
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('DOM.enable'); await cdp.send('CSS.enable');
    const { root } = await cdp.send('DOM.getDocument');
    const { nodeId } = await cdp.send('DOM.querySelector', { nodeId: root.nodeId, selector: '[data-e2e-autofill="realm-title"]' });
    for (const theme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme: theme });
      await expect.poll(async () => (await palette(page)).bg).toBe(theme === 'dark' ? '#1e1e1d' : '#f5f4f1');
      await settleLayout(page);
      await page.locator('.shell.app').evaluate(el => Promise.all(el.getAnimations({ subtree: true })
        .filter(animation => animation instanceof CSSTransition).map(animation => animation.finished.catch(() => {}))));
      const colors = await auditPalette(page);
      expect((await controlColors(page)).filter(control => contrast(control.ink, control.background) < 4.5)).toEqual([]);
      await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: ['autofill'] });
      expect(await field.evaluate(el => el.matches(':autofill'))).toBe(true);
      await field.focus();
      await field.press('Control+a');
      const style = await field.evaluate(el => {
        const css = getComputedStyle(el), selected = getComputedStyle(el, '::selection');
        return { ink: css.webkitTextFillColor, shadow: css.boxShadow, selectionInk: selected.color, selectionBg: selected.backgroundColor };
      });
      expect(rgb(style.ink)).toEqual(rgb(colors.text));
      expect(style.shadow).toContain(`rgb(${rgb(colors['surface-solid']).join(', ')})`);
      expect(contrast(style.selectionInk, style.selectionBg)).toBeGreaterThanOrEqual(4.5);
      await page.screenshot({ path: info.outputPath(`realm-autofill-${theme}.png`) });
      await field.evaluate(el => { (el as HTMLInputElement).disabled = true; });
      expect(rgb(await field.evaluate(el => getComputedStyle(el).webkitTextFillColor))).toEqual(rgb(colors['text-3']));
      await field.evaluate(el => { (el as HTMLInputElement).disabled = false; });
      await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] });
    }
    await cdp.detach();
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });

  test('settings and navigation hubs retain readable controls in both themes and layouts', async ({ page }, info) => {
    test.setTimeout(360_000);
    await page.route('**/_arkret/self/consent/results', route => route.fulfill({ json: { consents: [] } }));
    const records: object[] = [];
    try {
      await gotoAndDismissRecovery(page, '/settings/privacy');
      const links = page.locator('.settings-nav-list a[href]');
      const destinations = [...new Set(await links.evaluateAll(nodes => nodes.map(node => node.getAttribute('href')!)))];
      expect(destinations.length).toBeGreaterThan(10);
      for (const href of destinations) {
        await links.and(page.locator(`[href="${href}"]`)).click();
        await expect(page).toHaveURL(url => url.pathname === href);
        await auditPageStates(page, href, records);
      }
      const hubs = [...new Set(await page.locator('.navigation-rail a.rail-link[href]').evaluateAll(nodes => nodes.map(node => node.getAttribute('href')!)))];
      for (const href of hubs) {
        const link = page.locator(`.navigation-rail a.rail-link[href="${href}"]`).first();
        if (!await link.count()) continue;
        await link.click();
        await auditPageStates(page, `navigation:${href}`, records);
      }
      await info.attach('global-theme-and-layout-audit.json', { body: Buffer.from(JSON.stringify(records, null, 2)), contentType: 'application/json' });
    } catch (error) {
      await info.attach('global-theme-and-layout-audit.json', { body: Buffer.from(JSON.stringify(records, null, 2)), contentType: 'application/json' });
      throw error;
    }
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });

  test('every Realm Settings section shares the responsive theme contract', async ({ page }, info) => {
    test.setTimeout(360_000);
    await openKanban(page);
    const row = page.locator('.realm-action-row').filter({ hasText: 'Arkret Demo Realm' }).first();
    await row.hover();
    await row.getByRole('button', { name: 'Realm actions', exact: true }).click();
    await page.locator('.realm-row-actions-panel:visible').getByRole('link', { name: 'Settings', exact: true }).click();
    const nav = page.locator('.realm-settings .settings-sidebar-column');
    const labels = await nav.locator('button.settings-nav-item').allTextContents();
    expect(labels.length).toBeGreaterThan(5);
    const records: object[] = [];
    try {
      for (const label of labels) {
        await nav.getByRole('button', { name: label.trim(), exact: true }).click();
        await expect(page.locator('.realm-settings-content')).toBeVisible();
        await auditPageStates(page, `Realm:${label.trim()}`, records);
      }
    } finally {
      await info.attach('realm-settings-theme-and-layout-audit.json', { body: Buffer.from(JSON.stringify(records, null, 2)), contentType: 'application/json' });
    }
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});

test.describe('Starting without collaboration Realms', () => {
  registerStrandsBeforeEach({ includeDemoRealms: false, seedDefaultActiveAgent: false });

  test('empty Realm management offers creation and invitation at desktop and mobile widths', async ({ page }, info) => {
    await gotoAndDismissRecovery(page, '/realms/manage');
    const entries = page.locator('.realm-entry-grid');
    const create = page.getByRole('link', { name: 'Create Realm', exact: true });
    await expect(create).toHaveAttribute('href', '/setup/realms');
    await expect(page.locator('.realm-manage-list-card')).toHaveCount(0);
    await expect(page.getByText('Realms will appear here once sync finishes.', { exact: true })).toHaveCount(0);
    await expect(page.locator('.realm-invite-link-preview')).toBeDisabled();
    await expect(page.locator('.realm-invite-link-confirm')).toBeDisabled();
    await expect(entries.locator('.help-tip')).toHaveCSS('width', '24px');
    await expect(entries.locator('.help-tip')).toHaveCSS('height', '24px');
    await expect(create.locator('.sidebar-nav-icon')).toHaveCSS('color', await create.evaluate(el => getComputedStyle(el).color));
    for (const width of [1440, 900, 861, 860, 390, 320, 1440]) {
      await page.setViewportSize({ width, height: 850 });
      await settleLayout(page);
      await expect(entries).toBeVisible();
      await expect.poll(async () => {
        const box = await entries.boundingBox();
        return !!box && box.x >= 0 && box.x + box.width <= width;
      }).toBe(true);
      const cards = await entries.locator(':scope > .event').evaluateAll(nodes => nodes.map(node => {
        const box = node.getBoundingClientRect(); return { x: box.x, y: box.y, width: box.width, right: box.right };
      }));
      expect(cards).toHaveLength(2);
      if (width > 860) expect(cards[0].y).toBe(cards[1].y);
      else expect(cards[0].x).toBe(cards[1].x);
      for (const card of cards) expect(card.right).toBeLessThanOrEqual(width);
      const button = (await create.boundingBox())!;
      if (width > 860) expect(button.width).toBeLessThan(cards[0].width - 50);
      else expect(button.width).toBeGreaterThan(cards[0].width - 40);
      if (width === 1440 || width === 390) await page.screenshot({ path: info.outputPath(`realm-start-${width}.png`) });
    }
    await page.setViewportSize({ width: 390, height: 850 });
    await settleLayout(page);
    await create.click();
    await expect(page).toHaveURL(/\/setup\/realms$/);
    await expect(page.locator('.new-realm-stepper')).toBeVisible();
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
});
