import { expect, test } from '@playwright/test';
import { writeFileSync } from 'node:fs';
import { byClass, dismissBlockingRecoveryModal, dismissHistoryRecoveryModal, openKanban, registerStrandsBeforeEach } from './strandsHarness';

registerStrandsBeforeEach({ personalAgentPairingExpiresAt: '2000-01-01T00:00:00.000Z' });
test.use({ actionTimeout: 20_000 });

test('Markdown image upload uses the selected location and authenticated preview', async ({ page }, info) => {
  await openKanban(page);
  await byClass(page, 'kanban-card').first().click();
  const detail = byClass(page, 'card-detail-modal');
  await byClass(detail, 'card-detail-tab-description').click();
  await byClass(detail, 'card-detail-edit-description-button').click();
  const area = detail.locator('.card-rich-editor');
  const source = area.getByRole('textbox', { name: 'Description', exact: true });
  await source.fill('Before\n\nAfter');
  await source.evaluate(node => { const input = node as HTMLTextAreaElement; input.focus(); input.setSelectionRange(6, 6); });
  const file = info.outputPath('editor-image.png');
  writeFileSync(file, Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64'));
  const chooser = page.waitForEvent('filechooser');
  await area.getByRole('button', { name: 'Upload image', exact: true }).click();
  await (await chooser).setFiles(file);
  await expect(source).toHaveValue(/Before\n\n!\[image\]\(ak:blob:[^\n]+#image\/jpeg\)/);
  expect((await source.inputValue()).endsWith('After')).toBe(true);
  await expect(area.locator('.card-rich-editor-preview img')).toBeVisible();
  expect(await area.locator('.card-rich-editor-preview img').evaluate(node => (node as HTMLImageElement).src)).toMatch(/^data:image\//);
});

test('Markdown source survives modes, commands, cancel and saved card reload', async ({ page }, info) => {
  await openKanban(page);
  await byClass(page, 'kanban-card').first().click();
  const detail = byClass(page, 'card-detail-modal');
  await byClass(detail, 'card-detail-tab-description').click();
  const edit = byClass(detail, 'card-detail-edit-description-button');
  await edit.click();
  const area = detail.locator('.card-rich-editor');
  const source = area.locator('textarea.sapid-markdown-source');
  await expect(source).toHaveAccessibleName('Description');
  const input = await source.elementHandle();
  const markdown = '    let first = true;\n\n# Release notes\n\n中文🙂 **bold** and ~~removed~~\n\n- [x] Keep Markdown\n- [ ] Review editor\n\n| Feature | Status |\n| --- | --- |\n| Preview | Ready |\n\n```rust\nlet ready = true;\n```\n\n[Docs](https://example.com)\n\n<!-- preserve this extension -->  \n\n';
  await source.fill(markdown);
  await expect(area.locator('.card-rich-editor-preview .content-html-pre').first()).toContainText('let first = true;');
  await expect(area.locator('.card-rich-editor-preview table')).toBeVisible();
  await expect(area.locator('.card-rich-editor-preview .content-html-strong')).toHaveText('bold');
  await expect(area.locator('.card-rich-editor-preview .content-html-strong')).toHaveCSS('font-weight', '700');
  for (const mode of ['Source', 'Preview', 'Live preview']) {
    await area.getByRole('button', { name: mode, exact: true }).click();
    expect(await source.evaluate((node, initial) => node === initial, input)).toBe(true);
    await expect(source).toHaveValue(markdown);
  }
  await expect(source).toBeVisible();
  await source.focus();
  await expect(source).toBeFocused();
  await page.evaluate(() => {
    const keys: unknown[] = [];
    (window as any).__markdownKeys = keys;
    window.addEventListener('keydown', event => keys.push({
      key: event.key, control: event.ctrlKey, prevented: event.defaultPrevented,
      target: (event.target as HTMLElement)?.className,
    }));
  });
  await source.evaluate((node) => {
    const input = node as HTMLTextAreaElement;
    const start = input.value.indexOf('中文');
    input.focus(); input.setSelectionRange(start, start + '中文🙂'.length);
  });
  await source.press('Control+b');
  try {
    await expect(source).toHaveValue(markdown.replace('中文🙂', '**中文🙂**'));
  } catch (error) {
    writeFileSync(info.outputPath('keyboard-diagnostics.json'), JSON.stringify(await page.evaluate(() => ({
      keys: (window as any).__markdownKeys,
      active: document.activeElement?.outerHTML,
      input: document.querySelector('textarea.sapid-markdown-source')?.outerHTML,
    })), null, 2));
    throw error;
  }
  await source.press('Control+z');
  await expect(source).toHaveValue(markdown);
  await area.getByRole('button', { name: 'Insert', exact: true }).click();
  await page.getByRole('menuitem', { name: 'Link', exact: true }).click();
  const linkDialog = page.getByRole('dialog', { name: 'Insert link', exact: true });
  await expect(linkDialog).toBeVisible();
  await linkDialog.getByRole('textbox', { name: 'URL', exact: true }).fill('javascript:alert(1)');
  await expect(linkDialog.getByRole('button', { name: 'Insert', exact: true })).toBeDisabled();
  await linkDialog.getByRole('textbox', { name: 'URL', exact: true }).fill('https://example.com/guide');
  await linkDialog.screenshot({ path: info.outputPath('markdown-link-dialog.png') });
  await linkDialog.getByRole('button', { name: 'Insert', exact: true }).click();
  await expect(linkDialog).toBeHidden();
  await expect(source).not.toHaveValue(markdown);
  await source.focus();
  await expect(source).toBeFocused();
  await source.press('Control+z');
  await expect(source).toHaveValue(markdown);
  await area.getByRole('button', { name: 'Insert', exact: true }).click();
  await page.getByRole('menuitem', { name: 'Task list', exact: true }).click();
  await expect(source).not.toHaveValue(markdown);
  await source.press('Control+z');
  await expect(source).toHaveValue(markdown);
  for (const [theme, width] of [['light', 1280], ['dark', 390]] as const) {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: theme });
    await source.evaluate(node => { (node as HTMLTextAreaElement).scrollTop = 0; });
    await area.locator('.sapid-markdown-preview-pane').evaluate(node => { node.scrollTop = 0; });
    expect(await area.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
    await area.screenshot({ path: info.outputPath(`markdown-${theme}-${width}.png`) });
  }
  await byClass(detail, 'card-detail-save-button').click();
  await expect(edit).toBeVisible();
  await edit.click();
  await expect(source).toHaveValue(markdown);
  await source.fill('Cancelled replacement');
  await byClass(detail, 'card-detail-cancel-edit-button').click();
  await edit.click();
  await expect(source).toHaveValue(markdown);
  await byClass(detail, 'card-detail-close-button').click();
  await expect(detail).toBeHidden();
  await expect(page).not.toHaveURL(/\/task\//);
  await page.reload();
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(byClass(page, 'kanban-card').first()).toBeVisible();
  await byClass(page, 'kanban-card').first().click();
  await byClass(detail, 'card-detail-tab-description').click();
  await edit.click();
  await expect(source).toHaveValue(markdown);
});

test('Markdown synthesis keeps its whitespace, literal code and thematic breaks after save', async ({ page }) => {
  await openKanban(page);
  await byClass(page, 'kanban-card').first().click();
  const detail = byClass(page, 'card-detail-modal');
  await byClass(detail, 'card-detail-tab-synthesis').click();
  await byClass(detail, 'card-detail-new-synthesis-button').click();
  const source = detail.getByRole('textbox', { name: 'Synthesis', exact: true });
  const markdown = '    code\n\n# Markdown synthesis\n\n```markdown\n\n---\n\n```\n\n---\n\nLast line  \n\n';
  await source.fill(markdown);
  await byClass(detail, 'card-detail-save-button').click();
  const entry = detail.locator('.card-synthesis-entry').filter({ hasText: 'Markdown synthesis' });
  await expect(entry).toHaveCount(1);
  await entry.hover();
  await byClass(entry, 'card-detail-edit-synthesis-button').click();
  await expect(source).toHaveValue(markdown);
  await byClass(detail, 'card-detail-cancel-edit-button').click();
  await byClass(detail, 'card-detail-close-button').click();
  await expect(detail).toBeHidden();
  await expect(page).not.toHaveURL(/\/task\//);
  await page.reload();
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(byClass(page, 'kanban-card').first()).toBeVisible();
  await byClass(page, 'kanban-card').first().click();
  await byClass(detail, 'card-detail-tab-synthesis').click();
  await entry.hover();
  await byClass(entry, 'card-detail-edit-synthesis-button').click();
  await expect(source).toHaveValue(markdown);
  await source.fill('');
  await byClass(detail, 'card-detail-save-button').click();
  await expect(entry).toHaveCount(0);
  await byClass(detail, 'card-detail-close-button').click();
  await expect(detail).toBeHidden();
  await expect(page).not.toHaveURL(/\/task\//);
  await page.reload();
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await byClass(page, 'kanban-card').first().click();
  await byClass(detail, 'card-detail-tab-synthesis').click();
  await expect(entry).toHaveCount(0);
});
