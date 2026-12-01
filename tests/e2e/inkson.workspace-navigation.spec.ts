import { expect, test, type Locator } from "@playwright/test";
import { byClass, openSettings, registerStrandsBeforeEach, gotoAndDismissRecovery, dismissBlockingRecoveryModal } from "./strandsHarness";

registerStrandsBeforeEach({ emptyBoard: true });
test.use({ screenshot: "only-on-failure" });

async function expectInstantList(list: Locator) {
  await expect(list).toBeVisible();
  await expect(list).toHaveCSS("animation-name", "none");
  expect(await list.evaluate(root => [root, ...root.querySelectorAll("*")]
    .filter(element => getComputedStyle(element).animationName.includes("workspace-detail-enter"))
    .map(element => element.className))).toEqual([]);
}

test("Home logo links to the dashboard and the account avatar shows online status", async ({ page, context }) => {
  await gotoAndDismissRecovery(page, "/realms/manage");
  const brand = byClass(page, "rail-brand");
  const homeLabel = "Inkson | Arkret Home";
  await expect(byClass(brand, "rail-logo")).toBeVisible();
  await expect(page.locator(".rail-account .dot-online")).toBeVisible();
  await expect(byClass(brand, "rail-connection")).toHaveCount(0);
  await expect(brand).toHaveAccessibleName(homeLabel);
  await brand.hover();
  await expect(byClass(brand, "rail-brand-tooltip")).toHaveText(homeLabel);
  await context.setOffline(true);
  try {
    await expect(brand).toHaveAccessibleName(homeLabel);
    await expect(byClass(brand, "rail-connection")).toHaveCount(0);
  } finally {
    await context.setOffline(false);
  }
  await brand.click();
  await expect(byClass(page, "dashboard-panel")).toBeVisible();
});

test("short desktop windows keep the rail tools and account fully visible", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/settings/theme");
  const rail = byClass(page, "navigation-rail");
  for (const height of [720, 460, 400, 320]) {
    await page.setViewportSize({ width: 1100, height });
    await expect(page.locator(".rail-notifications, .notifications-drawer-layer, a[href='/notifications']")).toHaveCount(0);
    for (const control of ["command-palette-trigger", "rail-shortcuts", "rail-account"]) {
      const target = byClass(rail, control);
      await expect(target).toBeInViewport({ ratio: 1 });
      const box = (await target.boundingBox())!;
      expect(box.height).toBe(44);
      expect(box.y + box.height).toBeLessThanOrEqual(height - 12);
    }
  }
  const account = byClass(rail, "rail-account");
  const before = await account.boundingBox();
  await byClass(rail, "rail-agents").scrollIntoViewIfNeeded();
  await expect(byClass(rail, "rail-agents")).toBeInViewport({ ratio: 1 });
  expect(await account.boundingBox()).toEqual(before);
  await expect(account.locator(".dot-online")).toBeInViewport({ ratio: 1 });
  await account.click({ position: { x: 40, y: 40 } });
  const menu = page.locator(".account-menu");
  await expect(menu).toBeVisible();
  await expect(page).toHaveURL(/\/settings\/theme$/);
  const panel = (await menu.boundingBox())!;
  expect(panel.y).toBeGreaterThanOrEqual(0);
  expect(panel.y + panel.height).toBeLessThanOrEqual(320);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page).toHaveURL(/\/account$/);
  await expect(menu).toBeHidden();
  await byClass(page, "account-page-back").click();
  await expect(page).toHaveURL(/\/settings\/theme$/);
});

for (const viewport of [{ width: 1440, height: 960 }, { width: 390, height: 844 }, { width: 320, height: 568 }, { width: 844, height: 390 }]) {
  test(`icon rail and list/detail navigation at ${viewport.width}px`, async ({ page }) => {
    const frameErrors: string[] = [];
    page.on("pageerror", error => frameErrors.push(error.message));
    page.on("console", message => {
      if (message.type() === "error" && message.text().startsWith("Glory frame:")) frameErrors.push(message.text());
    });
    const mobile = viewport.width <= 860;
    await page.setViewportSize(viewport);
    await gotoAndDismissRecovery(page, "/settings/theme");
    const rail = byClass(page, "navigation-rail");
    await expect(rail).toBeVisible();
    await expect(rail.locator("a.rail-link")).toHaveCount(5);
    await expect(byClass(page, "server-switch-button")).toHaveCount(0);
    await expect(byClass(page, "sidebar-collapse-toggle")).toHaveCount(0);
    await expect(page.locator(".topbar .rail-account")).toHaveCount(0);
    const logo = byClass(page, "rail-logo");
    if (mobile) {
      await expect(byClass(rail, "rail-brand")).toBeHidden();
      await expect(rail.locator("a.rail-link:visible")).toHaveCount(4);
      await expect(byClass(page, "rail-settings")).toBeHidden();
    } else {
      await expect(logo).toBeVisible();
      await expect.poll(() => logo.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
    }
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`settings-${viewport.width}.png`) });
    const shortcuts = byClass(rail, "rail-shortcuts");
    const avatar = rail.locator(".rail-account");
    const avatarBox = (await avatar.boundingBox())!;
    if (mobile) {
      const railBox = (await rail.boundingBox())!;
      const workspaceBox = (await byClass(page, "workspace").boundingBox())!;
      expect(railBox.x).toBe(0);
      expect(railBox.width).toBe(viewport.width);
      expect(railBox.y + railBox.height).toBe(viewport.height);
      expect(workspaceBox.x).toBe(0);
      expect(workspaceBox.width).toBe(viewport.width);
      expect(workspaceBox.y + workspaceBox.height).toBeLessThanOrEqual(railBox.y);
      let previousRight = 0;
      for (const target of [byClass(page, "rail-realms"), byClass(page, "rail-private-chats"), byClass(page, "rail-contacts"), byClass(page, "rail-agents"), avatar]) {
        const box = (await target.boundingBox())!;
        expect(box.x).toBeGreaterThanOrEqual(previousRight);
        expect(box.y).toBe(avatarBox.y);
        expect(Math.abs(box.width - avatarBox.width)).toBeLessThanOrEqual(1);
        expect(box.width).toBeGreaterThanOrEqual(44);
        expect(box.height).toBeGreaterThanOrEqual(44);
        const labelRect = await target.locator(".rail-label").evaluate(label => {
          const range = document.createRange();
          range.selectNodeContents(label);
          const rects = range.getClientRects();
          return { lines: rects.length, left: rects[0].left, right: rects[0].right };
        });
        expect(labelRect.lines).toBe(1);
        expect(labelRect.left).toBeGreaterThanOrEqual(box.x);
        expect(labelRect.right).toBeLessThanOrEqual(box.x + box.width);
        previousRight = box.x + box.width;
      }
    } else {
      const shortcutsBox = (await shortcuts.boundingBox())!;
      expect(shortcutsBox.y).toBeGreaterThan(viewport.height - 150);
      expect(avatarBox.y).toBeGreaterThan(shortcutsBox.y);
    }
    await avatar.click();
    const account = byClass(page, "account-page");
    const accountSettings = byClass(account, "account-page-settings");
    if (mobile) {
      await expect(page).toHaveURL(/\/account$/);
      await expect(avatar).toHaveAttribute("aria-current", "page");
    } else {
      await expect(page).toHaveURL(/\/settings\/theme$/);
      await expect(avatar).toHaveAttribute("aria-expanded", "true");
    }
    await expect(account).toBeVisible();
    const accountBox = (await account.boundingBox())!;
    expect(accountBox.x).toBeGreaterThanOrEqual(0);
    expect(accountBox.x + accountBox.width).toBeLessThanOrEqual(viewport.width);
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`account-${viewport.width}.png`) });
    if (mobile) await byClass(page, "account-page-back").click();
    else await page.keyboard.press("Escape");
    await expect(page).toHaveURL(/\/settings\/theme$/);
    await expect(account).toHaveCount(0);
    await avatar.click();
    await accountSettings.click();
    await expect(page).toHaveURL(/\/settings$/);
    await expect(byClass(page, "settings-shell")).toBeVisible();
    await expect(byClass(page, "settings-nav-item-agents")).toHaveCount(0);
    const backToAccount = page.getByRole("button", { name: "Back to account", exact: true });
    const backToList = page.getByRole("button", { name: "Back to list", exact: true });
    const activeList = page.locator(".workspace-pane-list.is-visible");
    if (mobile) {
      await expect(backToAccount).toBeInViewport();
      await expectInstantList(activeList);
      await page.screenshot({ animations: "disabled", path: test.info().outputPath(`settings-list-${viewport.width}.png`) });
      await byClass(page, "settings-nav-item-theme").click();
      await expect(backToList).toBeInViewport();
      await expect(page.locator(".workspace-pane-detail .workspace-detail-content")).toHaveCSS("animation-name", "workspace-detail-enter");
      await expect(backToAccount).toBeHidden();
      await backToList.click();
      await backToAccount.click();
      await expect(page).toHaveURL(/\/account$/);
      await expect(account).toBeVisible();
    } else {
      await expect(backToAccount).toHaveCount(0);
    }
    await byClass(page, "rail-agents").click();
    await expect(page).toHaveURL(/\/agents(?:\?filter=)?$/);
    await expect(byClass(page, "agent-admin-layout")).toBeVisible();
    await expect(byClass(page, "settings-shell")).toHaveCount(0);
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`agents-${viewport.width}.png`) });
    if (mobile) {
      await expectInstantList(activeList);
      await byClass(page, "agent-admin-create-open-button").click();
      await expect(backToList).toBeInViewport();
      await expect(page.locator(".workspace-pane-detail .workspace-detail-content")).toHaveCSS("animation-name", "workspace-detail-enter");
      await expect(page.locator(".topbar-context-title")).toHaveText("Agents");
      await backToList.click();
      await expect(byClass(page, "agent-admin-list-pane")).toBeVisible();
    }
    await byClass(page, "rail-contacts").click();
    await expect(byClass(page, "contacts-layout")).toBeVisible();
    if (mobile) await expectInstantList(activeList);
    const items = byClass(page, "contact-list-item");
    await expect.poll(() => items.count()).toBeGreaterThan(1);
    await items.last().click();
    await expect(items.last()).toHaveClass(/is-active/);
    await expect(page.locator(".contacts-detail-pane .contact-row")).toHaveCount(1);
    if (mobile) {
      await expect(byClass(page, "contacts-list-pane")).toBeHidden();
      await expect(byClass(page, "contacts-detail-pane")).toBeVisible();
      await expect(page.locator(".workspace-pane-detail .workspace-detail-content")).toHaveCSS("animation-name", "workspace-detail-enter");
      await expect(backToList).toBeInViewport();
      await expect(page.locator(".topbar-context-title")).toHaveText("Contacts");
    } else {
      const listBox = (await byClass(page, "contacts-list-pane").boundingBox())!;
      const detailBox = (await byClass(page, "contacts-detail-pane").boundingBox())!;
      expect(detailBox.x).toBeGreaterThan(listBox.x + listBox.width - 1);
    }
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`contacts-${viewport.width}.png`) });
    await byClass(page, "rail-realms").click();
    if (mobile) {
      await expect(byClass(page, "kanban-panel")).toBeVisible();
      await backToList.click();
    }
    await expect(byClass(page, "workspace-list")).toBeVisible();
    await expect(byClass(page, "rail-realms")).toHaveAttribute("aria-current", "page");
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`realms-${viewport.width}.png`) });
    if (mobile) await expectInstantList(activeList);
    const firstRealm = page.locator(".workspace-list .realm-tree-item").first();
    const realmIcon = firstRealm.locator(".realm-encryption-indicator");
    const realmName = firstRealm.locator(".realm-sidebar-name");
    await expect(realmName).toBeVisible();
    const iconBox = (await realmIcon.boundingBox())!;
    const nameBox = (await realmName.boundingBox())!;
    expect(Math.abs(iconBox.y + iconBox.height / 2 - nameBox.y - nameBox.height / 2)).toBeLessThan(2);
    await firstRealm.click();
    const boardPlaceholder = byClass(page, "kanban-empty-board");
    await expect(boardPlaceholder).toBeVisible();
    await expect(boardPlaceholder.locator(".sapid-empty-description")).toHaveText("Select or create a board above.");
    await expect(boardPlaceholder.locator(".badge")).toHaveCount(0);
    const realmHeader = page.locator(".workspace-outer-header > .topbar.realm-header");
    await expect(realmHeader).toBeInViewport();
    await page.screenshot({ animations: "disabled", path: test.info().outputPath(`realm-detail-${viewport.width}.png`) });
    if (mobile) {
      await expect(backToList).toBeInViewport();
      await expect(page.locator(".main.realm")).toHaveCSS("animation-name", "none");
      await expect(page.locator(".main.realm > .realm-body")).toHaveCSS("animation-name", "workspace-detail-enter");
      await backToList.click();
      await expect(byClass(page, "workspace-list")).toBeVisible();
    } else {
      const collapse = page.getByRole("button", { name: "Collapse list", exact: true });
      const expand = page.getByRole("button", { name: "Expand list", exact: true });
      await collapse.click();
      await expect(byClass(page, "workspace-list")).toBeHidden();
      await expand.click();
      await expect(byClass(page, "workspace-list")).toBeVisible();
    }
    if (!mobile) {
      await byClass(page, "rail-brand").click();
      await expect(page).toHaveURL(/\/$/);
      await dismissBlockingRecoveryModal(page);
      await expect(byClass(page, "workspace-list")).toHaveCount(0);
    } else {
      await page.setViewportSize({ width: 1024, height: 768 });
      await expect(logo).toBeVisible();
      await expect(shortcuts).toBeVisible();
      await page.setViewportSize(viewport);
      await expect(logo).toBeHidden();
      await expect(shortcuts).toBeHidden();
      await gotoAndDismissRecovery(page, "/settings");
      await expectInstantList(activeList);
      await expect(backToAccount).toBeInViewport();
      await backToAccount.click();
      await expect(page).toHaveURL(/\/account$/);
    }
    await expect(byClass(page, "command-palette")).toHaveCount(1);
    if (mobile) await page.keyboard.press("Control+k");
    else await page.locator(".navigation-rail .command-palette-trigger").click();
    const command = page.getByRole("dialog", { name: "Command palette", exact: true });
    await expect(command).toBeVisible();
    await command.getByRole("combobox").fill("Contacts");
    await page.keyboard.press("Escape");
    await expect(command).toBeHidden();
    expect(frameErrors).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
}

test("split panes retain bounded widths independently across pages and reloads", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 850 });
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await gotoAndDismissRecovery(page, "/settings/theme");
  const pane = page.locator(".workspace-pane-list");
  const divider = page.getByRole("separator", { name: "Resize sidebar" });
  const expectWidth = (pixels: number) => expect.poll(async () => (await pane.boundingBox())?.width).toBe(pixels);
  await expectWidth(264);
  const box = (await divider.boundingBox())!;
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  await page.mouse.move(x, y);
  await page.mouse.down();
  await expect(pane.locator(".workspace-divider")).toHaveClass(/is-dragging/);
  await page.mouse.move(x + 80, y, { steps: 4 });
  await expectWidth(344);
  await page.mouse.up();
  await expectWidth(344);

  await page.locator(".rail-realms").click();
  await expectWidth(264);
  await divider.press("End");
  await expectWidth(460);
  await divider.press("ArrowRight");
  await expectWidth(460);
  await divider.press("Home");
  await expectWidth(200);
  await divider.press("ArrowLeft");
  await expectWidth(200);
  await divider.press("ArrowRight");
  await expectWidth(208);
  await openSettings(page);
  await expectWidth(344);
  await page.reload();
  await dismissBlockingRecoveryModal(page);
  await expectWidth(344);

  const listWidths = await pane.locator(".settings-sidebar-column").evaluateHandle(list => {
    const widths = [list.getBoundingClientRect().width];
    const observer = new ResizeObserver(() => widths.push(list.getBoundingClientRect().width));
    observer.observe(list);
    return { widths, observer };
  });
  for (const [label, width] of [["Collapse list", 0], ["Expand list", 344]] as const) {
    await pane.evaluate(element => {
      element.removeAttribute("data-width-transition-ended");
      element.addEventListener("transitionend", function ended(event) {
        if (event.target === element && (event as TransitionEvent).propertyName === "width") {
          element.removeEventListener("transitionend", ended);
          element.setAttribute("data-width-transition-ended", "true");
        }
      });
    });
    await page.getByRole("button", { name: label, exact: true }).click();
    await expect(pane).toHaveAttribute("data-width-transition-ended", "true");
    await expect.poll(() => pane.evaluate(node => node.getBoundingClientRect().width)).toBe(width);
  }
  expect(await listWidths.evaluate(({ widths, observer }) => {
    observer.disconnect();
    return [...new Set(widths)];
  })).toEqual([344]);
  await page.locator(".rail-realms").click();
  await expectWidth(208);
  for (const rail of [".rail-private-chats", ".rail-contacts", ".rail-agents"]) {
    await page.locator(rail).click();
    await expectWidth(264);
    await expect(divider).toBeVisible();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(divider).toBeHidden();
  await expectWidth(390);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1280, height: 850 });
  await openSettings(page);
  await expectWidth(344);
  await expect(pane).toHaveCSS("transition-duration", "0s");
});

test("Realms rail opens the first listed Realm and its menu stacks actions on desktop and mobile", async ({ page }) => {
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 844 });
    await gotoAndDismissRecovery(page, "/realms/manage");
    const rail = page.locator(".rail-realms");
    const realms = page.locator(".workspace-list a.realm-tree-item");
    await expect(realms.nth(1)).toBeVisible();
    const first = (await realms.first().getAttribute("href"))!;
    await expect(rail).toHaveAttribute("href", first);
    await realms.nth(1).click();
    await rail.click();
    await expect.poll(() => new URL(page.url()).pathname).toBe(first);
    await expect(page.locator(".kanban-panel")).toBeVisible();
    const back = page.getByRole("button", { name: "Back to list", exact: true });
    if (width === 390) await back.click();
    const trigger = page.locator(".realm-list-actions .sapid-menu-trigger");
    await expect(trigger).toHaveCSS("border-top-width", "0px");
    await trigger.click();
    const menu = page.getByRole("menu", { name: "Realm actions" });
    const create = menu.getByRole("menuitem", { name: "New Realm", exact: true });
    const join = menu.getByRole("menuitem", { name: "Join an existing Realm" });
    await expect(join).toBeInViewport();
    const firstBox = (await create.boundingBox())!;
    const secondBox = (await join.boundingBox())!;
    expect(firstBox.x).toBe(secondBox.x);
    expect(firstBox.y + firstBox.height).toBeLessThanOrEqual(secondBox.y);
    expect(firstBox.width).toBe(secondBox.width);
    await expect(create).toHaveCSS("border-top-width", "0px");
    await page.screenshot({ path: test.info().outputPath(`realm-actions-${width}.png`) });
    await join.click();
    await expect(page.getByRole("textbox", { name: "Paste invitation link after signing in" })).toBeVisible();
    if (width === 390) await back.click();
    await trigger.click();
    await create.click();
    await expect(page).toHaveURL(/\/setup\/realms$/);
    await expect(page.locator(".setup-panel")).toBeVisible();
  }
});
