import { byClass } from "./strandsHarness";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  CURRENT_ASSISTANT_ACCOUNT_ID,
  CURRENT_ASSISTANT_PCR,
} from "./mockArkretApi";
import {
  registerStrandsBeforeEach,
  CURRENT_PRINCIPAL_CORE_ID,
  CURRENT_PRINCIPAL_DID,
  CURRENT_ACCOUNT_ACTOR_ID,
  DEMO_REALM,

  dismissBlockingRecoveryModal,
  refreshServer,
  gotoAndDismissRecovery,
  openSettings,
  seedLocalRecoveryKeyMetadata,
  writeSessionGrantInjection,
} from "./strandsHarness";

registerStrandsBeforeEach();

function accountPage(page: Page) {
  return byClass(page, "account-page");
}

function agentCreation(page: Page) {
  return byClass(page, "agent-admin-detail-pane").filter({ has: byClass(page, "agent-admin-provision-button") });
}

function agentLastOperation(page: Page) {
  return byClass(page, "agent-admin-detail-stack").locator(":scope > .write-status");
}

function terminalAgentNote(page: Page) {
  return byClass(page, "agent-admin-agent-actions").locator(".agent-admin-terminal-note");
}

function expiredPairingMessage(page: Page) {
  return byClass(page, "agent-admin-pairing-card").locator(".agent-admin-status.error");
}

async function chooseImage(page: Page, trigger: Locator, file: { name: string; mimeType: string; buffer: Buffer }) {
  const directory = test.info().outputPath("avatar-files", randomUUID());
  await mkdir(directory, { recursive: true });
  const path = join(directory, file.name);
  await writeFile(path, file.buffer);
  const chooser = page.waitForEvent("filechooser");
  await trigger.click();
  // CDP's absolute file path is the browser's trusted file selection path.
  // Buffer payloads use a synthetic DOM event and are correctly rejected by
  // the official host's FileToken admission.
  await (await chooser).setFiles(path);
}

async function assertAvatarCropPaint(page: Page) {
  const paint = await page.evaluate(() => {
    const stage = document.querySelector<HTMLElement>(".settings-avatar-crop-stage")!;
    const image = stage.querySelector<HTMLImageElement>(".settings-avatar-crop-image")!;
    const viewport = stage.getBoundingClientRect();
    const rect = image.getBoundingClientRect();
    const sliders = [...document.querySelectorAll<HTMLElement>(".settings-avatar-crop-controls [role=slider]")];
    const [zoom, panX, panY] = sliders.map(slider => Number(slider.getAttribute("aria-valuenow")));
    const scale = zoom / 100;
    const width = stage.clientWidth;
    const height = stage.clientHeight;
    return {
      actual: { x: rect.x, y: rect.y, width: rect.width, height: rect.height },
      expected: {
        x: viewport.x + stage.clientLeft + width * (1 - scale) / 2 + width * Math.trunc(panX / 4) / 100,
        y: viewport.y + stage.clientTop + height * (1 - scale) / 2 + height * Math.trunc(panY / 4) / 100,
        width: width * scale,
        height: height * scale,
      },
      fit: getComputedStyle(image).objectFit,
      clip: getComputedStyle(stage).overflow,
      shape: getComputedStyle(stage).borderRadius,
      naturalWidth: image.naturalWidth,
      zoom, panX, panY,
    };
  });
  await test.info().attach("avatar-crop-painted-bounds", { body: JSON.stringify(paint, null, 2), contentType: "application/json" });
  expect(paint.fit).toBe("cover");
  expect(paint.clip).toBe("hidden");
  expect(paint.shape).toBe("50%");
  expect(paint.naturalWidth).toBeGreaterThan(0);
  for (const key of ["x", "y", "width", "height"] as const) {
    expect(Math.abs(paint.actual[key] - paint.expected[key]), `painted crop ${key}`).toBeLessThan(0.5);
  }
}

async function selectLanguage(page: Page, language: "en" | "zh") {
  await byClass(page, "settings-language-choice").filter({ hasText: language === "zh" ? "中文" : "English" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", language);
}

test("account menu groups session actions and keeps identity details in Account information", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await refreshServer(page);
  await dismissBlockingRecoveryModal(page);
  await page.locator(".rail-account").click();
  const menu = accountPage(page);
  const current = byClass(menu, "account-page-current");
  await expect(byClass(current, "who")).not.toBeEmpty();
  await expect(byClass(current, "account-current-mark")).toHaveCount(0);
  await expect(byClass(current, "account-page__avatar")).toBeVisible();
  await expect(current).not.toContainText(/ak:(did_core|device):/);
  await expect(menu.getByRole("button", { name: "Sign out of this account", exact: true })).toHaveCount(0);
  await expect(menu.getByRole("button", { name: /^Copy / })).toHaveCount(0);
  await expect(byClass(menu, "account-switch-row")).toHaveCount(0);
  await expect(menu.getByRole("link", {name: "Edit profile"})).toBeVisible();
  await menu.screenshot({path: test.info().outputPath("account-profile.png")});
  await menu.getByRole("button", {name: "Switch accounts", exact: true}).click();
  await page.locator(".account-switch-popover:visible").getByRole("button", {name: "Manage accounts", exact: true}).click();
  const manager = page.getByRole("dialog", {name: "Manage accounts", exact: true});
  await expect(byClass(manager, "account-session-actions").getByRole("button")).toHaveText([
    "Sign in to another account", "Sign out of all accounts",
  ]);
  await manager.getByRole("button", { name: "Close" }).click();
  await expect(menu.locator(".account-profile-buttons").locator("a,button")).toHaveText(["Edit profile", "Invite locator"]);
  if (await page.locator(".account-switch-popover:visible").count()) await page.keyboard.press("Escape");
  await byClass(menu, "account-page-settings").click();
  const settings = byClass(page, "settings-page");
  await expect(byClass(settings, "settings-account-server")).toHaveText("https://local.host");
  await expect(byClass(settings, "settings-session-card").getByRole("button", { name: "Sign out of this account", exact: true })).toBeEnabled();
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  for (const [button, value] of [
    ["Copy DID", CURRENT_PRINCIPAL_CORE_ID],
    ["Copy device ID", "ak:device:01964137-0000-7000-8000-0000000000a1"],
  ]) {
    await settings.getByRole("button", { name: button, exact: true }).click();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(value);
  }
  await page.evaluate(() => {
    const saved = JSON.parse(localStorage.getItem("inkson.profiles.v1")!);
    const current = saved.profiles.find((profile: { profile_id: string }) => profile.profile_id === saved.active_profile_id);
    const other = structuredClone(current);
    other.profile_id = "ak:profile:menu-other-station";
    other.authority.station_id = "ak:did_core:web:other.local.host";
    other.server_url = "https://other.local.host";
    other.label = "Other saved account";
    saved.profiles.push(other);
    localStorage.setItem("inkson.profiles.v1", JSON.stringify(saved));
  });
  await page.reload();
  await dismissBlockingRecoveryModal(page);
  await page.locator(".rail-account").click();
  await accountPage(page).getByRole("button", {name:"Switch accounts", exact:true}).click();
  const submenu = page.locator(".account-switch-popover:visible");
  const switcher = byClass(submenu, "account-switch-row");
  await expect(byClass(menu, "account-profile-card")).toBeVisible();
  expect((await submenu.boundingBox())!.x).toBeGreaterThan((await menu.boundingBox())!.x + 250);
  await page.screenshot({path: test.info().outputPath("account-flyout.png")});
  await expect(switcher).toHaveCount(1);
  await expect(switcher).toBeVisible();
  await expect(byClass(switcher, "account-switch-handle")).toHaveText("Other saved account");
  await expect(byClass(switcher, "account-switch-avatar")).toBeVisible();
  await expect(byClass(switcher, "account-switch-did")).toHaveText(/^ak:did_core:webvh:.+\.\.\..+$/);
  await expect(switcher).toHaveAccessibleName(new RegExp(CURRENT_PRINCIPAL_CORE_ID));
  await expect(byClass(switcher, "account-current-mark")).toHaveCount(0);
  await submenu.getByRole("button", {name: "Manage accounts", exact: true}).click();
  await expect(manager.locator(".account-list-current")).toContainText("Current");
  await expect(manager.locator(".account-switch-row")).toHaveCount(1);
  await manager.screenshot({path: test.info().outputPath("account-manager.png")});
  await page.keyboard.press("Escape");
  await expect(manager).toBeHidden();

});

for (const width of [1440, 320]) {
  test(`Account opens the invite locator and manages its link at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 800 });
    await gotoAndDismissRecovery(page, "/contacts");
    await page.locator(".rail-account").click();
    const profileActions = accountPage(page).locator(".account-profile-buttons");
    const editBox = (await profileActions.getByRole("link", {name: "Edit profile"}).boundingBox())!;
    const inviteBox = (await profileActions.locator(".account-page-invite").boundingBox())!;
    expect(inviteBox.x).toBeGreaterThanOrEqual(editBox.x + editBox.width);
    expect(Math.abs(inviteBox.y - editBox.y)).toBeLessThan(1);
    if (width === 320) {
      const account = accountPage(page);
      await account.getByRole("button", {name: "Switch accounts", exact: true}).click();
      await account.getByRole("button", {name: "Manage accounts", exact: true}).click();
      const manager = page.getByRole("dialog", {name: "Manage accounts", exact: true});
      await expect(manager.getByRole("button", {name: "Sign in to another account"})).toBeVisible();
      await manager.getByRole("button", {name: "Close"}).click();
      await account.locator(".account-switch-back").click();
    }
    await byClass(accountPage(page), "account-page-invite").click();
    if (width === 320) await expect(page).toHaveURL(/\/account\/invite-locator$/);
    else {
      await expect(page).toHaveURL(/\/contacts$/);
      await expect(page.getByRole("dialog", { name: "Invite locator", exact: true })).toBeVisible();
    }

    const refresh = byClass(page, "settings-invite-locator-refresh");
    const url = byClass(page, "settings-invite-locator-url");
    await expect(url).toHaveValue(/\/_arkret\/open\/invite-locators\/resolve#token=.+/);
    const qr = byClass(page, "settings-invite-locator-qr");
    await expect(qr).toBeVisible();
    const revoke = byClass(page, "settings-invite-locator-revoke");
    for (const property of ["height", "padding-inline-start", "border-radius", "background-color", "border-color", "font-weight"]) {
      await expect(refresh).toHaveCSS(property, await revoke.evaluate((el, name) => getComputedStyle(el).getPropertyValue(name), property));
    }
    const frame = (await qr.boundingBox())!;
    const symbol = (await qr.locator(".qr-share-geometry").first().boundingBox())!;
    expect(Math.abs(symbol.x + symbol.width / 2 - frame.x - frame.width / 2)).toBeLessThan(1);
    expect(Math.abs(symbol.y + symbol.height / 2 - frame.y - frame.height / 2)).toBeLessThan(1);
    const card = (await byClass(page, "settings-invite-locator-card").boundingBox())!;
    if (width === 1440) expect(card.width).toBeGreaterThan(800);
    else expect(card.x + card.width).toBeLessThanOrEqual(width);
    await page.screenshot({path: test.info().outputPath("invite-layout.png")});
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await byClass(page, "settings-invite-locator-copy").click();
    const link = await url.inputValue();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(link);
    const rotated = page.waitForResponse(response => response.url().endsWith("/invite-locators/rotate") && response.ok());
    await refresh.click();
    await rotated;
    await byClass(page, "settings-invite-locator-revoke").click();
    await expect(url).toHaveCount(0);
    await expect(byClass(page, "settings-invite-locator-revoke")).toBeDisabled();

    if (width === 320) {
      await byClass(page, "account-page-back").click();
      await expect(accountPage(page)).toBeVisible();
      await byClass(page, "account-page-back").click();
      await expect(page).toHaveURL(/\/contacts$/);
    } else {
      await page.getByRole("dialog", {name: "Invite locator", exact: true}).getByRole("button", {name: "Close"}).click();
      await expect(page.locator(".account-invite-dialog")).toHaveCount(0);
      await expect(accountPage(page).locator(".account-profile-card")).toBeVisible();
    }
  });
}

test("account page signs out all saved sessions and remains signed out after reload", async ({ page }) => {
  const runtimeErrors: string[] = [];
  page.on("pageerror", error => runtimeErrors.push(String(error)));
  await gotoAndDismissRecovery(page, "/contacts");
  await page.addInitScript(() => localStorage.setItem("inkson.test.session_injection.v1", "{}"));
  await page.evaluate(() => localStorage.setItem("inkson.test.session_injection.v1", "{}"));
  await page.locator(".rail-account").click();
  const response = page.waitForResponse(response => response.request().method() === "POST" && new URL(response.url()).pathname === "/_arkret/gate/account/logout");
  await accountPage(page).getByRole("button", {name:"Switch accounts", exact:true}).click();
  await page.getByRole("button", {name:"Manage accounts", exact:true}).click();
  await byClass(page, "account-page-sign-out-all").click();
  expect((await response).status()).toBe(200);
  await expect(page).toHaveURL(/\/login(?:[?#]|$)/);
  await expect(byClass(page, "auth-panel")).toBeVisible();
  await page.reload();
  await expect(byClass(page, "auth-panel")).toBeVisible();
  await expect(byClass(page, "navigation-rail")).toHaveCount(0);
  expect(runtimeErrors).toEqual([]);
});

test("mobile account information has the current session action and a return path", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  await gotoAndDismissRecovery(page, "/contacts");
  await page.locator(".rail-account").click();
  const menu = accountPage(page);
  await expect(byClass(menu, "account-current-mark")).toBeInViewport();
  await byClass(menu, "account-page-settings").click();
  await byClass(page, "settings-nav-item-account").click();
  await expect(byClass(page, "settings-account-handles")).toContainText("alice:local.host");
  const logout = byClass(page, "settings-account-sign-out");
  await logout.click({ trial: true });
  await expect(logout).toBeInViewport({ ratio: 1 });
  await byClass(page, "settings-session-card").screenshot({ path: test.info().outputPath("mobile-session.png") });
  await page.getByRole("button", { name: "Back to list", exact: true }).click();
  await expect(byClass(page, "settings-nav-item-account")).toBeVisible();
  await byClass(page, "settings-back-to-account").click();
  await expect(menu).toBeVisible();
  await byClass(page, "account-page-back").click();
  await expect(page).toHaveURL(/\/contacts$/);
});

test("settings language selector offers only English and Chinese", async ({ page }) => {
  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  await expect(byClass(page, "language-settings")).toBeVisible();
  await expect(byClass(page, "settings-language-choice")).toHaveCount(2);
  await page.getByRole("radiogroup", { name: "Theme" }).getByText("Dark", { exact: true }).click();
  await expect(page.getByRole("radio", {name:"Dark",exact:true})).toBeChecked();
  await expect(byClass(page, "inkson-root")).toHaveClass(/inkson-theme-dark/);
  await page.getByRole("radiogroup", { name: "Theme" }).getByText("Follow system", { exact: true }).click();
  await expect(page.getByRole("radio", {name:"Follow system",exact:true})).toBeChecked();

  await expect(byClass(page, "language-ar")).toHaveCount(0);
  await expect(byClass(page, "current-language")).toHaveCount(0);
  await selectLanguage(page, "zh");
  await expect(page.locator(".shell.app")).toHaveCSS("direction", "ltr");
  await expect(byClass(page, "text-direction")).toHaveCount(0);

  await page.reload({ waitUntil: "domcontentloaded" });
  await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
  await expect(page.locator(".shell.app")).toHaveCSS("direction", "ltr");
  await expect(page.locator("html")).toHaveAttribute("lang", "zh");

  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  await selectLanguage(page, "en");
  await expect(page.locator(".shell.app")).toHaveCSS("direction", "ltr");
});

test("account invite locator stays contained and follows the active locale", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/settings/account");
  await expect(byClass(page, "settings-invite-locator-url-pane")).toHaveCount(0);
  await byClass(page, "settings-invite-locator-refresh").click();
  await expect(byClass(page, "settings-invite-locator-url")).not.toHaveValue("");

  const share = byClass(page, "settings-invite-locator-url-pane");
  const qr = byClass(page, "settings-invite-locator-qr");
  const qrPane = share.locator(".qr-share-qr-pane");
  const urlPane = share.locator(".qr-share-url-pane");

  await page.setViewportSize({ width: 1565, height: 858 });
  const wideQrBox = await qr.boundingBox();
  const wideQrPaneBox = await qrPane.boundingBox();
  const wideUrlPaneBox = await urlPane.boundingBox();
  expect(wideQrBox).not.toBeNull();
  expect(wideQrPaneBox).not.toBeNull();
  expect(wideUrlPaneBox).not.toBeNull();
  expect(wideQrBox!.x).toBeGreaterThanOrEqual(wideQrPaneBox!.x);
  expect(wideQrBox!.x + wideQrBox!.width).toBeLessThanOrEqual(
    wideQrPaneBox!.x + wideQrPaneBox!.width + 1,
  );
  expect(wideUrlPaneBox!.x).toBeGreaterThanOrEqual(
    wideQrPaneBox!.x + wideQrPaneBox!.width - 1,
  );

  await page.setViewportSize({ width: 640, height: 900 });
  await expect.poll(() => share.evaluate(node => {
    const qr = node.querySelector(".qr-share-qr-pane")!.getBoundingClientRect();
    const link = node.querySelector(".qr-share-url-pane")!.getBoundingClientRect();
    return link.top - qr.bottom;
  })).toBeGreaterThanOrEqual(-1);

  await page.setViewportSize({ width: 1565, height: 858 });
  await gotoAndDismissRecovery(page, "/settings/theme");
  await selectLanguage(page, "zh");
  await gotoAndDismissRecovery(page, "/settings/account");
  await byClass(page, "settings-invite-locator-refresh").click();
  await expect(byClass(page, "topbar-context-title")).toHaveText("设置");
  await expect(byClass(page, "sidebar")).toContainText("主页");
  await expect(byClass(page, "realm-tabs").getByRole("button", { name: "协作", exact: true })).toBeVisible();
  await expect(byClass(page, "realm-tabs").getByRole("button", { name: "联系人", exact: true })).toBeVisible();
  await expect(byClass(page, "sidebar").getByRole("textbox", { name: "搜索 Realm", exact: true })).toBeVisible();
  await expect(byClass(page, "sidebar-search-placeholder")).toHaveText("搜索 Realm");
  await expect(byClass(page, "settings-avatar-card")).toContainText("账号身份");
  await expect(byClass(page, "settings-invite-locator-card")).toContainText(
    "安全邀请链接",
  );
  await expect(byClass(page, "settings-invite-locator-card")).toContainText(
    "15 分钟后过期",
  );
  await expect(byClass(page, "settings-invite-locator-card")).toContainText(
    "扫描二维码",
  );
  await expect(byClass(page, "settings-invite-locator-card")).toContainText(
    "或使用此链接",
  );
  await expect(byClass(page, "settings-invite-locator-card")).toContainText(
    "复制链接",
  );
});

test("settings avatar upload fails closed before profile publication without durable authority", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/settings/account");
  await expect(byClass(page, "settings-avatar-card")).toBeVisible();
  await expect(byClass(page, "settings-avatar-input")).toHaveAccessibleName("Upload new avatar");
  await expect(byClass(page, "settings-avatar-input")).toBeVisible();
  await expect(page.locator('input[type="file"]:visible')).toHaveCount(0);

  const png = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAwAAAAICAYAAADN5B7xAAAAy0lEQVR4nBXLIRXEMBBAwRURHBwRK6I4OCJWRHFwRXwRxcH18u/d8IkIbIEjMAOvwBVYgXfgE0jgG/gFRnRsHUfH7Hh1XB2r493x6UjHt+PX/yGxJY7ETLwSV2Il3olPIolv4pf/MLFNHBNz4jVxTayJ98RnIhPfid/8h8JWOAqz8CpchVV4Fz6FFL6FX/3DxrZxbMyN18a1sTbeG5+NbHw3fvsfwAYOMMELXGCBN/iAgC/48Q8H28FxMA9eB9fBOngffA5y8D34HfwBl3vzwZTfUBgAAAAASUVORK5CYII=",
    "base64",
  );
  await chooseImage(page, byClass(page, "settings-avatar-input"), {
    name: "avatar.png",
    mimeType: "image/png",
    buffer: png,
  });

  await expect(byClass(page, "settings-avatar-crop-stage")).toBeVisible();
  const zoom = page.getByRole("slider", { name: "Zoom", exact: true });
  await zoom.press("Home");
  for (let step = 0; step < 10; step += 1) await zoom.press("ArrowRight");
  await expect(zoom).toHaveAttribute("aria-valuenow", "150");

  const uploadRequest = page.waitForRequest("**/_arkret/self/blob/upload");
  let profileRequests = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/_arkret/self/account/profile") {
      profileRequests += 1;
    }
  });
  await byClass(page, "settings-avatar-crop-save").click();

  const upload = await uploadRequest;
  expect(upload.headers()["content-type"]).toContain("multipart/form-data");
  expect(upload.postDataBuffer()?.length ?? 0).toBeGreaterThan(100);
  expect(upload.postData() ?? "").toContain("Content-Type: image/jpeg");

  await expect(byClass(page, "settings-avatar-card")).toContainText(
    "profile update requires durable accepted PCR authority evidence",
  );
  expect(profileRequests).toBe(0);
  // The former Dialog shell had zero height despite its fixed surface being
  // visible. Preserve the actual retry draft rather than that false positive.
  await expect(byClass(page, "settings-avatar-crop-dialog")).toBeVisible();
  await expect(byClass(page, "settings-avatar-source-size")).toContainText("12 x 8");
  await expect(zoom).toHaveAttribute("aria-valuenow", "150");
  await expect(byClass(page, "settings-avatar-crop-save")).toBeEnabled();
  await assertAvatarCropPaint(page);
});

test("avatar file replacement and cancellation ignore late reads", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/settings/account");
  // Hold the official host's bounded Blob read, without replacing its FileToken
  // or synthesizing a file-control result.
  await page.evaluate(() => {
    const original = Blob.prototype.arrayBuffer;
    const originalSlice = Blob.prototype.slice;
    const delayed = new WeakSet<Blob>();
    const pending: Array<() => Promise<void>> = [];
    (window as any).__avatarReads = pending;
    Blob.prototype.slice = function (start, end, contentType) {
      const slice = originalSlice.call(this, start, end, contentType);
      if ((this instanceof File && this.name.startsWith("delayed-")) || delayed.has(this)) delayed.add(slice);
      return slice;
    };
    Blob.prototype.arrayBuffer = function () {
      if (!delayed.has(this)) return original.call(this);
      const blob = this;
      return new Promise<ArrayBuffer>((resolve, reject) => {
        pending.push(async () => {
          try { resolve(await original.call(blob)); } catch (error) { reject(error); }
        });
      });
    };
  });
  const png = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
    "base64",
  );
  const input = byClass(page, "settings-avatar-input");
  await chooseImage(page, input, { name: "delayed-invalid.png", mimeType: "image/png", buffer: Buffer.from("invalid image") });
  await expect(byClass(page, "settings-avatar-read-cancel")).toBeVisible();
  await chooseImage(page, input, { name: "replacement.png", mimeType: "image/png", buffer: png });
  await expect(byClass(page, "settings-avatar-source-size")).toContainText("1 x 1");
  const progress = byClass(page, "settings-avatar-controls").locator(":scope > .write-status");
  const latestStatus = await progress.textContent();
  await page.evaluate(() => (window as any).__avatarReads.shift()());
  // Allow the host reply and the following presentation frame to settle.
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(byClass(page, "settings-avatar-source-size")).toContainText("1 x 1");
  await expect(progress).toHaveText(latestStatus!);
  await byClass(page, "settings-avatar-crop-cancel").click();

  await chooseImage(page, input, { name: "delayed-cancel.png", mimeType: "image/png", buffer: png });
  await expect(byClass(page, "settings-avatar-read-cancel")).toBeVisible();
  await byClass(page, "settings-avatar-read-cancel").click();
  await page.evaluate(() => (window as any).__avatarReads.shift()());
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(byClass(page, "settings-avatar-crop-editor")).toHaveCount(0);
  await expect(progress).toHaveCount(0);

  await chooseImage(page, input, { name: "fresh.png", mimeType: "image/png", buffer: png });
  await expect(byClass(page, "settings-avatar-crop-stage")).toBeVisible();
  // Replay the original inline declarations on this DOM. Computed appearance
  // must match the extracted feature classes, including tokens and cascade.
  const replay = await page.evaluate(() => {
    const probes: Array<[string, string, string[]]> = [
      [".settings-avatar-crop-dialog", "position: fixed; left: 50%; top: 50%; transform: translate(-50%, -50%); z-index: var(--layer-modal, 300); display: grid; grid-template-columns: repeat(auto-fit, minmax(min(220px, 100%), 1fr)); gap: 16px; align-items: center; width: min(640px, calc(100vw - 32px)); max-height: calc(100vh - 48px); overflow: auto; padding: 18px; border: 1px solid var(--border, #333); border-radius: var(--radius-lg, 12px); background: var(--surface-solid, var(--surface, #1a1d22)); box-shadow: 0 0 0 9999px rgba(20, 22, 30, 0.55), var(--shadow-lg, 0 24px 56px rgba(0, 0, 0, 0.22));", ["position", "left", "top", "transform", "z-index", "display", "grid-template-columns", "gap", "align-items", "width", "max-height", "overflow", "padding", "border", "border-radius", "background-color", "box-shadow"]],
      [".settings-avatar-crop-stage", "position: relative; width: min(180px, 70vw); aspect-ratio: 1; justify-self: center; border-radius: 50%; overflow: hidden; border: 1px solid var(--border-default, #333); background: var(--bg-elevated, #1a1d22);", ["position", "width", "aspect-ratio", "justify-self", "border-radius", "overflow", "border", "background-color"]],
      [".settings-avatar-crop-controls", "display: grid; gap: 10px;", ["display", "gap"]],
    ];
    return probes.map(([selector, legacy, properties]) => {
      const element = document.querySelector<HTMLElement>(selector)!;
      const before = properties.map((property) => getComputedStyle(element).getPropertyValue(property));
      const saved = element.getAttribute("style");
      element.style.cssText += legacy;
      const after = properties.map((property) => getComputedStyle(element).getPropertyValue(property));
      if (saved === null) element.removeAttribute("style"); else element.setAttribute("style", saved);
      return { selector, before, after };
    });
  });
  for (const probe of replay) expect(probe.after, probe.selector).toEqual(probe.before);
  // Typed bounds and the former CSS transform use different declarations;
  // compare their actual image paint against the same crop/viewport geometry.
  await assertAvatarCropPaint(page);
  // The official host owns the hidden chooser input. Its public button and
  // trusted chooser path replace the former app-owned hidden-input CSS probe.
  await expect(input).toBeVisible();
  await expect(page.locator('input[type="file"]:visible')).toHaveCount(0);
  // Invalid replacement must discard the previous valid crop.
  await chooseImage(page, byClass(page, "settings-avatar-replace-input"), { name: "invalid.png", mimeType: "image/png", buffer: Buffer.from("invalid image") });
  await expect(byClass(page, "settings-avatar-crop-editor")).toHaveCount(0);
  await expect(progress).not.toHaveText(latestStatus!);

});

test("light theme renders the sidebar with light navigation colors", async ({ page }) => {
  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  const light = page.getByRole("radio", { name: "Light", exact: true });
  const group = page.getByRole("radiogroup", { name: "Theme" });
  await group.getByText("Light", { exact: true }).click();
  await expect(light).toBeChecked();
  await expect(byClass(page, "inkson-root")).toHaveClass(/inkson-theme-light/);

  const navigation = page.locator(".navigation-rail");
  const lightColor = await navigation.evaluate(element => getComputedStyle(element).backgroundColor);
  await group.getByText("Dark", { exact: true }).click();
  await expect(navigation).not.toHaveCSS("background-color", lightColor);
});

test("settings theme supports keyboard selection and keeps the manual choice after reload", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await gotoAndDismissRecovery(page, "/settings/theme");
  const system = page.getByRole("radio", { name: "Follow system", exact: true });
  await expect(system).toBeChecked();
  await expect(byClass(page, "inkson-root")).toHaveClass(/inkson-theme-dark/);
  await expect(byClass(page, "theme-toggle-button")).toHaveCount(0);

  await system.focus();
  await page.keyboard.press("Home");
  const light = page.getByRole("radio", { name: "Light", exact: true });
  await expect(light).toBeChecked();
  await expect(light).toBeFocused();
  await expect(byClass(page, "theme-effective-description")).toHaveCount(0);
  await expect(byClass(page, "inkson-root")).toHaveClass(/inkson-theme-light/);
  await page.reload();
  await expect(light).toBeChecked();
  await expect(byClass(page, "inkson-root")).toHaveClass(/inkson-theme-light/);
});

test("settings reads its signed own Station directory and refuses provider-only actions", async ({ page }) => {
  const providerPosts: string[] = [];
  page.on("request", request => {
    if (request.method() === "POST" && new URL(request.url()).pathname.startsWith("/_arkret/open/mimi/")) {
      providerPosts.push(request.url());
    }
  });
  await gotoAndDismissRecovery(page, "/settings/mimi");
  await expect(byClass(page, "mimi-interop-panel")).toBeVisible();
  await byClass(page, "mimi-refresh-directory").click();
  await expect(byClass(page, "mimi-directory-result")).toContainText("mimi://mimi.example.com");
  await expect(byClass(page, "mimi-submit-message")).toHaveCount(0);
  for (const feature of ["submit_message", "identifier_query", "proxy_download"]) {
    await expect(byClass(page, "mimi-directory-result")).toContainText(feature);
  }
  // mimi-interop section 5 requires a provider Service signer. A user session
  // cannot substitute for it, even when the directory advertises the feature.
  for (const [button, receipt] of [
    ["mimi-identifier-query", "mimi-query-receipt"],
    ["mimi-proxy-download", "mimi-proxy-receipt"],
  ]) {
    await byClass(page, button).click();
    await expect(byClass(page, receipt)).toContainText("failed:");
    await expect(byClass(page, button)).toBeEnabled();
  }
  expect(providerPosts).toEqual([]);
});

test("a pending directory read preserves independent provider refusals and ignores duplicate clicks", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/settings/mimi");
  let releaseDirectory!: () => void;
  const heldDirectory = new Promise<void>((resolve) => { releaseDirectory = resolve; });
  let directoryRequests = 0;
  await page.route("**/_arkret/open/mimi/provider-directory", async route => {
    directoryRequests += 1;
    await heldDirectory;
    await route.fallback();
  });
  try {
    await byClass(page, "mimi-refresh-directory").click();
    await expect.poll(() => directoryRequests).toBe(1);
    await expect(byClass(page, "mimi-refresh-directory")).toBeDisabled();
    await byClass(page, "mimi-refresh-directory").evaluate(element => (element as HTMLElement).click());
    const receipts = new Map<string, string>();
    for (const [button, receipt] of [
      ["mimi-identifier-query", "mimi-query-receipt"],
      ["mimi-proxy-download", "mimi-proxy-receipt"],
    ]) {
      await expect(byClass(page, button)).toBeEnabled();
      await byClass(page, button).click();
      await expect(byClass(page, receipt)).toContainText("failed:");
      receipts.set(receipt, (await byClass(page, receipt).textContent())!);
    }
    releaseDirectory();
    await expect(byClass(page, "mimi-directory-result")).toContainText("mimi://mimi.example.com");
    await expect(byClass(page, "mimi-refresh-directory")).toBeEnabled();
    for (const [receipt, text] of receipts) await expect(byClass(page, receipt)).toHaveText(text);
    expect(directoryRequests).toBe(1);
  } finally {
    releaseDirectory();
  }
});

test("account settings split account/server info and surface Agents", async ({ page }) => {
  await writeSessionGrantInjection(page);
  await seedLocalRecoveryKeyMetadata(page);
  await dismissBlockingRecoveryModal(page);

  // Account information is its own section (identity + invite locator).
  await gotoAndDismissRecovery(page, "/settings/account");
  await expect(byClass(page, "settings-page")).toBeVisible({ timeout: 120_000 });
  await expect(byClass(page, "settings-nav-item-account")).toHaveAttribute("aria-current", "page");
  await expect(byClass(page, "settings-avatar-card")).toBeVisible();
  await expect(byClass(page, "settings-account-did")).toHaveText(
    CURRENT_PRINCIPAL_CORE_ID,
  );
  await expect(byClass(page, "settings-account-did")).not.toHaveText("@alice:local.host");
  await byClass(page, "settings-invite-locator-refresh").click();
  const inviteLocatorUrl = byClass(page, "settings-invite-locator-url");
  const inviteLocatorQr = byClass(page, "settings-invite-locator-qr");
  const inviteLocatorUrlPane = byClass(page, "settings-invite-locator-url-pane");
  await expect(inviteLocatorUrl).toHaveJSProperty("tagName", "TEXTAREA");
  await expect(inviteLocatorUrl).toHaveCSS("white-space", "pre-wrap");
  await expect(inviteLocatorUrl).not.toHaveValue("");
  const qrBox = await inviteLocatorQr.boundingBox();
  const urlPaneBox = await inviteLocatorUrlPane.boundingBox();
  expect(qrBox).not.toBeNull();
  expect(urlPaneBox).not.toBeNull();
  expect(urlPaneBox!.width).toBeGreaterThan(0);
  expect(urlPaneBox!.height).toBeGreaterThan(0);
  await page.setViewportSize({ width: 640, height: 900 });
  await expect(inviteLocatorQr).toBeVisible();
  await expect(inviteLocatorUrlPane).toBeVisible();
  const narrowOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(narrowOverflow).toBeLessThanOrEqual(1);
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect(byClass(page, "settings-nav-item-recovery")).toBeVisible();
  const accountCardLayout = await page.evaluate(() => {
    const profile = document.querySelector<HTMLElement>(".settings-profile-fields");
    const displayName = document.querySelector<HTMLInputElement>(
      ".settings-profile-display-name input",
    );
    const displayNameLabel = displayName?.closest(".form-field")?.querySelector<HTMLElement>(".sapid-field-label");
    const biography = document.querySelector<HTMLTextAreaElement>(".settings-profile-biography textarea");
    const avatar = document.querySelector<HTMLElement>(".settings-avatar-actions");
    const identity = document.querySelector<HTMLElement>(".settings-account-identity-grid");
    if (!profile || !displayName || !displayNameLabel || !biography || !avatar || !identity) {
      return null;
    }
    const profileBox = profile.getBoundingClientRect();
    const displayNameBox = displayName.getBoundingClientRect();
    const displayNameLabelBox = displayNameLabel.getBoundingClientRect();
    const bioBox = biography.getBoundingClientRect();
    const avatarBox = avatar.getBoundingClientRect();
    const identityBox = identity.getBoundingClientRect();
    return {
      profileColumn: getComputedStyle(profile).gridColumnStart,
      avatarColumn: getComputedStyle(avatar).gridColumnStart,
      identityColumn: getComputedStyle(identity).gridColumnStart,
      profileLeft: profileBox.left,
      avatarRight: avatarBox.right,
      identityLeft: identityBox.left,
      identityTop: identityBox.top,
      profileBottom: profileBox.bottom,
      displayNameLeft: displayNameBox.left,
      bioLeft: bioBox.left,
      labelHeight: displayNameLabelBox.height,
      labelLineHeight: Number.parseFloat(getComputedStyle(displayNameLabel).lineHeight),
    };
  });
  expect(accountCardLayout).not.toBeNull();
  expect(accountCardLayout!.profileColumn).toBe("2");
  expect(accountCardLayout!.avatarColumn).toBe("1");
  expect(accountCardLayout!.identityColumn).toBe("2");
  expect(accountCardLayout!.profileLeft).toBeGreaterThanOrEqual(accountCardLayout!.avatarRight);
  expect(accountCardLayout!.identityLeft).toBe(accountCardLayout!.profileLeft);
  expect(accountCardLayout!.identityTop).toBeGreaterThanOrEqual(accountCardLayout!.profileBottom);
  expect(accountCardLayout!.displayNameLeft).toBe(accountCardLayout!.bioLeft);
  expect(accountCardLayout!.labelHeight).toBeLessThanOrEqual(
    accountCardLayout!.labelLineHeight + 1,
  );

  // Read-only connection information lives with the client details.
  await byClass(page, "settings-nav-item-about").click();
  await expect(page).toHaveURL(/\/settings\/about(?:\?filter=)?$/);
  await expect(byClass(page, "transport-invariant")).toBeVisible();

  // My Agents has its own primary navigation entry and
  // exposes the participation policy editor.
  let agentListRequests = 0;
  page.on("request", (request) => {
    if (
      request.method() === "GET" &&
      new URL(request.url()).pathname === "/_arkret/self/agents"
    ) {
      agentListRequests += 1;
    }
  });
  await byClass(page, "rail-agents").click();
  await expect(page).toHaveURL(/\/agents(?:\?filter=)?$/);
  await expect(byClass(page, "agent-admin")).toBeVisible();
  await expect(byClass(page, "agent-admin-list").getByText(/\d+ shown/)).toHaveCount(0);
  await expect(byClass(page, "agent-admin-toggle-inactive-button")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-filter-all").getByRole("radio")).toBeChecked();
  await expect(byClass(page, "agent-admin-filter-active")).toBeVisible();
  await expect(byClass(page, "agent-admin-filter-paused")).toBeVisible();
  await expect(byClass(page, "agent-admin-filter-deactivated")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-row")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-row").filter({ hasText: "deactivated" })).toHaveCount(0);
  await byClass(page, "agent-admin-filter-paused").click();
  await expect(page).toHaveURL(/\/agents\?filter=paused$/);
  await byClass(page, "agent-admin-filter-all").click();
  await expect(page).toHaveURL(/\/agents\?filter=all$/);
  await expect.poll(() => agentListRequests, { timeout: 5_000 }).toBe(1);
  await page.waitForTimeout(750);
  expect(agentListRequests).toBe(1);
  await byClass(page, "agent-admin-create-open-button").click();
  await expect(agentCreation(page)).toBeVisible();
  await expect(agentCreation(page).getByRole("textbox")).toHaveCount(1);
  await expect(byClass(page, "agent-admin-provision-display-name")).toHaveCount(0);
  await expect(agentCreation(page).locator(".avatar-uploader")).toBeVisible();
  await expect(byClass(page, "agent-admin-provision-button")).toBeDisabled();
  await byClass(page, "agent-admin-provision-agent-slug").getByRole("textbox").fill("Summary");
  await expect(byClass(page, "agent-admin-provision-agent-slug").getByRole("textbox")).toHaveValue("summary");
  const preview = agentCreation(page).locator(".avatar-uploader-preview .generated-avatar");
  await expect(preview).toHaveClass(
    /generated-avatar/,
  );
  await expect(preview).toHaveAttribute(
    "aria-label",
    "Generated avatar for summary",
  );
  await expect(preview.locator("svg")).toBeVisible();
  const agentAvatarPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAwAAAAICAYAAADN5B7xAAAAy0lEQVR4nBXLIRXEMBBAwRURHBwRK6I4OCJWRHFwRXwRxcH18u/d8IkIbIEjMAOvwBVYgXfgE0jgG/gFRnRsHUfH7Hh1XB2r493x6UjHt+PX/yGxJY7ETLwSV2Il3olPIolv4pf/MLFNHBNz4jVxTayJ98RnIhPfid/8h8JWOAqz8CpchVV4Fz6FFL6FX/3DxrZxbMyN18a1sTbeG5+NbHw3fvsfwAYOMMELXGCBN/iAgC/48Q8H28FxMA9eB9fBOngffA5y8D34HfwBl3vzwZTfUBgAAAAASUVORK5CYII=",
    "base64",
  );
  await chooseImage(page, byClass(page, "agent-admin-avatar-input"), {
    name: "agent-avatar.png",
    mimeType: "image/png",
    buffer: agentAvatarPng,
  });
  await expect(agentCreation(page).locator(".avatar-crop-editor")).toBeVisible();
  const agentAvatarUpload = page.waitForRequest("**/_arkret/self/blob/upload");
  await agentCreation(page).locator(".avatar-crop-editor").getByRole("button", { name: "Save avatar", exact: true }).click();
  await agentAvatarUpload;
  await expect(agentCreation(page).locator(".avatar-crop-editor")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-provision-button")).toBeEnabled();
  const scrollLayout = await page.evaluate(() => {
    const root = document.documentElement;
    const realm = document.querySelector(".realm-body") as HTMLElement | null;
    const settingsContent = document.querySelector(
      ".settings-page .settings-content-column",
    ) as HTMLElement | null;
    const detailPane = document.querySelector(".agent-admin-detail-content") as HTMLElement | null;
    if (realm) {
      realm.scrollTop = 200;
    }
    if (detailPane) {
      detailPane.scrollTop = 200;
    }
    return {
      rootOverflowY: getComputedStyle(root).overflowY,
      bodyOverflowY: getComputedStyle(document.body).overflowY,
      viewportScrollbarGap: window.innerWidth - root.clientWidth,
      detailOverflowY: detailPane ? getComputedStyle(detailPane).overflowY : null,
      detailScrollTop: detailPane?.scrollTop ?? 0,
      settingsContentOverflowY: settingsContent
        ? getComputedStyle(settingsContent).overflowY
        : null,
      settingsContentScrollTop: settingsContent?.scrollTop ?? 0,
      realmOverflowY: realm ? getComputedStyle(realm).overflowY : null,
      realmScrollTop: realm?.scrollTop ?? 0,
    };
  });
  await test.info().attach("agent-creation-scroll-layout", { body: JSON.stringify(scrollLayout, null, 2), contentType: "application/json" });
  expect(scrollLayout.rootOverflowY).toBe("hidden");
  expect(scrollLayout.bodyOverflowY).toBe("hidden");
  expect(scrollLayout.viewportScrollbarGap).toBe(0);
  expect(scrollLayout.realmOverflowY).toBe("hidden");
  expect(scrollLayout.realmScrollTop).toBe(0);
  expect(scrollLayout.settingsContentOverflowY).toBeNull();
  expect(scrollLayout.settingsContentScrollTop).toBe(0);
  expect(scrollLayout.detailOverflowY).toBe("auto");
  expect(scrollLayout.detailScrollTop).toBeGreaterThan(0);
  const presetLists = agentCreation(page).locator(".agent-admin-preset-list");
  await expect(presetLists.nth(0).locator(".agent-admin-preset-row")).toHaveCount(5);
  await expect(presetLists.nth(1).locator(".agent-admin-preset-row")).toHaveCount(5);
  const serviceScopeCheckboxes = presetLists.nth(1).getByRole("checkbox");
  await expect(serviceScopeCheckboxes).toHaveCount(5);
  for (let index = 0; index < 4; index += 1) {
    await expect(serviceScopeCheckboxes.nth(index)).toBeChecked();
  }
  await expect(serviceScopeCheckboxes.nth(4)).not.toBeChecked();
  let provisionRequests = 0;
  page.on("request", (request) => {
    if (
      request.method() === "POST" &&
      new URL(request.url()).pathname === "/_arkret/self/agents"
    ) {
      provisionRequests += 1;
    }
  });
  await byClass(page, "agent-admin-provision-button").click();
  await expect(agentLastOperation(page)).toContainText(
    "this device has no controller authority pair",
  );
  expect(provisionRequests).toBe(0);
  await expect(agentCreation(page)).toBeVisible();
});

async function confirmAssistantDeactivation(page: import("@playwright/test").Page) {
  await gotoAndDismissRecovery(page, "/agents?filter=all");
  await byClass(page, "agent-admin-row").filter({ hasText: "assistant" }).click();
  await byClass(page, "agent-admin-deactivate-button").click();
  await byClass(page, "agent-admin-deactivate-confirm-input").getByRole("textbox").fill("DEACTIVATE");
}

test("agent deactivation submits controller-signed lifecycle without revoke bundles", async ({ page }) => {
  await confirmAssistantDeactivation(page);
  const responsePromise = page.waitForResponse((response) =>
    response.request().method() === "POST" &&
    new URL(response.url()).pathname === "/_arkret/self/events" && response.request().postDataJSON()?.event?.kind === "ak.self.agent.deactivate",
  );
  await byClass(page, "agent-admin-deactivate-confirm-button").click();
  const response = await responsePromise;
  expect(response.status()).toBe(200);
  const body = response.request().postDataJSON();
  expect(Object.keys(body).sort()).toEqual(["event"]);
  expect(body.authorization_lease).toBeUndefined();
  expect(body.control_proposal_ack).toBeUndefined();
  const proof = body.event.producer_proof;
  expect(proof.kind).toBe("detached_jws");
  expect(proof.verification_method).toBe(
    `${CURRENT_PRINCIPAL_DID}#ak:device:01964137-0000-7000-8000-0000000000a1`,
  );
  expect(proof.event_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  const [protectedHeader, detachedPayload, signature] = proof.jws.split(".");
  expect(JSON.parse(Buffer.from(protectedHeader, "base64url").toString())).toEqual({
    alg: "Ed25519",
  });
  expect(detachedPayload).toBe("");
  expect(Buffer.from(signature, "base64url")).toHaveLength(64);
  expect(body.event.actor_id).toEqual({
    kind: "account",
    account_id: CURRENT_ASSISTANT_ACCOUNT_ID,
  });
  expect(body.event.executed_by).toEqual(CURRENT_ACCOUNT_ACTOR_ID);
  expect(body.event.scope_ref).toEqual({
    kind: "realm",
    realm_id: CURRENT_ASSISTANT_PCR,
  });
  expect(body.event.payload).toMatchObject({
    transition: "deactivate", previous_status: "active", reason: "controller_deactivated",
  });
  const outcome = await response.json();
  expect(outcome).toMatchObject({ status: "committed", commit: { event_ref: body.event.event_id } });
  await expect(agentLastOperation(page)).toHaveText("Agent deactivated permanently.");
  await expect(byClass(page, "agent-admin-deactivate-modal")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-deactivate-button")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-row").filter({ hasText: "assistant" })).toHaveCount(0);
  // Ordinary filters intentionally remove terminal Agents. Inspect the newly
  // deactivated Agent through the existing audit deep link, then select it.
  await gotoAndDismissRecovery(page, "/agents?filter=deactivated");
  const terminalRow = byClass(page, "agent-admin-row").filter({ hasText: "assistant" });
  await expect(terminalRow).toContainText("Deactivated");
  await terminalRow.click();
  await expect(terminalAgentNote(page)).toBeVisible();
  await expect(byClass(page, "agent-admin-enabled-switch")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-deactivate-button")).toHaveCount(0);
});

for (const [binding, message] of [
  ["missing", "Agent key binding is unavailable"],
  ["mismatched", "Agent key binding does not match the selected Agent and controller"],
] as const) {
  test(`agent deactivation rejects ${binding} key binding without submission`, async ({ page }) => {
    await confirmAssistantDeactivation(page);
    let deactivateRequests = 0;
    page.on("request", (request) => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/_arkret/self/events" && request.postDataJSON()?.event?.kind === "ak.self.agent.deactivate") {
        deactivateRequests += 1;
      }
    });
    await byClass(page, "agent-admin-deactivate-confirm-button").click();
    await expect(agentLastOperation(page)).toContainText(message);
    expect(deactivateRequests).toBe(0);
    await expect(byClass(page, "agent-admin-deactivate-modal")).toBeVisible();
    await expect(byClass(page, "agent-admin-deactivate-confirm-button")).toBeEnabled();
  });
}

test("deactivated Agents are available only through the audit deep link", async ({
  page,
}) => {
  await gotoAndDismissRecovery(page, "/agents?filter=deactivated");
  await expect(page).toHaveURL(/\/agents\?filter=deactivated$/);
  await expect(byClass(page, "agent-admin")).toBeVisible();
  await expect(byClass(page, "agent-admin-filter-deactivated")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-row")).toHaveCount(1);
  await expect(byClass(page, "agent-admin-row")).toContainText("deactivated");
  await expect(byClass(page, "agent-admin-row")).not.toContainText("Deactivated Agent");
  await expect(byClass(page, "agent-admin-row")).toContainText("Deactivated");
  await expect(byClass(page, "agent-state-badge")).toHaveCount(0);
  await expect(terminalAgentNote(page)).toBeVisible();
});

test("Agent lifecycle keeps its switch at the end of the row on wide and narrow screens", async ({ page }) => {
  await gotoAndDismissRecovery(page, "/agents");
  await byClass(page, "agent-admin-row").filter({ hasText: "assistant" }).click();
  const row = byClass(page, "agent-admin-lifecycle-toggle-row");
  for (const width of [1077, 390]) {
    await page.setViewportSize({ width, height: 810 });
    await expect(row.getByRole("switch")).toBeVisible();
    await expect.poll(() => row.evaluate((element) => {
      const style = getComputedStyle(element);
      const rightEdge = element.getBoundingClientRect().right
        - parseFloat(style.paddingRight) - parseFloat(style.borderRightWidth);
      const track = element.querySelector(".sapid-switch-track")!.getBoundingClientRect();
      const title = element.querySelector(".agent-admin-section-title")!.getBoundingClientRect();
      return title.right <= track.left && Math.abs(track.right - rightEdge) <= 1;
    })).toBe(true);
  }
});

test("active Agents never expose stale pairing credentials", async ({ page }) => {
  await writeSessionGrantInjection(page);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissBlockingRecoveryModal(page);

  await gotoAndDismissRecovery(page, "/agents");
  await expect(byClass(page, "agent-admin")).toBeVisible();

  await byClass(page, "agent-admin-row").filter({ hasText: "assistant" }).click();
  await expect(byClass(page, "agent-admin-enabled-switch").getByRole("switch")).toBeVisible();
  await expect(byClass(page, "agent-admin-pairing-card")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-pairing-qr")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-pairing-url")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-renew-pairing-button")).toHaveCount(0);

  // Two orthogonal axes (key-management.md §3.6.1): the derived runtime
  // readiness badge shows Ready, and an active keyed agent can replace its
  // runtime directly — the forced-pause gate and its guidance are gone.
  await expect(byClass(page, "agent-admin-runtime-state-badge")).toContainText("Ready");
  await expect(byClass(page, "agent-admin-replace-runtime-guidance")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-replace-runtime-button")).toBeVisible();

  // Replace runtime asks for explicit confirmation stating the atomic-revoke
  // fact; the lifecycle switch is never interlocked with the open replacement.
  await byClass(page, "agent-admin-replace-runtime-button").click();
  await expect(byClass(page, "agent-admin-replace-runtime-confirm")).toContainText(
    "atomically revokes",
  );
  await expect(byClass(page, "agent-admin-enabled-switch").getByRole("switch")).toBeEnabled();

  const renewRequestPromise = page.waitForRequest(
    (request) =>
      request.method() === "POST" &&
      new URL(request.url()).pathname.endsWith("/renew-pairing"),
  );
  await byClass(page, "agent-admin-replace-runtime-confirm-button").click();
  await renewRequestPromise;
  await expect(byClass(page, "agent-admin-pairing-card")).toBeVisible();
  // Lifecycle intent is preserved: the agent stays active with no forced pause
  // and no resume, while the replacement handle is open.
  await expect(byClass(page, "agent-admin-enabled-switch").getByRole("switch")).toBeChecked();
  await expect(byClass(page, "agent-admin-enabled-switch").getByRole("switch")).toBeEnabled();
});

test("expired Agent pairing renews in place with a fresh handle", async ({ page }) => {
  await writeSessionGrantInjection(page);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissBlockingRecoveryModal(page);

  await gotoAndDismissRecovery(page, "/agents");
  await expect(byClass(page, "agent-admin")).toBeVisible();
  await byClass(page, "agent-admin-row").filter({ hasText: "summary" }).click();
  await expect(byClass(page, "agent-admin-pairing-card")).toBeVisible();
  await expect(byClass(page, "agent-admin-pairing-card")).toContainText("Expired");
  await expect(byClass(page, "agent-admin-pairing-bootstrap-json")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-runtime-key-request-json")).toHaveCount(0);
  await expect(byClass(page, "agent-admin-pairing-card").locator("pre, code")).toHaveCount(0);
  await expect(expiredPairingMessage(page)).toContainText(
    /pair again/i,
  );

  // Pair again renews pairing on the SAME agent: no create form, no
  // replacement principal, and the card returns to awaiting a runtime with a fresh
  // QR + deep link carrying the renewed handle.
  await byClass(page, "agent-admin-renew-pairing-button").click();
  await expect(agentCreation(page)).toHaveCount(0);
  await expect(byClass(page, "agent-admin-pairing-card")).toContainText("Awaiting runtime");
  await expect(expiredPairingMessage(page)).toHaveCount(0);
  await expect(byClass(page, "agent-admin-pairing-qr")).toBeVisible();
  await expect(byClass(page, "agent-admin-pairing-url")).not.toHaveValue("");
  await expect(
    byClass(page, "agent-admin-row").filter({ hasText: "summary" }),
  ).toHaveCount(1);
  await expect(agentLastOperation(page)).toContainText("Pairing renewed");
});

test("diagnostic and preview surfaces stay behind clear user-facing states", async ({ page }) => {
  await page.goto("/directory", { waitUntil: "domcontentloaded" });
  await expect(byClass(page, "directory-panel")).toBeVisible();

  // The Garth route-evaluator adapter is wired, so /call renders the real
  // dialer; joins remain fail-closed behind evaluator-verified route material.
  await page.goto("/call", { waitUntil: "domcontentloaded" });
  await expect(byClass(page, "call-panel")).toBeVisible();
  await expect(byClass(page, "call-route-unavailable")).toHaveCount(0);
});

for (const width of [320, 1440]) {
  test(`personal settings sections fit their detail pane at ${width}px`, async ({ page }) => {
    await page.route("**/_arkret/self/consent/results", route => route.fulfill({ json: { consents: [] } }));
    await page.setViewportSize({ width, height: 800 });
    await gotoAndDismissRecovery(page, "/settings");
    const nav = page.locator(".settings-nav-list");
    await expect(nav).toBeVisible();
    const links = nav.getByRole("link");
    await expect(links.nth(1)).toHaveText("Appearance & language");
    await expect(nav.getByRole("heading")).toHaveCount(0);
    await expect(nav.locator(".settings-nav-cluster")).toHaveCount(4);
    const urls = await links.evaluateAll(items => items.map(item => item.getAttribute("href")!));
    for (const url of urls) {
      await nav.locator(`a[href="${url}"]`).click();
      await expect(page).toHaveURL(location => location.pathname === url);
      const pane = page.locator(".settings-content-column");
      await expect(pane, url).toBeVisible();
      await expect.poll(() => pane.evaluate(el => el.scrollWidth - el.clientWidth), { message: url }).toBeLessThanOrEqual(1);
      if (width === 320) await page.getByRole("button", { name: "Back to list", exact: true }).click();
    }
  });
}
