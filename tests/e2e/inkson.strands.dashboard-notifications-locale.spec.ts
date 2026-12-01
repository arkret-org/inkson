import { byClass } from "./strandsHarness";
import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  dismissBlockingRecoveryModal,
  openSettings,
  refreshServer,
  registerStrandsBeforeEach,
} from "./strandsHarness";

registerStrandsBeforeEach();

async function openHome(page: Page) {
  await dismissBlockingRecoveryModal(page);
  await page.locator('.navigation-rail a[href="/"]').click();
  await expect(byClass(page, "dashboard-panel")).toBeVisible();
}

async function changeLanguageAndOpenHome(page: Page, language: "en" | "zh") {
  await openSettings(page);
  await byClass(page, "settings-nav-item-theme").click();
  await byClass(page, "settings-language-choice").filter({ hasText: language === "zh" ? "中文" : "English" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", language);
  await openHome(page);
}

function notificationWrites(page: Page) {
  const writes: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path === "/_arkret/self/events" || path.endsWith("/realm-joins/prepare")) {
      writes.push(path);
    }
  });
  return writes;
}

async function notificationSource(row: Locator) {
  const source = byClass(row, "dashboard-notification-provenance");
  await expect(source).toHaveCount(1);
  const id = await source.getAttribute("id");
  expect(id).toBeTruthy();
  await expect(row).toHaveAttribute("aria-describedby", id!);
  return source;
}

test("invite preview dashboard notification defaults follow the active language", async ({ page }) => {
  const writes = notificationWrites(page);
  await refreshServer(page);
  await dismissBlockingRecoveryModal(page);
  await openHome(page);
  const invitation = byClass(page, "dashboard-notification-card").filter({ has: byClass(page, "dashboard-notification-source-kind").filter({ hasText: /^invite$/ }) });
  await expect(invitation).toHaveCount(1);
  await expect(byClass(invitation, "dashboard-notification-title")).toHaveText("Realm invite");
  const originalBody = await byClass(invitation, "dashboard-notification-body").innerText();
  const bodyMatch = /^You were invited to join (.+)\.$/.exec(originalBody);
  expect(bodyMatch).not.toBeNull();
  const realmLabel = bodyMatch![1];
  const originalId = await byClass(await notificationSource(invitation), "dashboard-notification-source-id").textContent();
  expect(originalId).toMatch(/^invite:ak:invite:/);
  const originalUnreadCount = await byClass(page, "dashboard-unread-notifications").innerText();

  for (const language of ["zh", "en"] as const) {
    await changeLanguageAndOpenHome(page, language);
    await expect(byClass(await notificationSource(invitation), "dashboard-notification-source-id")).toHaveText(originalId!);
    await expect(byClass(invitation, "dashboard-notification-source-kind")).toHaveText("invite");
    await expect(byClass(invitation, "dashboard-notification-title")).toHaveText(
      language === "zh" ? "Realm 邀请" : "Realm invite",
    );
    await expect(byClass(invitation, "dashboard-notification-body")).toHaveText(
      language === "zh" ? `你收到了加入 ${realmLabel} 的邀请。` : originalBody,
    );
    await expect(byClass(page, "dashboard-unread-notifications")).toHaveText(originalUnreadCount);
    await expect(page.locator(".pinned-notifications-open, a[href='/notifications']")).toHaveCount(0);
    await expect(byClass(page, "pinned-notifications").locator(".surface-head > .dashboard-section-title")).toHaveText(
      language === "zh" ? "通知" : "Notifications",
    );
  }
  expect(writes).toEqual([]);
});

test("dashboard notification previews stay literal across language changes", async ({ page }) => {
  const writes = notificationWrites(page);
  await refreshServer(page);
  await openHome(page);
  const message = byClass(page, "dashboard-notification-card").filter({ has: byClass(page, "dashboard-notification-source-kind").filter({ hasText: /^message$/ }) });
  await expect(message).toHaveCount(1);
  const originalId = await byClass(await notificationSource(message), "dashboard-notification-source-id").textContent();
  expect(originalId).toMatch(/^ak:notification_projection:/);
  await expect(byClass(message, "dashboard-notification-title")).toHaveText("New message");
  await expect(byClass(message, "dashboard-notification-body")).toHaveText(
    "Alice sent a message in Demo Realm",
  );
  const originalUnreadCount = await byClass(page, "dashboard-unread-notifications").innerText();

  for (const language of ["zh", "en"] as const) {
    await changeLanguageAndOpenHome(page, language);
    await expect(byClass(await notificationSource(message), "dashboard-notification-source-id")).toHaveText(originalId!);
    await expect(byClass(message, "dashboard-notification-source-kind")).toHaveText("message");
    await expect(byClass(message, "dashboard-notification-title")).toHaveText("New message");
    await expect(byClass(message, "dashboard-notification-body")).toHaveText(
      "Alice sent a message in Demo Realm",
    );
    await expect(byClass(page, "dashboard-unread-notifications")).toHaveText(originalUnreadCount);
    await expect(page.locator(".pinned-notifications-open, a[href='/notifications']")).toHaveCount(0);
  }
  expect(writes).toEqual([]);
});

test("invite preview disclosed Realms badge follows the invitation through list navigation and confirmed membership", async ({ page }) => {
  await refreshServer(page);
  await dismissBlockingRecoveryModal(page);
  const rail = byClass(page, "rail-realms");
  const badge = byClass(rail, "rail-notification-badge");
  await expect(badge).toHaveText("1");
  await rail.click();
  const card = byClass(page, "realm-invitation");
  await expect(card).toBeVisible();
  await expect(badge).toHaveText("1");
  await card.getByRole("button", { name: "Join Realm", exact: true }).click();
  await expect(card).toHaveCount(0);
  await expect(badge.filter({ hasText: /^1$/ })).toHaveCount(0);
  await expect(byClass(page, "realm-sidebar-name").filter({ hasText: "Invited Realm" }).first()).toBeVisible();
});

test("invite preview keeps the badge and enables retry when joining fails", async ({ page }) => {
  await refreshServer(page);
  const rail = byClass(page, "rail-realms");
  await rail.click();
  const card = byClass(page, "realm-invitation");
  const join = card.getByRole("button", { name: "Join Realm", exact: true });
  await join.click();
  await expect(byClass(card, "error")).toContainText("recovery_material_pending");
  await expect(join).toBeEnabled();
  await expect(byClass(rail, "rail-notification-badge")).toHaveText("1");
});

test("invite preview disclosed declining clears the badge and keeps the Realm out of the joined list", async ({ page }) => {
  await refreshServer(page);
  const rail = byClass(page, "rail-realms");
  await rail.click();
  const card = byClass(page, "realm-invitation");
  await expect(byClass(rail, "rail-notification-badge")).toHaveText("1");
  await card.getByRole("button", { name: "Decline", exact: true }).click();
  await expect(card).toHaveCount(0);
  await expect(byClass(rail, "rail-notification-badge")).toHaveCount(0);
  await expect(byClass(page, "realm-sidebar-name").filter({ hasText: "Invited Realm" })).toHaveCount(0);
});
