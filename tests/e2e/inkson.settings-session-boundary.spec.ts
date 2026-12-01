import { byClass } from "./strandsHarness";
import { expect, test, type Request } from "@playwright/test";
import {
  registerStrandsBeforeEach,
  gotoAndDismissRecovery,
} from "./strandsHarness";

registerStrandsBeforeEach();

test("root logout suppresses a pending settings query in the same page instance", async ({
  page,
}, testInfo) => {
  const runtimeErrors: string[] = [];
  page.on("pageerror", error => runtimeErrors.push(String(error)));
  await gotoAndDismissRecovery(page, "/settings/mimi");
  const marker = "old-session-directory-read-late-500";
  let releaseQuery!: () => void;
  const heldQuery = new Promise<void>((resolve) => { releaseQuery = resolve; });
  let queryRequest: Request | undefined;
  let responseStatus: number | undefined;
  let failureText: string | undefined;
  let fulfillError: string | undefined;
  let routeSettled = false;

  page.on("response", (response) => {
    if (response.request() === queryRequest) responseStatus = response.status();
  });
  page.on("requestfailed", (request) => {
    if (request === queryRequest) failureText = request.failure()?.errorText;
  });
  await page.route("**/_arkret/open/mimi/provider-directory", async (route) => {
    queryRequest = route.request();
    await heldQuery;
    try {
      await route.fulfill({
        status: 500,
        contentType: "application/problem+json",
        body: JSON.stringify({ type: "https://arkret.org/problems/internal_error", title: "Internal error", status: 500, detail: marker }),
      });
    } catch (error) {
      // The Settings scope can cancel its fetch during logout. Keep this
      // observable rather than pretending the canceled HTTP response completed.
      fulfillError = String(error);
    } finally {
      routeSettled = true;
    }
  });
  const timeOrigin = await page.evaluate(() => {
    const state = { observedMimiError: false, observedReceipt: false };
    // The panel begins with a localized directory placeholder, not an
    // empty string. A result must change that original content to count.
    const initialReceipt = document.querySelector(
      '.mimi-directory-result pre',
    )?.textContent;
    Object.assign(window, { __settingsLogoutWitness: state });
    const inspect = () => {
      state.observedMimiError ||= Array.from(document.querySelectorAll(".toast-body"))
        .some(toast => /MIMI request failed|MIMI 请求失败/.test(toast.textContent ?? ""));
      const receipt = document.querySelector(
        '.mimi-directory-result pre',
      );
      state.observedReceipt ||= receipt !== null && receipt.textContent !== initialReceipt;
    };
    new MutationObserver(inspect).observe(document.documentElement, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
    });
    inspect();
    return performance.timeOrigin;
  });

  // Directory reads are ordinary own-Station reads. Provider-signed POSTs
  // cannot be used as account-session requests (mimi-interop section 5).
  try {
    await byClass(page, "mimi-refresh-directory").click();
    await expect.poll(() => !!queryRequest).toBe(true);
    await expect(byClass(page, "mimi-refresh-directory")).toBeDisabled();
    // Keep the pending Settings view mounted until logout retires its session.
    await page.locator(".rail-account").click();
    const logoutResponse = page.waitForResponse(response => response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/gate/account/logout");
    await byClass(page, "account-page").getByRole("button", { name: "Switch accounts", exact: true }).click();
    await page.getByRole("button", { name: "Manage accounts", exact: true }).click();
    await page.getByRole("dialog", { name: "Manage accounts" }).getByRole("button", { name: "Sign out of all accounts", exact: true }).click();
    expect((await logoutResponse).status()).toBe(200);
    await expect(page).toHaveURL(/\/login(?:[?#]|$)/);
    await expect(byClass(page, "auth-panel")).toBeVisible();
    await expect(byClass(page, "settings-page")).toHaveCount(0);
    releaseQuery();
    await expect.poll(() => routeSettled).toBe(true);
    await expect.poll(() => responseStatus !== undefined || failureText !== undefined).toBe(true);
    if (failureText === undefined) {
      expect(fulfillError).toBeUndefined();
      expect(responseStatus).toBe(500);
    } else {
      expect(failureText).not.toBe("");
    }
    // Allow the fulfilled promise and the toast host's render cycle to run.
    await page.waitForTimeout(500);
    const witness = await page.evaluate(() => ({
      timeOrigin: performance.timeOrigin,
      state: (window as unknown as {
        __settingsLogoutWitness?: {
          observedMimiError: boolean;
          observedReceipt: boolean;
        };
      }).__settingsLogoutWitness,
    }));
    expect(witness.timeOrigin).toBe(timeOrigin);
    expect(witness.state).toEqual({ observedMimiError: false, observedReceipt: false });
    expect(runtimeErrors).toEqual([]);
    await expect(byClass(page, "auth-panel")).toBeVisible();
    await expect(byClass(page, "mimi-directory-result")).toHaveCount(0);
    await expect(byClass(page, "toast-body").filter({ hasText: /MIMI request failed|MIMI 请求失败/ })).toHaveCount(0);
    await testInfo.attach("settings-logout-network-outcome", {
      body: JSON.stringify({ responseStatus, failureText, fulfillError, samePage: true }),
      contentType: "application/json",
    });
  } finally {
    releaseQuery();
  }
});
