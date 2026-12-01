import { byClass } from "./strandsHarness";
import { expect, test } from "@playwright/test";
import { openSettings, registerStrandsBeforeEach } from "./strandsHarness";

registerStrandsBeforeEach();

for (const language of ["en", "zh"] as const) {
  test(`signed-out login preserves the publicly selected ${language} language and server input`, async ({ page }) => {
    await openSettings(page);
    await byClass(page, "settings-nav-item-theme").click();
    await byClass(page, "settings-language-choice").filter({ hasText: language === "zh" ? "中文" : "English" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    await byClass(page, "settings-nav-item-account").click();
    const logoutResponse = page.waitForResponse(response => response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/gate/account/logout");
    await byClass(page, "settings-session-card").getByRole("button", { name: language === "zh" ? "退出当前账号" : "Sign out of this account", exact: true }).click();
    expect((await logoutResponse).status()).toBe(200);
    await expect(page).toHaveURL(/\/login(?:[?#]|$)/);
    const login = byClass(page, "auth-panel");
    await expect(login).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    const zh = language === "zh";
    await expect(login.getByRole("heading", { level: 1 })).toHaveText(zh ? "登录" : "Sign in");
    await expect(byClass(login, "auth-primary")).toHaveText(zh ? "前往服务器登录" : "Sign in to this server");
    const create = login.locator('a[href="/register"]');
    await expect(create).toHaveText(zh ? "第一次使用？创建账号" : "New here? Create an account");
    await expect(create).toHaveAttribute("href", "/register");
    const input = byClass(login, "auth-station-field").getByRole("textbox");
    const originalUrl = await input.inputValue();
    expect(originalUrl).not.toBe("");
    await expect(input).toHaveAccessibleName(zh ? "账号服务器地址" : "Account server URL");
    const toggle = login.getByRole("combobox", { name: zh ? "显示预设服务器" : "Show preset servers", exact: true });
    await expect(toggle).toHaveAccessibleName(zh ? "显示预设服务器" : "Show preset servers");
    await toggle.click();
    await expect(login.getByRole("listbox")).toBeVisible();
    const selected = login.getByRole("option", { selected: true });
    await expect(selected).toHaveCount(1);
    await expect(selected).toBeVisible();
    const selectedUrl = await selected.getAttribute("aria-label");
    // Presets normalize a root URL's trailing slash; the input remains literal.
    expect(new URL(selectedUrl!).href).toBe(new URL(originalUrl).href);
    await expect(input).toHaveValue(originalUrl);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("listbox")).toBeHidden();
    await expect(toggle).toBeFocused();
    await expect(input).toHaveValue(originalUrl);
    await expect(byClass(page, "auth-connection-review")).toHaveCount(0);
  });
}
