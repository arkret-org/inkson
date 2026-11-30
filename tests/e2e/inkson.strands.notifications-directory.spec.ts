import { expect, test } from "@playwright/test";
import { dismissBlockingRecoveryModal, registerStrandsBeforeEach } from "./strandsHarness";

registerStrandsBeforeEach();

test("directory search refuses unindexed Realms and exposes only public Realm metadata", async ({
  page,
}) => {
  const writes: string[] = [];
  const directoryRequests: import("@playwright/test").Request[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    const path = url.pathname;
    if (url.hostname === "directory.example" || path.startsWith("/_arkret/find/directory/")) {
      directoryRequests.push(request);
    }
    if (request.method() === "POST" && (
      path === "/_arkret/self/realm-joins/prepare" ||
      path === "/_arkret/self/events" ||
      path === "/_arkret/self/event-batches"
    )) writes.push(path);
  });
  await dismissBlockingRecoveryModal(page);
  await page.getByRole("button", { name: "Search", exact: true }).click();
  const palette = page.getByRole("dialog", { name: "Command palette", exact: true });
  const query = palette.getByRole("combobox");
  await query.fill("demo");
  await expect(palette.getByRole("option", { name: "Search — demo", exact: true, selected: true })).toBeVisible();
  await query.press("Enter");
  await expect(palette).toBeHidden();
  await expect(page.locator("[class~=\"directory-panel\"]")).toBeVisible();

  await expect(page.locator("[class~=\"directory-address-input\"]")).toHaveValue("");
  await expect(page.locator("[class~=\"directory-search-button\"]")).toBeDisabled();
  expect(directoryRequests).toEqual([]);
  await page.locator("[class~=\"directory-address-input\"]").fill("https://directory.example");
  await page.locator("[class~=\"directory-search-input\"]").fill("demo");
  const response = page.waitForResponse((value) =>
    value.request().method() === "POST" &&
    new URL(value.url()).hostname === "directory.example" &&
    new URL(value.url()).pathname === "/_arkret/find/directory/search-realms",
  );
  await page.locator("[class~=\"directory-search-button\"]").click();
  const result = await response;
  expect(result.status()).toBe(200);
  expect(result.request().postDataJSON()).toEqual({ query: "demo", limit: 20 });
  expect(await result.json()).toMatchObject({ realms: [] });
  await expect(page.locator("[class~=\"directory-realm-result\"]")).toHaveCount(0);
  // discovery-directory.md sections 1 and 9 exclude identity-object searches.
  await expect(page.locator("[class~=\"tab-organizations\"]")).toHaveCount(0);
  await expect(page.locator("[class~=\"tab-actors\"]")).toHaveCount(0);
  await expect(page.locator("[class~=\"org-result\"]")).toHaveCount(0);
  await expect(page.locator("[class~=\"org-search-members\"]")).toHaveCount(0);
  expect(writes).toEqual([]);
  expect(directoryRequests.some((request) => new URL(request.url()).pathname === "/_arkret/find/directory/describe")).toBe(true);
  expect(directoryRequests.some((request) => new URL(request.url()).pathname === "/.well-known/did.json")).toBe(true);
  for (const request of directoryRequests) {
    const url = new URL(request.url());
    expect(url.hostname).toBe("directory.example");
    expect(url.pathname).not.toMatch(/^\/_arkret\/open\/services\//);
    for (const name of ["authorization", "dpop", "cookie", "signature", "signature-input", "source-service-id", "destination-service-id"]) {
      expect(request.headers()[name], `Directory request leaked ${name}`).toBeUndefined();
    }
  }
});

test("command palette closes with Escape and outside click", async ({
  page,
}) => {
  await dismissBlockingRecoveryModal(page);
  const trigger = page.getByRole("button", { name: "Search", exact: true });
  const palette = page.getByRole("dialog", { name: "Command palette", exact: true });
  await trigger.click();
  await expect(palette).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();

  await trigger.click();
  await expect(palette).toBeVisible();
  const bounds = (await palette.boundingBox())!;
  expect(bounds.x).toBeGreaterThan(4);
  await page.mouse.click(bounds.x - 4, bounds.y + bounds.height / 2);

  await expect(palette).toBeHidden();
  await expect(trigger).toBeVisible();
});

test("shortcut help opens from the topbar and the ? key", async ({ page }) => {
  await dismissBlockingRecoveryModal(page);
  await page.getByRole("button", { name: "Keyboard shortcuts", exact: true }).click();
  await expect(page.locator("[class~=\"shortcut-help-card\"]")).toBeVisible();
  await expect(page.locator(".shortcut-help-card kbd").filter({ hasText: /^Ctrl \+ F$/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("[class~=\"shortcut-help-card\"]")).toHaveCount(0);

  await page.keyboard.press("Shift+/");
  await expect(page.locator("[class~=\"shortcut-help-card\"]")).toBeVisible();
  await page.keyboard.press("Escape");

  await page.keyboard.press("Control+/");
  await expect(page.locator("[class~=\"shortcut-help-card\"]")).toBeVisible();
});

test("global keyboard shortcuts trigger their target surfaces", async ({
  page,
}) => {
  await dismissBlockingRecoveryModal(page);

  const palette = page.getByRole("dialog", { name: "Command palette", exact: true });
  await page.keyboard.press("Control+K");
  await expect(palette).toBeVisible();
  await expect(palette.getByRole("combobox")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();

  await page.keyboard.press("Control+F");
  await expect(page).toHaveURL(/\/search$/);
  await expect(page.locator("[class~=\"global-search-panel\"]")).toBeVisible();
});
