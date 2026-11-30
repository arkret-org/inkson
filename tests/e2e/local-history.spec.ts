import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, type BrowserType, type Page } from "@playwright/test";
import { mockArkretApi } from "./mockArkretApi";
import { gotoAndDismissRecovery, registerStrandsBeforeEach } from "./strandsHarness";

registerStrandsBeforeEach();

function openProfile(chromium: BrowserType, directory: string, baseURL: string | undefined, channel?: string) {
  return chromium.launchPersistentContext(directory, { baseURL, channel });
}

const restartTest = test.extend<{ profileDirectory: string }>({
  profileDirectory: async ({}, use) => {
    const directory = await mkdtemp(join(tmpdir(), "inkson-history-restart-"));
    try {
      await use(directory);
    } finally {
      await rm(directory, { recursive: true, force: true, maxRetries: 5 });
    }
  },
  context: async ({ playwright, profileDirectory, baseURL, channel }, use) => {
    const context = await openProfile(playwright.chromium, profileDirectory, baseURL, channel);
    try {
      await use(context);
    } finally {
      await context.close();
    }
  },
});

type Authority = { principal_id: string; station_id: string };
const sha = (text: string | Buffer) => createHash("sha256").update(text).digest();
const rootKey = (scope: string) => `inkson.current.v1/accounts/roots/${scope}`;
const scopeOf = ({ principal_id, station_id }: Authority) =>
  sha(JSON.stringify({ principal_id, station_id })).toString("base64url");
const recordKey = (prefix: string, path: string[]) =>
  `${prefix}/records/${path[0]}/sha256-${sha(JSON.stringify(path)).toString("hex")}`;

function activeAuthority(page: Page): Promise<Authority> {
  return page.evaluate(() => JSON.parse(localStorage.getItem("inkson.config.v1")!).active_account.authority);
}

// Keep the origin and database, but stop the current WASM writer. Subsequent
// documents must restore the already saved session without another injection.
async function stopApp(page: Page) {
  await page.route("**/history-test-idle.html", route =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Fixture setup</title>" }));
  await page.goto("/history-test-idle.html");
  await page.evaluate(() => localStorage.setItem("inkson.test.session_injection.v1", "{}"));
}

// Only the transaction namespace of the isolated Playwright profile is accessible here.
// WebCrypto completes before opening the write transaction, as in the product backend.
async function accountEntries(page: Page, keys: string[], writes: [string, string][] = []) {
  return page.evaluate(async ({ keys, writes }) => {
    if (![...keys, ...writes.map(([key]) => key)].every(key => key.startsWith("inkson.current.v1/accounts/"))) {
      throw new Error("Expected an account transaction key");
    }
    function request<T>(req: IDBRequest<T>): Promise<T> {
      return new Promise((resolve, reject) => {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    const open = indexedDB.open("inkson.secret.inkson", 1);
    open.onupgradeneeded = () => open.transaction!.abort();
    const db = await request(open);
    try {
      const wrappingKey: CryptoKey = await request(db.transaction("wrapping_keys")
        .objectStore("wrapping_keys").get("primary"));
      if (!(wrappingKey instanceof CryptoKey) || wrappingKey.extractable) throw new Error("Missing device wrapping key");
      const encrypted = await Promise.all(writes.map(async ([key, value]) => {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const bytes = new TextEncoder().encode(JSON.stringify([key, value]));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrappingKey, bytes));
        return { key, envelope: { iv, ct } };
      }));
      if (encrypted.length) {
        const tx = db.transaction("entries", "readwrite");
        const complete = new Promise<void>((resolve, reject) => {
          tx.oncomplete = () => resolve();
          tx.onabort = () => reject(tx.error);
        });
        for (const { key, envelope } of encrypted) tx.objectStore("entries").put(envelope, key);
        await complete;
      }
      const store = db.transaction("entries").objectStore("entries");
      return await Promise.all(keys.map(async key => {
        const entry = await request(store.get(key));
        if (!entry) return null;
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: entry.iv }, wrappingKey, entry.ct);
        const [boundKey, value] = JSON.parse(new TextDecoder().decode(plain));
        if (boundKey !== key || typeof value !== "string") throw new Error("Invalid account record binding");
        return value as string;
      }));
    } finally {
      db.close();
    }
  }, { keys, writes });
}

// A historical writer stored the whole sequence in one leaf. Its root, physical
// record, chunk length and digests all agree. Only the middle row has an old schema.
function legacyHistory(scope: string) {
  const incarnation = "019a0000-0000-7000-8000-000000000001";
  const prefix = `inkson.current.v1/accounts/${scope}/incarnations/${incarnation}`;
  const blob = "019a0000-0000-7000-8000-000000000002";
  const path = ["raw_operations"];
  const row = (operation_id: string) => ({
    operation_id, realm_id: null, received_at: "2026-01-01T00:00:00Z", payload: {},
  });
  const bytes = Buffer.from(JSON.stringify([row("history-before"), { retired: true }, row("history-after")]));
  // Keys are in canonical JSON order for the authenticated record hash.
  const record = { blob, bytes: bytes.length, chunks: 1, digest: `sha256:${sha(bytes).toString("hex")}`, path };
  const leaf = Buffer.concat([Buffer.from("inkson.account.v1/leaf\0"), sha(JSON.stringify(path)), sha(JSON.stringify(record))]);
  const root = {
    revision: 1, incarnation, current_generation: 0,
    sync_cursor_digest: `sha256:${sha("null").toString("hex")}`, record_count: 1, record_digest: sha(leaf).toString("hex"),
  };
  const writes: [string, string][] = [
    [rootKey(scope), JSON.stringify(root)], [recordKey(prefix, path), JSON.stringify(record)],
    [`${prefix}/chunks/${blob}/0000000000`, bytes.toString("hex")],
  ];
  return { prefix, writes };
}

async function readRow(page: Page, prefix: string, path: string[]) {
  const [metadata] = await accountEntries(page, [recordKey(prefix, path)]);
  if (!metadata) return null;
  const { blob, chunks } = JSON.parse(metadata);
  expect(chunks).toBe(1);
  const [chunk] = await accountEntries(page, [`${prefix}/chunks/${blob}/0000000000`]);
  return chunk && JSON.parse(Buffer.from(chunk, "hex").toString("utf8"));
}

async function selectLight(page: Page) {
  await gotoAndDismissRecovery(page, "/settings/theme");
  const system = page.getByRole("radio", { name: "Follow system", exact: true });
  await system.focus();
  await page.keyboard.press("Home");
  await expect(page.getByRole("radio", { name: "Light", exact: true })).toBeChecked();
}

restartTest("incompatible IndexedDB history survives cold startup, a new write and browser restart", async ({
  page, playwright, profileDirectory, baseURL, channel,
}) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await stopApp(page);
  const scope = scopeOf(await activeAuthority(page));
  const { prefix, writes } = legacyHistory(scope);
  await accountEntries(page, [], writes);
  await selectLight(page);
  await expect.poll(() => readRow(page, prefix, ["plain_local_data", "theme"])).toBe("light");
  // Closing the persistent context exits its browser process. Use the same
  // on-disk profile, including its non-extractable CryptoKey, in a new process.
  await page.context().close();
  const restarted = await openProfile(playwright.chromium, profileDirectory, baseURL, channel);
  try {
    const cold = restarted.pages()[0];
    cold.on("pageerror", error => errors.push(error.message));
    await mockArkretApi(cold);
    await cold.goto("/settings/theme");
    await expect(cold.getByRole("radio", { name: "Light", exact: true })).toBeChecked();
    expect(await readRow(cold, prefix, ["plain_local_data", "theme"])).toBe("light");
    for (const [index, id] of ["history-before", "history-after"].entries()) {
      expect(await readRow(cold, prefix, ["raw_operations", String(index).padStart(20, "0")])).toMatchObject({ operation_id: id });
    }
    expect(await accountEntries(cold, [recordKey(prefix, ["raw_operations"])])).toEqual([null]);
    await test.info().attach("settings-after-browser-restart", { body: await cold.screenshot(), contentType: "image/png" });
  } finally {
    await restarted.close();
  }
  expect(errors).toEqual([]);
});

test("a corrupt active account can switch to its healthy saved neighbor and restart", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  await selectLight(page);
  const healthyScope = scopeOf(await activeAuthority(page));
  await expect.poll(async () => {
    const [root] = await accountEntries(page, [rootKey(healthyScope)]);
    if (!root) return null;
    const prefix = `inkson.current.v1/accounts/${healthyScope}/incarnations/${JSON.parse(root).incarnation}`;
    return readRow(page, prefix, ["plain_local_data", "theme"]);
  }).toBe("light");
  await stopApp(page);
  const { healthy, damaged } = await page.evaluate(() => {
    const config = JSON.parse(localStorage.getItem("inkson.config.v1")!);
    const profiles = JSON.parse(localStorage.getItem("inkson.profiles.v1")!);
    const root = JSON.parse(localStorage.getItem("inkson.local_state.v1")!);
    const healthy = config.active_account;
    const saved = profiles.profiles.find((p: { profile_id: string }) => p.profile_id === healthy.profile_id);
    saved.label = "Healthy history fixture";
    const damaged = structuredClone(healthy);
    damaged.profile_id = "ak:profile:damaged-station";
    damaged.authority.station_id = "ak:did_core:web:damaged.local.host";
    damaged.server_url = "https://damaged.local.host/";
    profiles.profiles.push({ ...damaged, label: "Damaged history fixture" });
    profiles.active_profile_id = damaged.profile_id;
    root.known_profiles.push({ profile_id: damaged.profile_id, authority: damaged.authority });
    root.active_profile_id = damaged.profile_id;
    config.active_account = damaged;
    localStorage.setItem("inkson.config.v1", JSON.stringify(config));
    localStorage.setItem("inkson.profiles.v1", JSON.stringify(profiles));
    localStorage.setItem("inkson.local_state.v1", JSON.stringify(root));
    return { healthy, damaged };
  });
  const key = rootKey(scopeOf(damaged.authority));
  await accountEntries(page, [], [[key, "{truncated"]]);
  await page.goto("/settings/theme");
  const recovery = page.locator(".arkret-startup[role=alert]");
  await expect(recovery).toBeVisible();
  await test.info().attach("damaged-account-recovery", { body: await recovery.screenshot(), contentType: "image/png" });
  await recovery.getByRole("button", { name: /Healthy history fixture/ }).click();
  await expect(page.locator(".shell.app").last()).toBeVisible();
  await expect(recovery).toHaveCount(0);
  await page.goto("/settings/theme");
  await expect(page.getByRole("radio", { name: "Light", exact: true })).toBeChecked();
  expect(await activeAuthority(page)).toEqual(healthy.authority);
  expect(await accountEntries(page, [key])).toEqual(["{truncated"]);
  expect(errors).toEqual([]);
});
