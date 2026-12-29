import { test, expect } from "@playwright/test";
import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";

let server: Server;
let origin: string;

test.beforeAll(async () => {
  const modules = new Map([
    ["/lock.js", readFileSync("src/web_lock.js")],
    ["/timeline.js", readFileSync("src/views/chat/timeline_window.js")],
    ["/service-worker.js", readFileSync("web/service-worker.js")],
    ["/chat/service-worker.js", readFileSync("web/service-worker.js")],
    ["/web_push.js", readFileSync("src/push/web_push.js")],
  ]);
  server = createServer((req, res) => {
    const body = modules.get(req.url ?? "");
    res.setHeader("Content-Type", body ? "text/javascript" : "text/html");
    res.end(body ?? "<!DOCTYPE html><body></body>");
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing test address");
  origin = "http://127.0.0.1:" + address.port;
});
test.afterAll(() => server.close());
test.beforeEach(async ({ page }) => { await page.goto(origin); });

test("a grant arriving after timeout never owns the writer lock", async ({ page }) => {
  const result = await page.evaluate(async () => {
    const moduleUrl = "/lock.js";
    const { tryWebLock } = await import(moduleUrl);
    const locks = navigator.locks;
    const name = "inkson:web-writer:v1";
    const real = locks.request.bind(locks);
    let resume!: () => void;
    const delayed = new Promise<void>(resolve => { resume = resolve; });
    let completion!: Promise<unknown>;
    Object.defineProperty(locks, "request", { configurable: true, value:
      (id: string, options: LockOptions, callback: LockGrantedCallback) =>
        completion = real(id, options, async lock => { await delayed; return callback(lock); })
    });
    const timedOut = await tryWebLock(name, new AbortController().signal, 20)
      .then(() => false, (error: Error) => error.message.includes("timed out"));
    resume();
    await completion;
    Reflect.deleteProperty(locks, "request");
    return [timedOut, await real(name, {ifAvailable:true}, lock => !!lock)];
  });
  expect(result).toEqual([true, true]);
});

test("cancelling a maintenance task releases its lock and protects the next owner", async ({page}) => {
  const result = await page.evaluate(async () => {
    const moduleUrl = "/lock.js";
    const { tryWebLock } = await import(moduleUrl);
    const name = "keypackage.cas";
    const first = new AbortController(), next = new AbortController();
    const held = await tryWebLock(name, first.signal);
    const refused = await tryWebLock(name, next.signal);
    first.abort();
    const replacement = await tryWebLock(name, next.signal);
    const dropped = new AbortController();
    const acquiring = tryWebLock("late.cas", dropped.signal);
    dropped.abort();
    const acquired = await acquiring;
    next.abort();
    return [held, refused, replacement, acquired, await navigator.locks.request("late.cas", {ifAvailable:true}, lock => !!lock)];
  });
  expect(result).toEqual([true, false, true, false, true]);
});

test("a clean origin activates the shipped worker before opening PushManager", async ({page}) => {
  const ready = await page.evaluate(async () => {
    const registration = await navigator.serviceWorker.register("/service-worker.js");
    const active = await navigator.serviceWorker.ready;
    return active.scope === registration.scope && !!active.active && !!active.pushManager;
  });
  expect(ready).toBe(true);
});

test("invalid keys and denied notifications leave no subscription", async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Browser.setPermission", {
    permission: { name: "notifications" }, setting: "denied", origin
  });
  const result = await page.evaluate(async () => {
    const path = "/web_push.js";
    const { subscribeWebPush } = await import(path);
    const key = new Uint8Array(65);
    const invalid = await subscribeWebPush("service-worker.js", key).then(() => false, () => true);
    key[0] = 4;
    const denied = await subscribeWebPush("service-worker.js", key);
    return [invalid, denied, (await navigator.serviceWorker.getRegistrations()).length];
  });
  expect(result).toEqual([true, null, 0]);
});

test("missing worker scripts fail activation before subscription", async ({ page }) => {
  await page.goto(origin + "/missing/thread");
  const result = await page.evaluate(async () => {
    const path = "/web_push.js";
    const { activatePushWorker } = await import(path);
    document.body.innerHTML = '<script id="inkson-bootstrap" src="/missing/bootstrap.js"></script>';
    const rejected = await activatePushWorker("service-worker.js").then(() => false, () => true);
    return [rejected, (await navigator.serviceWorker.getRegistrations()).length];
  });
  expect(result).toEqual([true, 0]);
});

test("a subpath worker wakes only its own windows and never forwards provider content", async ({ page }) => {
  const outside = await page.context().newPage();
  await outside.goto(origin + "/other/");
  await page.goto(origin + "/chat/room/5");
  for (const tab of [page, outside]) {
    await tab.evaluate(() => {
      navigator.serviceWorker.addEventListener("message", event => {
        document.body.append(JSON.stringify(event.data));
      });
    });
  }
  const cdp = await page.context().newCDPSession(page);
  let registrationId = "";
  cdp.on("ServiceWorker.workerRegistrationUpdated", ({ registrations }) => {
    for (const item of registrations) {
      if (item.scopeURL === origin + "/chat/") registrationId = item.registrationId;
    }
  });
  await cdp.send("ServiceWorker.enable");
  await page.evaluate(async () => {
    const path = "/web_push.js";
    const { activatePushWorker } = await import(path);
    document.body.innerHTML = '<script id="inkson-bootstrap" src="/chat/bootstrap.js"></script>';
    await activatePushWorker("service-worker.js");
  });
  await expect.poll(() => registrationId).not.toBe("");
  await cdp.send("ServiceWorker.deliverPushMessage", {
    origin, registrationId, data: JSON.stringify({ private: "must-not-forward" })
  });
  await expect(page.locator("body")).toHaveText('"inkson-wakeup"');
  await expect(outside.locator("body")).toBeEmpty();
  await outside.close();
});

test("timeline publishes only real visible rows after scrolling and resizing", async ({page}) => {
  const ranges = await page.evaluate(async () => {
    const moduleUrl = "/timeline.js";
    const { mountVirtualTimeline } = await import(moduleUrl);
    const feed = document.createElement("div");
    feed.id = "feed";
    feed.style.cssText = "height:90px;overflow:auto;overflow-anchor:none";
    const list = document.createElement("div");
    list.className = "virtual-timeline";
    feed.append(list);
    document.body.append(feed);
    const keys = ["a", "b", "c"];
    for (const key of keys) {
      const row = document.createElement("div");
      row.id = "chat-message-" + key;
      row.className = "chat-message-row";
      row.style.cssText = "height:100px;margin-bottom:12px";
      list.append(row);
    }
    let range: number[] = [];
    const snapshots: number[][] = [];
    const bridge = mountVirtualTimeline({feed_id:"feed"}, (value: any) => {
      range = [value.visible_start, value.visible_end];
      bridge.update({ack:true});
    });
    const settle = async () => {
      for (let i = 0; i < 5; i++) await new Promise(requestAnimationFrame);
      snapshots.push(range);
    };
    bridge.update({generation:1, keys});
    await settle();
    feed.scrollTop = 0;
    await settle();
    (list.firstChild as HTMLElement).style.height = "40px";
    await settle();
    bridge.dispose();
    return snapshots;
  });
  expect(ranges).toEqual([[2,3],[0,1],[0,2]]);
});
