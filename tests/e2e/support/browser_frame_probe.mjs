import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { createSocket } from "node:dgram";
import { access, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { once } from "node:events";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "../../../node_modules/playwright/index.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const dir = resolve(repo, "artifacts/2128/livekit-1.13.10");
const assetsRoot = process.env.INKSON_JOINT_ASSETS_ROOT ?? repo;
const panel = process.env.INKSON_JOINT_PANEL === "1";
const sfubinary = process.env.INKSON_JOINT_LIVEKIT;
assert(sfubinary, "Set INKSON_JOINT_LIVEKIT to the patched LiveKit 1.13.10 executable");
assert.match(execFileSync(sfubinary, ["--version"], { encoding: "utf8" }), /\b1\.13\.10\b/);
await mkdir(dir, { recursive: true });
const input = process.stdin[Symbol.asyncIterator]();
let pending = Buffer.alloc(0);
async function readBytes(count) {
  while (pending.length < count) {
    const chunk = await input.next();
    assert(!chunk.done, "media driver closed before the expected sync boundary");
    pending = Buffer.concat([pending, chunk.value]);
  }
  const value = pending.subarray(0, count);
  pending = pending.subarray(count);
  return value;
}
async function readPacket() {
  const length = (await readBytes(4)).readUInt32BE();
  assert(length > 0 && length <= 8 * 1024 * 1024);
  return await readBytes(length);
}
async function readGroup() {
  return JSON.parse((await readPacket()).toString("utf8"));
}
const firstGroup = await readGroup();
const pendingGroup = await readGroup();
const firstEpoch = Number(firstGroup.epoch);
assert.equal(firstEpoch, 1);
const oldKey = [...await readBytes(32)];
const room = process.env.INKSON_JOINT_ROOM ?? "ak_call_2128dec11e2e003";
const victim = process.env.INKSON_JOINT_RECEIVER_ID ?? "old";
const station = process.env.INKSON_JOINT_AUTHORITY_URL;
const signalDir = process.env.INKSON_JOINT_SIGNAL_DIR;
if (station) assert.equal(new URL(station).hostname, "127.0.0.1");
const auth = randomBytes(32).toString("hex");
const key = randomBytes(16).toString("hex");
const secret = randomBytes(32).toString("hex");
let revoked = false;
let deniedJoins = 0;
let deniedActive = 0;

function token(identity, publishes) {
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: key, sub: identity, exp: now + 300, nbf: now - 5,
    video: { roomJoin: true, room, canPublish: publishes, canSubscribe: true,
      ...(publishes ? { canPublishSources: ["microphone"] } : {}) } };
  const message = encode({ alg: "HS256", typ: "JWT" }) + "." + encode(claims);
  return message + "." + createHmac("sha256", secret).update(message).digest("base64url");
}
const files = new Set(["/assets/livekit_shim.js", "/assets/livekit_vendor.js",
  "/assets/vendor/livekit-client.e2ee.worker.js"]);
let responses = [];
const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://127.0.0.1").pathname;
  if (panel && req.headers.authorization === "Bearer fixture-grant") {
    const body = responses.shift();
    if (!body) return res.writeHead(409).end();
    if (body.resolutions) {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      // Each historical key query has a fresh request ID.
      body.request_id = JSON.parse(Buffer.concat(chunks)).request_id;
    }
    return res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" })
      .end(JSON.stringify(body));
  }
  if (path === "/") {
    res.writeHead(200, { "Content-Type": "text/html" }).end('<div id="app"></div><div class="call-remote-media"></div>');
  } else if (files.has(path) || (panel && /^\/assets\/pkg\/[\w.\/-]+\.(js|wasm)$/.test(path) && !path.includes(".."))) {
    try {
      const bytes = await readFile(resolve(assetsRoot, "." + path));
      res.writeHead(200, { "Content-Type": path.endsWith(".wasm") ? "application/wasm" : "text/javascript" }).end(bytes);
    } catch {
      res.writeHead(404).end();
    }
  } else if (req.url === "/authority" && req.headers.authorization === "Bearer " + auth) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const claim = JSON.parse(body);
    let allowed = claim.room === room && ["sender", "survivor", victim].includes(claim.identity)
      && !(revoked && claim.identity === victim);
    if (station && claim.identity === victim) {
      try {
        const result = await fetch(station, { method: "POST", headers: {
          "Content-Type": "application/json", Authorization: "Bearer " + process.env.INKSON_JOINT_AUTHORITY_TOKEN,
        }, body });
        if (result.status === 200) {
          const decision = await result.json();
          if (!Array.isArray(decision.retired_cids)) throw new Error("invalid Coland admission response");
          res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(decision));
          return;
        }
        if (result.status !== 403) {
          console.error("Coland admission returned", result.status, "for", claim.operation, JSON.stringify(claim.media), claim.room.length, claim.identity.length, await result.text());
          res.writeHead(503).end();
          return;
        }
        if (signalDir) {
          try { await access(resolve(signalDir, "revoked")); } catch {
            console.error("Coland denied the original admission", JSON.stringify(claim.media));
          }
        }
        allowed = false;
      } catch (error) {
        console.error("Coland admission unavailable:", error.message);
        res.writeHead(503).end();
        return;
      }
    }
    if (!allowed && claim.operation === "join") deniedJoins++;
    if (!allowed && claim.operation === "active") deniedActive++;
    res.writeHead(allowed ? 204 : 403).end();
  } else {
    res.writeHead(404).end();
  }
});
await once(server.listen(0, "127.0.0.1"), "listening");
const origin = "http://127.0.0.1:" + server.address().port;
async function tcpPort() {
  const lease = createServer();
  await once(lease.listen(0, "127.0.0.1"), "listening");
  const port = lease.address().port;
  await new Promise(resolve => lease.close(resolve));
  return port;
}
const udp = createSocket("udp4");
await once(udp.bind(0, "127.0.0.1"), "listening");
const udpPort = udp.address().port;
udp.close();
const signal = await tcpPort();
const config = resolve(await mkdtemp(resolve(dir, "browser-sfu-")), "server.yaml");
await writeFile(config, JSON.stringify({ port: signal, bind_addresses: ["127.0.0.1"],
  keys: { [key]: secret }, logging: { level: "error" },
  rtc: { tcp_port: await tcpPort(), udp_port: udpPort, node_ip: "127.0.0.1", use_external_ip: false } }));
const sfu = spawn(sfubinary, ["--config", config], { windowsHide: true,
  env: { ...process.env, ARKRET_MEDIA_ADMISSION_URL: origin + "/authority", ARKRET_MEDIA_ADMISSION_TOKEN: auth },
  stdio: ["ignore", "ignore", "inherit"] });
async function waitFor(predicate, description, timeout = 9000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await predicate()) return;
    await delay(100);
  }
  throw new Error(description);
}
let browser;
try {
  await waitFor(async () => {
    try { return (await fetch("http://127.0.0.1:" + signal)).ok; } catch { return false; }
  }, "LiveKit did not start");
  browser = await chromium.launch({ args: ["--use-fake-device-for-media-stream",
    "--use-fake-ui-for-media-stream", "--autoplay-policy=no-user-gesture-required"] });
  async function endpoint(identity, localKey, remoteKey) {
    const page = await browser.newPage({ permissions: ["microphone"] });
    await page.goto(origin);
    await page.evaluate(async ({ identity, credential, localKey, remoteKey, signal, firstIndex, nextIndex }) => {
      const m = await import("/assets/livekit_shim.js");
      const connect = () => m.arkretLivekitJoin("ws://127.0.0.1:" + signal, credential, { iceServers: [] });
      const handle = await connect();
      await m.arkretLivekitSetE2EEKey(handle, identity, new Uint8Array(localKey), 0);
      if (remoteKey) {
        await m.arkretLivekitSetE2EEKey(handle, "sender", new Uint8Array(remoteKey), firstIndex);
        m.arkretLivekitAdmit(handle, "sender");
      }
      let audioContext, analyser, currentTrack;
      window.probe = { connect, close: () => m.arkretLivekitLeave(handle),
        publish: () => m.arkretLivekitPublish(handle, { audio: true }),
        admitSender: () => m.arkretLivekitAdmit(handle, "sender"),
        setRemoteKey: key => m.arkretLivekitSetE2EEKey(handle, "sender", new Uint8Array(key), nextIndex),
        async level() {
          const track = document.querySelector(".call-remote-media audio")?.srcObject?.getAudioTracks()[0];
          if (!track) return 0;
          if (track !== currentTrack) {
            if (audioContext) await audioContext.close();
            currentTrack = track;
            audioContext = new AudioContext();
            await audioContext.resume();
            analyser = audioContext.createAnalyser();
            audioContext.createMediaStreamSource(new MediaStream([track])).connect(analyser);
          }
          const samples = new Float32Array(analyser.fftSize);
          analyser.getFloatTimeDomainData(samples);
          return samples.reduce((peak, sample) => Math.max(peak, Math.abs(sample)), 0);
        } };
    }, { identity, credential: token(identity, identity === "sender"), localKey, remoteKey, signal, firstIndex: panel ? 1 : 0, nextIndex: panel ? 2 : 0 });
    return page;
  }
  const survivor = await endpoint("survivor", oldKey, oldKey);
  const old = await endpoint(victim, oldKey, oldKey);
  const hasAudio = async page => (await page.evaluate(() => window.probe.level())) > 0.005;
  const sender = panel ? await browser.newPage({ permissions: ["microphone"] }) : await endpoint("sender", oldKey);
  if (panel) {
    sender.on("pageerror", error => console.error("panel error", error.message.slice(0, 180)));
    sender.on("response", r => { if (!r.ok()) console.error("panel resource", new URL(r.url()).pathname, r.status()); });
    await sender.addInitScript(() => {
      const devices = navigator.mediaDevices;
      const capture = devices.getUserMedia.bind(devices);
      window.captureAttempts = { audio: 0, video: 0 };
      devices.getUserMedia = constraints => {
        if (constraints.audio) window.captureAttempts.audio++;
        if (constraints.video) window.captureAttempts.video++;
        return capture(constraints);
      };
    });
    await sender.goto(origin + "/?__inkson_fixture=call-recovery");
    await sender.evaluate(async ({ signal, credential, oldKey, firstGroup }) => {
      const app = await import("/assets/pkg/inkson.js");
      await app.default();
      app.mountCallRecoveryFixture(document.querySelector("#app"), JSON.stringify({
        url: "ws://127.0.0.1:" + signal, token: credential, participant: "sender",
        original_key: oldKey, group: firstGroup,
      }));
      window.observeEpoch = app.observeCallRecoveryEpoch;
      window.syncCall = app.syncCallRecovery;
      window.observeCapture = app.observeCallCaptureFixture;
    }, { signal, credential: token("sender", true), oldKey, firstGroup });
  } else {
    await sender.evaluate(() => window.probe.publish());
  }
  await waitFor(async () => await hasAudio(survivor) && await hasAudio(old),
    "Inkson's browser transport did not decode the original encrypted audio", 15000).catch(async error => {
      if (panel) console.error("panel state", await sender.getByRole("status").allTextContents());
      throw error;
    });
  if (panel && process.env.INKSON_JOINT_CAPTURE_UI === "1") {
    sender.setDefaultTimeout(7000);
    const observe = state => sender.evaluate(event => window.observeCapture(event), state);
    for (const [button, kind, start, terminal] of [
      ["record", "recording", "recording", "ready"],
      ["transcribe", "transcription", "transcript", "failed"],
    ]) {
      const control = sender.locator(`.call-${button}-button`);
      const badge = sender.locator(`.call-${kind}-status`);
      await control.click();
      await sender.locator(".call-capture-cancel-button").click();
      await sender.locator(".call-capture-confirmation").waitFor({ state: "hidden" });
      assert.equal(await badge.count(), 0);
      await control.click();
      await sender.locator(".call-capture-confirm-button").click();
      await badge.waitFor();
      assert.equal(await observe(`${start}:${terminal}`), false);
      assert.equal(await observe(`${start}:active`), true);
      await sender.locator(`.call-${kind}-notice`).waitFor();
      assert.equal(await control.getAttribute("aria-pressed"), "true");
      await control.click();
      await sender.locator(`.call-${kind}-finalizing`).waitFor();
      assert.equal(await control.getAttribute("aria-pressed"), "false");
      assert.equal(await observe(`${start}:${terminal}`), true);
      await sender.locator(`.call-${kind}-${terminal}`).waitFor();
      assert.equal(await observe(`${start}:active`), false);
      assert.equal(await observe(`${start}:${terminal === "ready" ? "failed" : "ready"}`), false);
      console.log(`Inkson ${kind} controls: cancel, confirm, pending, active, stop and ${terminal} with fixture acknowledgements`);
    }
    sender.setDefaultTimeout(30000);
  }
  if (signalDir) {
    await writeFile(resolve(signalDir, "receiving"), "initial media verified");
    await waitFor(async () => {
      try { await access(resolve(signalDir, "revoked")); return true; } catch { return false; }
    }, "Coland did not commit the revocation", 30000);
  } else {
    revoked = true;
  }
  await waitFor(() => deniedActive > 0, "SFU did not recheck the active revoked endpoint");
  await waitFor(async () => !await hasAudio(old), "revoked browser still receives audio");
  await waitFor(() => hasAudio(survivor), "revocation interrupted the unaffected receiver");
  assert.equal(await old.evaluate(async () => {
    try { await window.probe.connect(); return false; } catch { return true; }
  }), true);
  assert(deniedJoins > 0);
  if (panel) {
    await sender.evaluate(group => window.observeEpoch(JSON.stringify(group)), pendingGroup);
    await sender.getByRole("status").filter({ hasText: "waiting for a verified MLS epoch" }).waitFor();
    await survivor.waitForFunction(() => !document.querySelector(".call-remote-media audio"));
    await delay(700);
    assert.equal(await hasAudio(survivor), false, "panel published while the exclusion was unproven");
  } else {
    await sender.evaluate(() => window.probe.close());
    await survivor.waitForFunction(() => !document.querySelector(".call-remote-media audio"));
  }
  console.log("AWAITING_CALL_SYNC");
  const bodies = panel ? await readGroup() : null;
  const staged = panel ? await readPacket() : null;
  const senderKey = panel ? null : [...await readBytes(32)];
  const survivorKey = [...await readBytes(32)];
  if (panel) {
    const sync = () => sender.evaluate(async data => {
      const packet = Uint8Array.from(atob(data), c => c.charCodeAt(0));
      try { await window.syncCall(location.origin + "/", packet); }
      finally { packet.fill(0); }
    }, staged.toString("base64"));
    // A broken authority response must not resume publication.
    responses = [{}];
    await assert.rejects(sync(), /call sync rejected/);
    assert.equal(responses.length, 0);
    assert.equal(await hasAudio(survivor), false);
    responses = bodies;
    try { await sync(); } finally { staged.fill(0); }
    assert.equal(responses.length, 0);
    console.log("Inkson WASM verified the HTTP tail, installed the accepted Remove and derived the replacement key locally");
    await sender.getByRole("status").filter({ hasText: "waiting for a verified MLS epoch" }).waitFor({ state: "hidden" });
  } else {
    const updatedSender = await endpoint("sender", senderKey);
    await updatedSender.evaluate(() => window.probe.publish());
  }
  // Disconnect removed the previous subscription. Give the surviving
  // receiver the old bytes at the new slot to isolate key material from index.
  await survivor.evaluate(async key => {
    await window.probe.setRemoteKey(key);
    window.probe.admitSender();
  }, oldKey);
  await survivor.waitForFunction(() => !!document.querySelector(".call-remote-media audio"));
  await delay(1500);
  for (let i = 0; i < 10; i++) {
    assert.equal(await hasAudio(survivor), false, "old MLS key decoded fresh encrypted audio");
    await delay(100);
  }
  await survivor.evaluate(key => window.probe.setRemoteKey(key), survivorKey);
  await waitFor(() => hasAudio(survivor), "authorized browser could not decode fresh encrypted audio");
  if (panel) {
    const { audio, video } = await sender.evaluate(() => window.captureAttempts);
    assert(audio >= 2, "expected microphone capture on the original and replacement transports");
    assert.equal(video, 0, "replacement transport attempted to capture a revoked camera");
    console.log("Recovered grant allowed audio only: microphone reacquired, zero camera requests");
  }
  console.log(panel
    ? "Inkson call panel and LiveKit: automatic pause, pending exclusion stayed silent, and the recovered track decrypted only with the new key"
    : "Bundled Inkson LiveKit browser transport: actual audio stopped on revocation, old bearer denied, and only the new MLS sender-bound key decoded new frames");
} finally {
  if (browser) await browser.close();
  sfu.kill();
  server.close();
}
