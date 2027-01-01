// INKSON_JOINT_LIVEKIT=/path/to/livekit-server node tests/e2e/support/browser_sfu_media.mjs
// Exercise the browser SFU adapter alone. Random sender keys and room credentials
// live only in this run. The station/MLS admission probe is browser_frame_probe.mjs.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const binary = process.env.INKSON_JOINT_LIVEKIT ?? "livekit-server";
const version = execFileSync(binary, ["--version"], { encoding: "utf8" }).trim();
const host = "127.0.0.1";
const room = randomBytes(16).toString("hex");
const issuer = randomBytes(16).toString("hex");
const secret = randomBytes(32).toString("hex");
const keys = [randomBytes(32), randomBytes(32)];

function token(identity, canSubscribe) {
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const payload = encode({ iss: issuer, sub: identity, nbf: now - 5, exp: now + 120,
    video: { roomJoin: true, room, canPublish: true, canSubscribe,
      canPublishSources: ["microphone", "camera"] } });
  const signed = encode({ alg: "HS256", typ: "JWT" }) + "." + payload;
  return signed + "." + createHmac("sha256", secret).update(signed).digest("base64url");
}

async function waitFor(check, message) {
  const until = Date.now() + 15000;
  do {
    const result = await check();
    if (result) return result;
    await delay(100);
  } while (Date.now() < until);
  throw new Error(message);
}

async function ports() {
  const signal = createServer();
  const media = createSocket("udp4");
  await once(signal.listen(0, host), "listening");
  await once(media.bind(0, host), "listening");
  const result = { port: signal.address().port, udp: media.address().port };
  await Promise.all([new Promise(r => signal.close(r)), new Promise(r => media.close(r))]);
  return result;
}

const assets = new Map();
for (const name of ["livekit_shim.js", "livekit_vendor.js", "vendor/livekit-client.e2ee.worker.js"]) {
  assets.set("/assets/" + name, await readFile(new URL("../../../assets/" + name, import.meta.url)));
}
const web = createServer((req, res) => {
  if (req.url === "/") {
    return res.writeHead(200, { "Content-Type": "text/html" }).end('<div class="call-remote-media"></div>');
  }
  if (assets.has(req.url)) {
    return res.writeHead(200, { "Content-Type": "text/javascript" }).end(assets.get(req.url));
  }
  res.writeHead(404).end();
});
const browsers = [];
const errors = [];
const { port, udp } = await ports();
const config = { port, bind_addresses: [host], keys: { [issuer]: secret }, logging: { level: "error" },
  rtc: { tcp_port: 0, udp_port: udp, node_ip: host, use_external_ip: false,
    enable_loopback_candidate: true, ips: { includes: [host + "/32"] } } };

async function endpoint(index, canSubscribe = true) {
  if (!browsers[index]) {
    browsers[index] = await chromium.launch({ args: [
      "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
      "--autoplay-policy=no-user-gesture-required",
    ] });
  }
  const browser = browsers[index];
  const page = await browser.newPage({ permissions: ["microphone", "camera"] });
  page.on("pageerror", error => errors.push(error.name));
  await page.goto("http://" + host + ":" + web.address().port);
  const identity = canSubscribe ? "peer-" + index : "restricted";
  await page.evaluate(async ({ url, identity, remote, credential, sender }) => {
    const api = await import("/assets/livekit_shim.js");
    const handle = await api.arkretLivekitJoin(url, credential, { iceServers: [] });
    await api.arkretLivekitSetE2EEKey(handle, identity, new Uint8Array(sender), 0);
    const members = new Set();
    api.arkretLivekitOnParticipant(handle, id => members.add(id));
    const context = new AudioContext();
    await context.resume();
    const analyser = context.createAnalyser();
    const samples = new Float32Array(analyser.fftSize);
    let source;
    const container = document.querySelector(".call-remote-media");
    window.probe = {
      discovered: () => members.has(remote),
      publish: () => api.arkretLivekitPublish(handle, { audio: true, video: true }),
      install: key => api.arkretLivekitSetE2EEKey(handle, remote, new Uint8Array(key), 0),
      admit: () => api.arkretLivekitAdmit(handle, remote),
      revoke: () => api.arkretLivekitReconcile(handle, [], () => {}, []),
      mute: value => api.arkretLivekitSetMuted(handle, "audio", value),
      async leave() {
        await api.arkretLivekitLeave(handle);
        await context.close();
      },
      sample() {
        const stream = container.querySelector("audio")?.srcObject;
        if (stream !== source?.mediaStream) {
          source?.disconnect();
          source = stream && context.createMediaStreamSource(stream);
          source?.connect(analyser);
        }
        analyser.getFloatTimeDomainData(samples);
        const video = container.querySelector("video");
        return {
          tracks: container.childElementCount,
          frames: video?.getVideoPlaybackQuality().totalVideoFrames ?? 0,
          peak: source ? samples.reduce((m, s) => Math.max(m, Math.abs(s)), 0) : 0,
        };
      },
    };
  }, { url: "ws://" + host + ":" + port, identity, remote: "peer-" + (1 - index),
    credential: token(identity, canSubscribe), sender: [...(canSubscribe ? keys[index] : randomBytes(32))] });
  return page;
}

const sample = page => page.evaluate(() => window.probe.sample());
async function playing(page) {
  const start = await sample(page);
  return waitFor(async () => {
    const now = await sample(page);
    return now.tracks === 2 && now.frames > start.frames && now.peak > 0.005
      && { ...now, previousFrames: start.frames };
  }, "Expected decoded audio and advancing video frames");
}
async function stable(page, predicate, message) {
  for (let i = 0; i < 15; i++) {
    assert(predicate(await sample(page)), message);
    await delay(100);
  }
}

const sfu = spawn(binary, [], { env: { PATH: process.env.PATH, LIVEKIT_CONFIG: JSON.stringify(config) }, stdio: "ignore" });
const stopped = once(sfu, "exit");
try {
  await once(web.listen(0, host), "listening");
  await waitFor(async () => {
    assert.equal(sfu.exitCode, null, "LiveKit exited during startup");
    try { return (await fetch("http://" + host + ":" + port)).ok; } catch { return false; }
  }, "LiveKit did not start");
  const a = await endpoint(0);
  const b = await endpoint(1);
  console.log(version, "Chromium", browsers.map(browser => browser.version()));
  for (const page of [a, b]) {
    await waitFor(() => page.evaluate(() => window.probe.discovered()), "Missing remote participant");
    await page.evaluate(() => window.probe.publish());
  }
  await a.evaluate(key => window.probe.install(key), [...keys[1]]);
  await a.evaluate(() => window.probe.admit());
  await playing(a);
  await stable(b, s => s.tracks === 0, "Unadmitted participant was subscribed");
  await b.evaluate(() => window.probe.admit());
  await waitFor(async () => (await sample(b)).tracks === 2, "Encrypted tracks not attached");
  await stable(b, s => s.frames === 0 && s.peak === 0, "Decoded media before installing the sender key");
  await b.evaluate(key => window.probe.install(key), [...keys[0]]);
  const decoded = await Promise.all([playing(a), playing(b)]);
  console.log("Encrypted audio and video in both directions", decoded);
  await a.evaluate(() => window.probe.mute(true));
  await delay(700);
  const before = await sample(b);
  await stable(b, s => s.peak < 0.001, "Muted audio reached receiver");
  assert((await sample(b)).frames > before.frames, "Audio mute interrupted video");
  await a.evaluate(() => window.probe.mute(false));
  await playing(b);
  await b.evaluate(() => window.probe.revoke());
  await waitFor(async () => !(await sample(b)).tracks, "Revoked subscription still attached");
  await stable(b, s => s.tracks === 0, "Revoked participant resubscribed");
  await playing(a);
  await b.evaluate(() => window.probe.leave());
  await waitFor(async () => !(await sample(a)).tracks, "Departed participant still attached");
  const restricted = await endpoint(1, false);
  await waitFor(() => restricted.evaluate(() => window.probe.discovered()), "Missing sender");
  await restricted.evaluate(key => window.probe.install(key), [...keys[0]]);
  await restricted.evaluate(() => window.probe.admit());
  await stable(restricted, s => s.tracks === 0, "SFU allowed a token without subscription permission");
  await restricted.evaluate(() => window.probe.leave());
  await a.evaluate(() => window.probe.leave());
  assert.deepEqual(errors, []);
  console.log("Admission, missing key, mute/resume, revocation, SFU permission denial, and leave passed");
} finally {
  await Promise.allSettled(browsers.map(browser => browser.close()));
  web.close();
  sfu.kill();
  const deadline = setTimeout(() => sfu.kill("SIGKILL"), 3000);
  await stopped;
  clearTimeout(deadline);
  keys.forEach(key => key.fill(0));
}
