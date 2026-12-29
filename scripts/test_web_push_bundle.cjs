// Run against an actual build. Serving no root fallback catches escaped imports.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { once } = require("node:events");
const { chromium } = require("@playwright/test");

const types = {
  ".js": "text/javascript", ".wasm": "application/wasm", ".html": "text/html",
  ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png",
};

async function check(directory, prefix) {
  assert.match(prefix, /^\/(?:[A-Za-z0-9_-]+\/)*$/);
  const root = fs.realpathSync(directory);
  assert.ok(fs.existsSync(path.join(root, ".inkson-generated-web")), "expected a built web application");
  const snippets = "assets/pkg/snippets";
  const adapter = fs.readdirSync(path.join(root, snippets))
    .map(dir => [snippets, dir, "src/push/web_push.js"].join("/"))
    .find(file => fs.existsSync(path.join(root, file)));
  assert.ok(adapter, "Web Push adapter missing from Wasm package");
  const server = http.createServer((request, response) => {
    const { pathname } = new URL(request.url, "http://localhost");
    const file = path.resolve(root, pathname.slice(prefix.length) || "index.html");
    if (!pathname.startsWith(prefix) || !file.startsWith(root + path.sep) ||
        !fs.statSync(file, { throwIfNoEntry: false })?.isFile() ||
        !fs.realpathSync(file).startsWith(root + path.sep)) {
      response.writeHead(404).end();
      return;
    }
    response.setHeader("Content-Type", types[path.extname(file)] || "application/octet-stream");
    fs.createReadStream(file).on("error", () => response.destroy()).pipe(response);
  });
  server.listen(0, "127.0.0.1");
  let browser;
  try {
    await once(server, "listening");
    const origin = "http://127.0.0.1:" + server.address().port;
    browser = await chromium.launch();
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.name));
    page.on("response", response => {
      if (response.status() >= 400) errors.push([response.status(), new URL(response.url()).pathname]);
    });
    await page.route("**/*", route => new URL(route.request().url()).origin === origin
      ? route.continue() : route.abort());
    await page.goto(origin + prefix, { waitUntil: "domcontentloaded" });
    await page.waitForFunction(() => !document.getElementById("arkret-startup") &&
      document.querySelector("#app")?.childElementCount > 0, null, { timeout: 90000 });
    const observed = await page.evaluate(async moduleUrl => {
      const { activatePushWorker } = await import(moduleUrl);
      const worker = await activatePushWorker("service-worker.js");
      const image = new Image();
      image.src = document.getElementById("inkson-logo").href;
      await image.decode();
      return [worker.scope, worker.active.scriptURL, !!worker.pushManager, image.src];
    }, origin + prefix + adapter);
    assert.deepEqual(observed, [origin + prefix, origin + prefix + "service-worker.js",
      true, origin + prefix + "arkret-logo.svg"]);
    assert.deepEqual(errors, []);
    console.log("Web application and push worker active under", prefix);
  } finally {
    await browser?.close();
    server.close();
  }
}

check(process.argv[2], process.argv[3] || "/").catch(error => {
  console.error(error);
  process.exitCode = 1;
});
