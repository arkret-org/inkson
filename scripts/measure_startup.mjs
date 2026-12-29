// Measure a fresh document and storage partition for every sample.
import { chromium } from "@playwright/test";

const origin = process.argv[2];
const browser = await chromium.launch();
try {
  const samples = [];
  for (let i = 0; i < 3; i++) {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await page.goto(new URL("/login", origin).href, {waitUntil:"domcontentloaded"});
      await page.locator(".auth-primary").first().waitFor({state:"visible", timeout:90000});
      samples.push(await page.evaluate(async () => {
        const login_visible_ms = Math.round(performance.now());
        const { default: init } = await import("/assets/pkg/inkson.js");
        const app = await init();
        return {login_visible_ms, wasm_memory_bytes: app.memory.buffer.byteLength};
      }));
    } finally {
      await context.close();
    }
  }
  console.log(JSON.stringify({browser:browser.version(), samples}));
} finally {
  await browser.close();
}
