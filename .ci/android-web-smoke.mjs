// Check the extracted APK's Web/WASM payload. This does not emulate the Java host.
import { chromium, devices, expect } from '@playwright/test';

const origin = 'http://127.0.0.1:4727';
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ ...devices['Pixel 7'], serviceWorkers: 'block' });
  page.on('pageerror', error => console.error(error));
  page.on('console', msg => {
    if (msg.type() === 'error') console.error(msg.text());
  });
  await page.route('**/*', route => new URL(route.request().url()).origin === origin
    ? route.continue() : route.abort());
  await page.goto(origin);
  await expect(page.locator('#arkret-startup')).toHaveCount(0, { timeout: 60000 });
  await expect(page.locator('#app')).toContainText(/\S/, { timeout: 10000 });
  console.log('Bundled client started at mobile viewport with external requests blocked.');
} finally {
  await browser.close();
}
