import { inputByClass } from "./uiControl";
import { byClass } from "./strandsHarness";
import { expect, test, type Page } from "@playwright/test";
import {
  CURRENT_ASSISTANT_ACCOUNT_ID,
  CURRENT_ASSISTANT_CORE_ID,
  CURRENT_ACCOUNT_ID,
  validateMockSchema,
} from "./mockArkretApi";
import {
  registerStrandsBeforeEach,
  CURRENT_PRINCIPAL_DID,
  DEMO_REALM,
  DEMO_BOARD_SPACE,
  dismissBlockingRecoveryModal,
  dismissHistoryRecoveryModal,
  refreshServer,
  gotoAndDismissRecovery,
  openDiscussion,
  openKanban,
  submittedEvent,
} from "./strandsHarness";

async function openRealmActions(page: Page) {
  const title = (await page.locator(".realm-header:visible .topbar-context-title").innerText()).trim();
  const row = page.locator(".shell.app").last().locator(".sidebar-row").filter({ hasText: title }).first();
  await row.hover();
  await row.getByRole("button", { name: "Realm actions", exact: true }).click();
  return page.locator(".realm-row-actions-panel:visible");
}

async function openNewBoard(page: Page) {
  const menu = await openRealmActions(page);
  await menu.getByRole("button", { name: "New Board", exact: true }).click();
}

async function openBoardManagement(page: Page) {
  const realm = (await page.locator(".selected-realm-id").last().textContent())!.trim();
  await gotoAndDismissRecovery(page, "/realms/" + realm + "/settings/boards");
  await expect(page.locator(".board-management-panel")).toBeVisible();
}

registerStrandsBeforeEach();

test("Realm header switches Boards and Chats with icons and no action buttons", async ({ page }, testInfo) => {
  await openKanban(page);
  const header = page.locator(".realm-header:visible");
  const selector = header.getByRole("button", { name: "Switch board or chat", exact: true });
  await expect(selector).toBeEnabled({ timeout: 120_000 });
  await expect(header.locator(".board-select-label, .board-selector-actions, .topbar-current-surface, .realm-nav-inline, .realm-view-select-host")).toHaveCount(0);
  await expect(header.getByRole("link", { name: /^(Boards|Members|Settings)$/ })).toHaveCount(0);
  await expect(header.getByRole("button", { name: /^(New Board|Archive board)$/ })).toHaveCount(0);
  const group = page.locator(".sidebar-realm-group").filter({ hasText: "Arkret Demo Realm" });
  const expected = await group.locator(".sidebar-realm-content").allTextContents();
  const board = (await group.locator(".sidebar-board-link").first().innerText()).trim();
  const chat = (await group.locator(".sidebar-chat-link").first().innerText()).trim();
  const panel = page.locator(".realm-content-menu:visible");
  for (const width of [1280, 900, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await selector.click();
    await expect(panel).toBeVisible();
    await expect(panel.getByRole("menuitem")).toHaveText(expected);
    for (const item of await panel.getByRole("menuitem").all()) {
      const icon = (await item.locator("svg").first().boundingBox())!;
      const label = (await item.locator(".sapid-menu-item-label").boundingBox())!;
      expect(icon.x).toBeLessThan(label.x);
    }
    const trigger = (await selector.boundingBox())!;
    const popup = (await panel.boundingBox())!;
    if (width >= 900) expect(trigger.width).toBeGreaterThanOrEqual(250);
    expect(Math.abs(trigger.width - popup.width)).toBeLessThanOrEqual(2);
    expect(await panel.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    expect(popup.x).toBeGreaterThanOrEqual(0);
    expect(popup.x + popup.width).toBeLessThanOrEqual(width);
    await page.screenshot({ path: testInfo.outputPath("realm-switcher-" + width + ".png") });
    await page.keyboard.press("Escape");
    await expect(panel).not.toBeVisible();
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  await selector.click();
  await panel.getByRole("menuitem", { name: chat, exact: true }).click();
  await expect(page).toHaveURL(/\/chat\/[^/]+\/ak(?:%3A|:)strand/);
  await expect(selector).toContainText(chat);
  await expect(selector.locator("svg")).toHaveCount(2);
  await selector.click();
  await panel.getByRole("menuitem", { name: board, exact: true }).click();
  await expect(page).toHaveURL(/\/kanban\/[^/]+\/board\//);
  await expect(selector).toContainText(board);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissBlockingRecoveryModal(page);
  await expect(selector).toContainText(board);
  const realmMenu = await openRealmActions(page);
  await expect(realmMenu.getByRole("link", { name: "Members", exact: true })).toBeVisible();
  await expect(realmMenu.getByRole("link", { name: "Settings", exact: true })).toBeVisible();
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

for (const width of [1440, 390]) {
  test(`board header searches cards and messages at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 800 });
    await openKanban(page);
    const header = page.locator(".realm-header:visible");
    const field = header.locator(".realm-search-field");
    const input = inputByClass(header, "realm-search-input");
    const results = page.getByRole("dialog", { name: "Search results" });
    const rows = results.locator(".realm-search-result");
    await expect(input).toBeInViewport({ ratio: 1 });
    await expect(results).toBeHidden();
    const frame = (await header.boundingBox())!;
    const box = (await field.boundingBox())!;
    expect(Math.abs(frame.x + frame.width / 2 - box.x - box.width / 2)).toBeLessThanOrEqual(2);

    await input.fill("  BETA legal ");
    await expect(input).toBeFocused();
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("Legal review for public beta");
    const location = await rows.first().locator(".realm-search-result-location").innerText();
    expect(location).toContain(" / ");
    await input.fill(location.split(" / ").at(-1)!);
    await expect(rows.filter({ hasText: "Legal review for public beta" })).toBeVisible();
    const popup = (await results.boundingBox())!;
    expect(popup.y).toBeGreaterThanOrEqual(box.y + box.height - 1);
    expect(Math.abs(popup.width - box.width)).toBeLessThanOrEqual(2);
    expect(popup.x).toBeGreaterThanOrEqual(0);
    expect(popup.x + popup.width).toBeLessThanOrEqual(width + 1);
    await input.fill("   ");
    await expect(results).toBeHidden();
    await input.fill("legal review");
    await expect(rows.first()).toBeVisible();
    await header.locator(".topbar-context-title").click();
    await expect(results).toBeHidden();
    await input.fill("not-a-realm-result-7285");
    await expect(results).toContainText("No matches found");

    const message = "Alice sent a message in Demo Realm";
    await input.fill(message);
    await expect(rows.first()).toContainText(message);
    await results.getByRole("button", { name: "Search messages across Realms" }).click();
    await expect(rows.first()).toContainText(message);
    await results.getByRole("button", { name: "Back to this Realm" }).click();
    await expect(input).toHaveValue(message);
    await page.keyboard.press("Escape");
    await expect(results).toBeHidden();

    await input.click();
    await expect(rows.first()).toContainText(message);
    await input.fill("Secondary board card");
    const other = rows.filter({ hasText: "Secondary board card" });
    await expect(other).toContainText("Secondary planning board / ");
    await page.screenshot({ path: testInfo.outputPath(`realm-search-${width}.png`) });
    if (width === 390) await other.click();
    else await input.press("Enter");
    await expect(results).toBeHidden();
    await expect(page.locator(".card-detail-modal")).toContainText("Secondary board card");
    await page.locator(".card-detail-close-button").click();
    await expect(page.locator(".kanban-board-grid")).toContainText("Secondary board card");
    await input.fill("legal review");
    await rows.filter({ hasText: "Legal review for public beta" }).click();
    await expect(page.locator(".card-detail-modal")).toContainText("Legal review for public beta");
    await page.locator(".card-detail-close-button").click();
    await input.fill("Operations");
    await rows.getByText("Operations", { exact: true }).click();
    await expect(page).toHaveURL(/\/chat\/[^/]+\/ak(?:%3A|:)strand/);
    await input.fill("Secondary planning board");
    await rows.filter({ has: page.locator(".realm-search-result-location", { hasText: /^Board$/ }) }).click();
    await expect(page.locator(".kanban-board-grid")).toContainText("Secondary board card");
    if (width === 1440) {
      await page.getByRole("link", { name: "Launch Realm", exact: true }).click();
      await expect(input).toHaveValue("");
      for (const query of ["Secondary board card", message]) {
        await input.fill(query);
        await expect(results).toContainText("No matches found");
        await expect(rows).toHaveCount(0);
      }
    }
    expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
  });
}

test("horizontal board scrolling stays at the bottom of the workspace", async ({ page }) => {
  await openKanban(page);
  const grid = page.locator(".kanban-board-grid");
  await expect(grid.locator(".board-card").first()).toBeVisible();
  for (const width of [1144, 390]) {
    for (const height of [748, 200]) {
      await page.setViewportSize({ width, height });
      await expect.poll(() => grid.evaluate(node =>
        Math.abs(node.getBoundingClientRect().bottom - node.closest(".workspace")!.getBoundingClientRect().bottom),
      )).toBeLessThanOrEqual(1);
      expect(await grid.evaluate(node => {
        node.scrollLeft = node.scrollWidth;
        return node.scrollLeft;
      })).toBeGreaterThan(0);
      const columns = grid.locator(".board-column");
      await expect.poll(() => columns.evaluateAll(nodes => nodes.some(column =>
        column.scrollHeight > column.clientHeight + 1,
      ))).toBe(height === 200);
    }
  }
});

test("a board without archives keeps its toolbar and columns in place when adding a list", async ({ page }) => {
  await openKanban(page);
  await expect(page.locator(".kanban-maintenance")).toHaveCount(0);
  const toolbar = page.locator(".realm-header:visible");
  const columns = page.locator(".kanban-board-grid");
  const add = columns.locator(".board-toolbar-add-list .sapid-popover-trigger");
  const title = inputByClass(page, "new-column-input");
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 800 });
    const listBoxes = await columns.locator(".board-column").evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().right));
    const addBox = (await add.boundingBox())!;
    expect(listBoxes.length).toBeGreaterThan(0);
    expect(addBox.x).toBeGreaterThanOrEqual(Math.max(...listBoxes));
    await add.click({ trial: true });
    const toolbarBefore = await toolbar.boundingBox();
    const columnsBefore = await columns.boundingBox();
    await add.click();
    await expect(title).toBeInViewport();
    expect(await toolbar.boundingBox()).toEqual(toolbarBefore);
    expect(await columns.boundingBox()).toEqual(columnsBefore);
    await title.fill("Planning");
    await page.keyboard.press("Escape");
    await expect(title).toBeHidden();
    await add.click();
    await expect(title).toBeVisible();
    await expect(title).toHaveValue("Planning");
    await page.keyboard.press("Escape");
    await expect(title).toBeHidden();
    await expect(add).toHaveAttribute("aria-expanded", "false");
  }
});

test("kanban coalesces delayed inventory reads into one worker", async ({ page }, testInfo) => {
  const projectionStarted = Date.now();
  const projectionTimeline: Array<{ elapsed: number; kind: string; value: string }> = [];
  page.on("console", message => {
    if (message.text().includes("kanban projection ")) projectionTimeline.push({ elapsed:Date.now()-projectionStarted, kind:"console", value:message.text() });
  });
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (/\/realms\/[^/]+\/(spaces|strands)$/.test(path)) projectionTimeline.push({ elapsed:Date.now()-projectionStarted, kind:"request", value:request.method()+" "+path });
  });
  try {

  const requests = new Map<import("@playwright/test").Request, "spaces" | "strands">();
  const active = { spaces: 0, strands: 0 };
  const maximum = { spaces: 0, strands: 0 };
  const totals = { spaces: 0, strands: 0 };
  const inventoryResponses = { spaces: [] as number[], strands: [] as number[] };
  page.on("response", response => {
    const collection = requests.get(response.request());
    if (collection) inventoryResponses[collection].push(response.status());
  });
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    const match = path.match(/\/_arkret\/self\/realms\/([^/]+)\/(spaces|strands)$/);
    if (!match || decodeURIComponent(match[1]) !== DEMO_REALM) return;
    const collection = match[2] as "spaces" | "strands";
    if (request.method() !== "GET") return;
    requests.set(request, collection);
    totals[collection]++;
    maximum[collection] = Math.max(maximum[collection], ++active[collection]);
  });
  const finish = (request: import("@playwright/test").Request) => {
    const collection = requests.get(request);
    if (!collection) return;
    active[collection]--;
    requests.delete(request);
  };
  page.on("requestfinished", finish);
  page.on("requestfailed", finish);
  await page.route("**/_arkret/self/realms/*/*", async route => {
    if (/\/(spaces|strands)$/.test(new URL(route.request().url()).pathname)) {
      // Keep initial requests in flight while account/current updates arrive.
      await new Promise(resolve => setTimeout(resolve, 300));
    }
    await route.fallback();
  });
  await openKanban(page);
  for (const statuses of Object.values(inventoryResponses)) {
    await expect.poll(() => statuses.includes(200)).toBe(true);
    expect(statuses).not.toContain(404);
  }
  await expect.poll(() => active.spaces + active.strands).toBe(0);
  expect(maximum.spaces).toBeLessThanOrEqual(1);
  expect(maximum.strands).toBeLessThanOrEqual(1);
  const settled = { ...totals };
  for (let index = 0; index < 20; index++) {
    await byClass(page, "kanban-card").first().click();
    await expect(byClass(page, "card-detail-edit-button")).toBeEnabled();
    await byClass(page, "card-detail-close-button").click();
  }
  await expect.poll(() => active.spaces + active.strands).toBe(0);
  expect(totals).toEqual(settled);
  await testInfo.attach("kanban-inventory-concurrency.json", {
    body: Buffer.from(JSON.stringify({ totals, maximum, inventoryResponses }, null, 2)),
    contentType: "application/json",
  });

  } finally {
    await testInfo.attach("kanban-projection-lifecycle.json", { body:Buffer.from(JSON.stringify(projectionTimeline,null,2)), contentType:"application/json" });
  }
});

test("kanban card detail embeds discussion without boundary copy", async ({
  page,
}) => {
  await openKanban(page);
  await byClass(page, "kanban-card").first().click();
  const detailPopup = byClass(page, "card-detail-modal");
  await expect(byClass(page, "card-detail-overlay")).toBeVisible();
  await expect(detailPopup).toHaveAttribute("role", "dialog");
  await expect(detailPopup).toContainText("Discussion");
  await expect(detailPopup).not.toContainText("Primary discussion");
  await expect(detailPopup).not.toContainText("Launch discussion");
  await expect(detailPopup).not.toContainText(
    "card visibility != discussion visibility",
  );
  await byClass(detailPopup, "card-detail-edit-button").click();
  await expect(
    byClass(detailPopup, "card-detail-save-button"),
  ).toBeVisible();
  await expect(
    byClass(detailPopup, "card-detail-cancel-edit-button"),
  ).toBeVisible();
  const descriptionTab = byClass(detailPopup, "card-detail-tab-description");
  const synthesisTab = byClass(detailPopup, "card-detail-tab-synthesis");
  const discussionTab = byClass(detailPopup, "card-detail-tab-discussion");
  await expect(descriptionTab).toBeEnabled();
  await expect(synthesisTab).toBeEnabled();
  await expect(discussionTab).toBeEnabled();
  const saveButtonBox = await byClass(detailPopup, "card-detail-save-button")
    .boundingBox();
  const cancelButtonBox = await byClass(detailPopup, "card-detail-cancel-edit-button")
    .boundingBox();
  if (!saveButtonBox || !cancelButtonBox) {
    throw new Error("card detail edit action buttons were not measurable");
  }
  expect(saveButtonBox.height).toBeLessThanOrEqual(44);
  expect(cancelButtonBox.height).toBeLessThanOrEqual(44);
  await byClass(detailPopup, "card-detail-cancel-edit-button").click();

  await descriptionTab.click();
  await byClass(detailPopup, "card-detail-edit-description-button").click();
  await expect(
    detailPopup.getByRole("textbox", { name: "Description", exact: true }),
  ).toBeVisible();
  await synthesisTab.click();
  await expect(synthesisTab).toHaveAttribute("aria-selected", "true");
  await expect(
    detailPopup.getByRole("textbox", { name: "Synthesis", exact: true }),
  ).toBeVisible();
  await discussionTab.click();
  await expect(discussionTab).toHaveAttribute("aria-selected", "true");
  await synthesisTab.click();
  await expect(
    detailPopup.getByRole("textbox", { name: "Synthesis", exact: true }),
  ).toBeVisible();
  await descriptionTab.click();
  await expect(
    detailPopup.getByRole("textbox", { name: "Description", exact: true }),
  ).toBeVisible();
  await byClass(detailPopup, "card-detail-cancel-edit-button").click();
  await synthesisTab.click();
  await expect(byClass(detailPopup, "card-synthesis-panel")).toBeVisible();
  await detailPopup.locator(".card-detail-sidebar-content").getByRole("tab", { name: /^Members/ }).click();
  const selfMention = page.getByRole("button", {
    name: "Mention alice:local.host",
    exact: true,
  });
  const agentMention = page.getByRole("button", {
    name: "Mention assistant",
    exact: true,
  });
  await expect(selfMention).toContainText("alice:local.host");
  await expect(byClass(selfMention, "card-detail-member")).not.toContainText(CURRENT_PRINCIPAL_DID);
  const agentRow = byClass(detailPopup, "card-detail-agent-row");
  await expect(agentMention).toHaveAccessibleDescription(
    `Agent: ${CURRENT_ASSISTANT_CORE_ID} · Principal: ${CURRENT_ASSISTANT_ACCOUNT_ID.principal_id} · Station: ${CURRENT_ASSISTANT_ACCOUNT_ID.station_id}`,
  );
  await expect(byClass(agentMention, "card-detail-member")).toHaveText(
    "assistant",
  );
  await expect(agentMention).toContainText("Private agent");

  await agentMention.click();
  await expect(
    byClass(detailPopup, "card-detail-tab-discussion"),
  ).toHaveAttribute("aria-selected", "true");
  await expect(byClass(page, "chat-panel")).toBeVisible();
  await expect(byClass(page, "open-primary-discussion")).toHaveCount(0);
  await expect(inputByClass(detailPopup, "chat-input")).toHaveValue(
    "@me/assistant ",
  );
  await byClass(detailPopup, "mention-chip").getByRole("button").click();
  await inputByClass(detailPopup, "chat-input").fill("");
  await selfMention.click();
  await expect(inputByClass(detailPopup, "chat-input")).toHaveValue("@me ");
  await expect(inputByClass(detailPopup, "chat-input")).toBeFocused();
  const popupBox = await detailPopup.boundingBox();
  if (!popupBox) {
    throw new Error("card detail modal bounding box was unavailable");
  }
  await page.mouse.move(popupBox.x + popupBox.width / 2, popupBox.y + 24);
  await page.mouse.down();
  await page.mouse.move(12, 12, { steps: 4 });
  await page.mouse.up();
  await expect(detailPopup).toBeVisible();
  await page.mouse.click(12, 12);
  await expect(detailPopup).toHaveCount(0);

  await byClass(page, "kanban-card").first().click();
  await expect(detailPopup).toBeVisible();
  await byClass(page, "card-detail-close-button").click();
  await expect(detailPopup).toHaveCount(0);
});

test("fresh Sidecar rejection preserves its bound draft without publishing to the encrypted Realm", async ({
  page,
}) => {
  await openKanban(page);
  const sourceCard = byClass(page, "kanban-card").first();
  const sourceRealm = decodeURIComponent(new URL(page.url()).pathname.split("/kanban/")[1].split("/")[0]);
  await sourceCard.click();
  await expect(page).toHaveURL(/\/task\/ak:strand:[A-Za-z0-9_-]{44}/);
  const sourceStrand = decodeURIComponent(new URL(page.url()).pathname.split("/task/")[1]);
  expect(sourceStrand).toMatch(/^ak:strand:[A-Za-z0-9_-]{44}$/);
  const detailPopup = byClass(page, "card-detail-modal");
  let ensureRequests = 0;
  let messageSubmissions = 0;
  const ensureBodies: Record<string, any>[] = [];
  await page.route("**/_arkret/self/sidecars/ensure", async (route) => {
    const body = route.request().postDataJSON();
    validateMockSchema("schemas/principal-operations.schema.json#/$defs/sidecar_ensure_request_body", body);
    ensureBodies.push(body);
    const problem = {
      type: "https://arkret.org/problems/service_unavailable",
      title: "Service unavailable", status: 503,
      detail: "Private Sidecar creation is unavailable.",
    };
    validateMockSchema("schemas/http-problem-details.schema.json", problem);
    await route.fulfill({status: 503, contentType: "application/problem+json", body: JSON.stringify(problem)});
  });
  page.on("request", (request) => {
    if (request.url().includes("/_arkret/self/sidecars/ensure")) {
      ensureRequests += 1;
    }
    if (
      request.method() === "POST" &&
      new URL(request.url()).pathname === "/_arkret/self/events"
    ) {
      messageSubmissions += 1;
    }
  });
  await detailPopup.locator(".card-detail-sidebar-content").getByRole("tab", { name: /^Members/ }).click();
  await byClass(byClass(detailPopup, "card-detail-agent-row"), "card-detail-member-mention-button")
    .click();
  await expect(inputByClass(detailPopup, "chat-input")).toHaveValue("@me/assistant ");
  await inputByClass(detailPopup, "chat-input").fill("@me/assistant hello");

  await expect(detailPopup.getByText(
    "Agent modes are unknown or these targets cannot share a scope. Edit the mentions to continue.",
    { exact: true },
  )).toHaveCount(0);
  await expect(byClass(detailPopup, "epoch-update-required-banner")).toContainText(
    "Waiting for this device's encryption keys. Keep this conversation open to receive the MLS Welcome.",
  );
  const send = byClass(detailPopup, "send-chat-button");
  await expect(byClass(detailPopup, "composer-send-diagnostic")).toHaveText("Open Private Sidecar and send");
  await expect(send).toBeEnabled();
  await send.click();
  await expect(page.getByText(/Could not open private AI sidecar:/)).toBeVisible();
  await expect(byClass(page, "sidecar-context-strip")).toHaveCount(0);
  await page.waitForTimeout(300);
  expect(ensureRequests).toBeGreaterThanOrEqual(1);
  expect(ensureBodies.length).toBeGreaterThanOrEqual(1);
  for (const body of ensureBodies) {
    expect(body.create_event.actor_id.account_id).toEqual(CURRENT_ACCOUNT_ID);
    expect(body.create_event.payload.source_realm_id).toBe(sourceRealm);
    expect(body.context_attach_event.payload.source_context_ref).toEqual({kind: "strand", strand_id: sourceStrand});
  }
  expect(messageSubmissions).toBe(0);
  await expect(inputByClass(detailPopup, "chat-input")).toHaveValue("@me/assistant hello");
  await expect(byClass(detailPopup, "mention-chip")).toHaveCount(1);
  await expect(byClass(detailPopup, "mention-chip")).toHaveAccessibleDescription(
    `Principal: ${CURRENT_ASSISTANT_ACCOUNT_ID.principal_id} · Station: ${CURRENT_ASSISTANT_ACCOUNT_ID.station_id}`,
  );
  await expect(byClass(detailPopup, "chat-message")).toHaveCount(0);
});

test("kanban hides list creation until a board exists", async ({ page }) => {
  let boardAccepted = false;
  await page.route(
    (url) => /^\/_arkret\/self\/realms\/[^/]+\/spaces$/.test(url.pathname),
    async (route) => {
      if (boardAccepted) return route.fallback();
      const realmId = decodeURIComponent(
        new URL(route.request().url()).pathname.split("/")[4],
      );
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          realm_id: realmId, total_count: 0, spaces: [], has_more: false,
        }),
      });
    },
  );
  await page.route(
    (url) => /^\/_arkret\/self\/realms\/[^/]+\/strands$/.test(url.pathname),
    async (route) => {
      if (boardAccepted) return route.fallback();
      const realmId = decodeURIComponent(
        new URL(route.request().url()).pathname.split("/")[4],
      );
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          realm_id: realmId, total_count: 0, strands: [], has_more: false,
        }),
      });
    },
  );

  await gotoAndDismissRecovery(page, `/kanban/${DEMO_REALM}`);
  await expect(byClass(page, "kanban-panel")).toBeVisible();
  await expect(byClass(page, "board-projection-toggle")).toHaveCount(0);
  await expect(byClass(page, "board-queue-toggle")).toHaveCount(0);
  await expect(byClass(page, "kanban-empty-board")).toContainText(
    "No board selected",
  );
  await expect(byClass(page, "add-column-button")).toHaveCount(0);
  await expect(page.locator(".board-toolbar-add-list")).toHaveCount(0);
  await expect(byClass(page, "view-renderer-switcher")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Switch board or chat" })).not.toContainText(
    "BOARD",
  );

  await expect(page.locator(".realm-header:visible .board-selector-actions")).toHaveCount(0);
  await openNewBoard(page);
  await expect(inputByClass(page, "new-board-title-input")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(inputByClass(page, "new-board-title-input")).toHaveCount(0);

  let acceptBoardCreate: (() => void) | undefined;
  const boardCreateGate = new Promise<void>((resolve) => {
    acceptBoardCreate = resolve;
  });
  await page.route("**/_arkret/self/events", async (route) => {
    const request = route.request();
    if (request.method() !== "POST") {
      await route.fallback();
      return;
    }
    const event = submittedEvent(request.postDataJSON());
    const object = event?.payload?.object;
    if (event?.kind === "ak.space.create" && object?.kind === "board") {
      expect(object.rank).toMatch(/^[A-Za-z0-9]{1,128}$/);
      await boardCreateGate;
    }
    await route.fallback();
  });

  await openNewBoard(page);
  await inputByClass(page, "new-board-title-input").fill("Design board");
  await byClass(page, "create-board-space-button").click();
  await expect(page.locator(".board-toolbar-add-list")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Switch board or chat" })).toContainText("Design board");
  await expect(page.locator(".pending-board-title")).toHaveText("Design board");
  expect(await page.locator(".kanban-board-grid").evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  await expect(page.getByRole("button", { name: "Retry creation" })).toHaveCount(0);
  expect(new URL(page.url()).pathname).not.toContain("/board/");

  boardAccepted = true;
  acceptBoardCreate?.();
  await expect(page).toHaveURL(/\/board\/ak:space:[^/]+$/);
  await expect(page.getByRole("button", { name: "Switch board or chat" })).toContainText("Design board");
  await expect(page.locator(".board-first-list")).toContainText("No lists yet");
  await expect(page.locator(".kanban-board-grid")).toHaveCSS("flex-direction", "column");
  const addList = page.locator(".board-toolbar-add-list .sapid-popover-trigger");
  if (await addList.getAttribute("aria-expanded") !== "true") await addList.click();
  await inputByClass(page, "new-column-input").fill("Planning");
  await expect(inputByClass(page, "new-column-input")).toHaveValue("Planning");
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

async function holdOutboundRead(page: import("@playwright/test").Page) {
  await page.evaluate(() => {
    const get = IDBObjectStore.prototype.get;
    IDBObjectStore.prototype.get = function (key) {
      const request = get.call(this, key);
      if (typeof key === "string" && key.startsWith("inkson.outbound.v1::") && key.endsWith(".standard")) {
        request.addEventListener("success", event => {
          event.stopImmediatePropagation();
          document.documentElement.dataset.outboundReadHeld = "true";
        }, { once: true });
      }
      return request;
    };
  });
}

test("an unsigned list disappears after reload and can be created once", async ({ page }) => {
  await openKanban(page);
  const title = "Interrupted list";
  const add = page.locator(".board-toolbar-add-list .sapid-popover-trigger");
  const column = byClass(page, "kanban-column").filter({ hasText: title });
  const submits: string[] = [];
  page.on("request", request => {
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return;
    const event = submittedEvent(request.postDataJSON());
    if (event?.payload?.object?.title === title) submits.push(event.event_id);
  });
  await add.click();
  await inputByClass(page, "new-column-input").fill(title);
  const grid = byClass(page, "kanban-board-grid");
  const gridTop = (await grid.boundingBox())!.y;
  await holdOutboundRead(page);
  await byClass(page, "add-column-button").click();
  await expect(page.locator("html")).toHaveAttribute("data-outbound-read-held", "true");
  await expect(column).toHaveCount(1);
  await expect(page.locator(".topbar-context").getByRole("button", { name: "Saving changes" })).toBeVisible();
  expect((await grid.boundingBox())!.y).toBe(gridTop);
  expect(submits).toHaveLength(0);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(add).toBeVisible();
  await expect(column).toHaveCount(0);
  await add.click();
  await inputByClass(page, "new-column-input").fill(title);
  await byClass(page, "add-column-button").click();
  await expect.poll(() => submits.length).toBe(1);
  await expect(column).toHaveCount(1);
  await expect(page.locator(".topbar-context").getByRole("button", { name: "Changes saved" })).toBeVisible();
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test("an interrupted Board draft can be retried once after reload", async ({ page }) => {
  await openKanban(page);
  await openNewBoard(page);
  const title = "Interrupted board";
  await inputByClass(page, "new-board-title-input").fill(title);
  const submitted: string[] = [];
  page.on("request", request => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/_arkret/self/events") {
      const event = submittedEvent(request.postDataJSON());
      if (event?.payload?.object?.title === title) submitted.push(event.event_id);
    }
  });
  // Lose the page after the optimistic draft is visible, before the writer
  // can enqueue its signed request. Reload restores the real IndexedDB API.
  await holdOutboundRead(page);
  await byClass(page, "create-board-space-button").click();
  await expect(page.locator("html")).toHaveAttribute("data-outbound-read-held", "true");
  await expect(byClass(page, "board-space-selector")).toContainText(`${title} (creating)`);
  expect(submitted).toHaveLength(0);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(byClass(page, "board-space-selector")).toContainText(`${title} (creation interrupted)`);
  await expect(byClass(page, "kanban-column")).toHaveCount(0);
  const retry = page.getByRole("button", { name: "Retry creation", exact: true });
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect(page).toHaveURL(/\/board\/ak:space:[^/]+$/);
  await expect(page.getByRole("button", { name: "Switch board or chat" })).toHaveText(title);
  expect(submitted).toHaveLength(1);
  expect(decodeURIComponent(new URL(page.url()).pathname).split("/board/").pop())
    .toBe(submitted[0].replace("ak:event:", "ak:space:"));
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test("kanban submits canonical card-create events", async ({ page }) => {
  await openKanban(page);
  await byClass(page, "add-card-button").first().click();
  await inputByClass(page, "new-card-title-input").fill("Move-backed card");
  const eventSubmit = page.waitForRequest(
    (request) =>
      request.url().includes("/_arkret/self/events") &&
      request.method() === "POST",
  );
  const moveSubmit = page.waitForRequest((request) => {
    if (!request.url().includes("/_arkret/self/events") || request.method() !== "POST") {
      return false;
    }
    return submittedEvent(request.postDataJSON())?.kind === "ak.strand.move";
  });
  await byClass(page, "save-card-button").click();
  const eventBody = submittedEvent(
    await eventSubmit.then((request) => request.postDataJSON()),
  );
  expect(eventBody.kind).toBe("ak.strand.create");
  expect(eventBody.payload.object.metadata.fields.board_space_id).toBeUndefined();
  expect(eventBody.payload.object.metadata.fields.list_space_id).toBeUndefined();
  expect(eventBody.payload.object.metadata.fields.rank).toBeUndefined();
  expect(eventBody.payload.components).toBeUndefined();
  const moveBody = submittedEvent(
    await moveSubmit.then((request) => request.postDataJSON()),
  );
  expect(moveBody.payload.board_space_id).toBe(DEMO_BOARD_SPACE);
  expect(moveBody.payload.target_space_id).toMatch(/^ak:space:/);
  expect(moveBody.payload.strand_id).toMatch(/^ak:strand:/);
  await expect(page.locator(".topbar-context").getByRole("button", { name: "Changes saved" })).toBeVisible();
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(byClass(page, "kanban-panel")).toBeVisible();
  await expect(byClass(page, "kanban-board-grid")).toContainText(
    "Move-backed card",
  );
});

test("restart resumes a committed Card create before its Move was persisted", async ({ page }) => {
  await openKanban(page);
  // Stop the encryption of the first vault write that binds the Move. The
  // previous committed Create and its unplaced plan survive the reload.
  await page.evaluate(() => {
    const encrypt = SubtleCrypto.prototype.encrypt;
    SubtleCrypto.prototype.encrypt = function (algorithm, key, data) {
      const text = new TextDecoder().decode(data);
      if (text.includes('"card_placements"') && text.includes('"move_event"')) {
        document.documentElement.dataset.moveWriteHeld = "true";
        return new Promise<ArrayBuffer>(() => {});
      }
      return encrypt.call(this, algorithm, key, data);
    };
  });
  const creates: string[] = [];
  const moves: string[] = [];
  page.on("request", request => {
    if (request.method() !== "POST" || !request.url().endsWith("/_arkret/self/events")) return;
    const event = submittedEvent(request.postDataJSON());
    if (event?.kind === "ak.strand.create") creates.push(event.event_id);
    if (event?.kind === "ak.strand.move") moves.push(event.payload.strand_id);
  });
  await byClass(page, "add-card-button").first().click();
  await inputByClass(page, "new-card-title-input").fill("Restarted placement");
  await byClass(page, "save-card-button").click();
  await expect(page.locator("html")).toHaveAttribute("data-move-write-held", "true");
  expect(creates).toHaveLength(1);
  expect(moves).toEqual([]);
  const receipt = page.waitForResponse(response => {
    const request = response.request();
    return request.method() === "POST" && request.url().endsWith("/_arkret/self/events") &&
      submittedEvent(request.postDataJSON())?.kind === "ak.strand.move";
  });
  await page.reload({ waitUntil: "domcontentloaded" });
  const response = await receipt;
  const move = submittedEvent(response.request().postDataJSON());
  expect((await response.json()).commit.event_ref).toBe(move.event_id);
  expect(creates).toHaveLength(1);
  expect(moves).toEqual([creates[0].replace("ak:event:", "ak:strand:")]);
});

test("a card flashes its creation receipt once and stays clear after reload", async ({ page }) => {
  await openKanban(page);
  const title = "Receipt flash card";
  const success = ".write-state-synced, .write-state-accepted";
  const cards = page.locator(".kanban-card");
  const tile = cards.filter({ hasText: title });
  await expect(cards.first()).toBeVisible();
  await expect(cards.locator(success)).toHaveCount(0);

  await page.evaluate(({ title, success }) => {
    const trace: { visible: boolean; time: number }[] = [];
    Object.assign(window, { cardReceiptTrace: trace });
    const observer = new MutationObserver(() => {
      const card = [...document.querySelectorAll(".kanban-card")].find(
        node => node.querySelector(".board-card-title")?.textContent === title,
      );
      const visible = Boolean(card?.querySelector(success));
      if (visible !== (trace.at(-1)?.visible ?? false)) {
        trace.push({ visible, time: performance.now() });
      }
    });
    observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["class"] });
  }, { title, success });
  await byClass(page, "add-card-button").first().click();
  await inputByClass(page, "new-card-title-input").fill(title);
  await byClass(page, "save-card-button").click();
  const trace = () => page.evaluate(() =>
    (window as Window & { cardReceiptTrace?: { visible: boolean; time: number }[] }).cardReceiptTrace ?? [],
  );
  await expect.poll(async () => (await trace()).map(entry => entry.visible), { timeout: 60_000 }).toEqual([true, false]);
  const [shown, hidden] = await trace();
  expect(hidden.time - shown.time).toBeGreaterThanOrEqual(1900);
  expect(hidden.time - shown.time).toBeLessThan(3500);

  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(tile).toBeVisible();
  await expect(cards.locator(success)).toHaveCount(0);
});

test("a card sends its archive action from the small icon in its top corner", async ({ page }) => {
  await openKanban(page);
  const tile = page.locator(".kanban-card").filter({ hasText: "Legal review for public beta" });
  await tile.hover();
  const archive = tile.getByRole("button", { name: "Archive card", exact: true });
  await expect(archive).toHaveText("");
  await expect(archive.locator(".ui-icon")).toBeVisible();
  const box = (await tile.boundingBox())!;
  const button = (await archive.boundingBox())!;
  for (const inset of [button.y - box.y, box.x + box.width - button.x - button.width]) {
    expect(inset).toBeGreaterThanOrEqual(0);
    expect(inset).toBeLessThanOrEqual(8);
  }
  expect(button.width).toBeLessThanOrEqual(26);
  expect(button.height).toBeLessThanOrEqual(26);

  // The native fixture projects card creation and placement. Capture the
  // archive command at the HTTP boundary to verify the button independently.
  let target: string | undefined;
  await page.route("**/_arkret/self/events", async route => {
    const request = route.request();
    const event = request.method() === "POST" ? submittedEvent(request.postDataJSON()) : undefined;
    if (event?.kind === "ak.strand.archive") {
      target = event.payload.target_ref;
      await route.abort();
    } else {
      await route.fallback();
    }
  });
  await archive.click();
  await expect.poll(() => target).toMatch(/^ak:strand:/);
  await expect(byClass(page, "card-detail-modal")).toHaveCount(0);
});

test("card create receipt survives opening the optimistic card", async ({
  page,
}) => {
  await openKanban(page);

  let releaseCardCreate: (() => void) | undefined;
  const cardCreateGate = new Promise<void>((resolve) => {
    releaseCardCreate = resolve;
  });
  let submittedCard: Record<string, any> | undefined;
  let observeCardCreate: (() => void) | undefined;
  const cardCreateObserved = new Promise<void>((resolve) => {
    observeCardCreate = resolve;
  });
  await page.route("**/_arkret/self/events", async (route) => {
    const request = route.request();
    if (request.method() !== "POST") {
      await route.fallback();
      return;
    }
    const event = submittedEvent(request.postDataJSON());
    if (
      event?.kind === "ak.strand.create" &&
      event?.payload?.object?.metadata?.title === "Route-safe card"
    ) {
      submittedCard = event;
      observeCardCreate?.();
      await cardCreateGate;
    }
    await route.fallback();
  });

  await byClass(page, "add-card-button").first().click();
  await inputByClass(page, "new-card-title-input").fill("Route-safe card");
  await byClass(page, "save-card-button").click();
  await cardCreateObserved;
  await expect(page.locator(".topbar-context").getByRole("button", { name: "Saving changes" })).toBeVisible();
  await expect(byClass(page, "kanban-panel")).not.toContainText("submitting ak.");

  const optimisticCard = byClass(page, "kanban-card")
    .filter({ hasText: "Route-safe card" });
  await expect(optimisticCard).toHaveClass(/\bis-draft\b/);
  await expect(optimisticCard.locator(".kanban-card-draft-badge, .board-card-labels, .kanban-card-assignee")).toHaveCount(0);
  await optimisticCard.click();
  const detail = byClass(page, "card-detail-modal");
  await expect(detail).toBeVisible();
  await byClass(detail, "card-detail-tab-discussion").click();
  await expect(byClass(detail, "card-discussion-pending-target")).toHaveCount(
    1,
  );
  await expect(byClass(detail, "chat-panel")).toHaveCount(0);

  const eventId = submittedCard?.event_id;
  expect(eventId).toMatch(/^ak:event:/);
  const strandId = eventId.replace(/^ak:event:/, "ak:strand:");
  releaseCardCreate?.();

  await expect(byClass(detail, "card-detail-strand-identity")).toHaveAccessibleDescription(strandId);
  await byClass(detail, "card-detail-tab-discussion").click();
  await expect(byClass(detail, "card-discussion-pending-target")).toHaveCount(
    0,
  );
  await expect(byClass(detail, "chat-panel")).toBeVisible();
});

test("List actions and archived items stay out of the board canvas", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openKanban(page);
  const column = byClass(page, "kanban-column").first();
  await expect(column.locator(":scope > .list-archive-button")).toHaveCount(0);
  await column.getByRole("button", { name: "List actions", exact: true }).click();
  await expect(page.locator(".list-drag-source")).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("list-actions.png") });
  await page.getByRole("menuitem", { name: "Archive", exact: true }).click();
  const confirmation = byClass(page, "list-archive-confirm-modal");
  await expect(confirmation).toBeVisible();
  await byClass(confirmation, "list-archive-cancel-button").click();
  await expect(confirmation).toHaveCount(0);
  await openBoardManagement(page);
  const archive = page.locator(".board-order-row").first().getByRole("button", { name: "Board actions", exact: true });
  await archive.click();
  await expect(page.getByRole("menuitem", { name: "Archive board", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Archived items", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Archived items", exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("No archived cards or lists in this board.");
  await expect(page.locator(".kanban-panel > .kanban-maintenance")).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("archive-drawer-desktop.png") });
  await page.keyboard.press("Escape");
  await expect(drawer).not.toBeVisible();
  await expect(archive).toBeFocused();
  await archive.click();
  await page.getByRole("menuitem", { name: "Archive board", exact: true }).click();
  const boardConfirmation = byClass(page, "archive-board-confirm-modal");
  await expect(boardConfirmation).toBeVisible();
  await byClass(boardConfirmation, "archive-board-cancel-button").click();
  await archive.click();
  await page.getByRole("menuitem", { name: "Archived items", exact: true }).click();
  await expect(drawer).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  const bounds = (await drawer.boundingBox())!;
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(390);
  await expect(drawer.getByRole("button", { name: "Close", exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("archive-drawer-mobile.png") });
  await drawer.getByRole("button", { name: "Close", exact: true }).click();
  await expect(drawer).not.toBeVisible();
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test("kanban board selector swaps projected board columns", async ({
  page,
}) => {
  await openKanban(page);
  await expect(byClass(page, "view-renderer-switcher")).toHaveCount(0);
  await expect(byClass(page, "kanban-board-grid")).toContainText(
    "Legal review for public beta",
  );

  await page.getByRole("button", { name: "Switch board or chat", exact: true }).click();
  await page.getByRole("menu").getByRole("menuitem", { name: "Secondary planning board", exact:true }).click();

  await expect(byClass(page, "kanban-column")).toHaveCount(1);
  await expect(byClass(page, "kanban-board-grid")).toContainText(
    "Secondary board card",
  );
  await expect(byClass(page, "kanban-board-grid")).not.toContainText(
    "Legal review for public beta",
  );
});

test("Realm content menu supports keyboard selection, Escape and restored selection", async ({ page }) => {
  await openKanban(page);
  const selector = page.getByRole("button", { name: "Switch board or chat", exact: true });
  await expect(selector).toBeEnabled({ timeout: 120_000 });
  await selector.focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menu")).toBeVisible();
  await expect(page.getByRole("menuitem").first()).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).not.toBeVisible();
  await expect(selector).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem").first()).toBeFocused();
  await page.keyboard.press("Home");
  await expect(page.getByRole("menuitem").first()).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem").nth(1)).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menu")).not.toBeVisible();
  await expect(selector).toContainText("Secondary planning board");
  await expect(byClass(page, "kanban-board-grid")).toContainText("Secondary board card");
  await page.reload();
  await dismissBlockingRecoveryModal(page);
  await expect(selector).toContainText("Secondary planning board");
});

test("a new Board follows the existing Boards regardless of title", async ({ page }) => {
  await openKanban(page);
  await openNewBoard(page);
  await inputByClass(page, "new-board-title-input").fill("Aardvark");
  const create = page.waitForRequest(request => {
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
    const event = submittedEvent(request.postDataJSON());
    return event?.kind === "ak.space.create" && event.payload.object.kind === "board";
  });
  const accepted = page.waitForResponse(response => {
    const request = response.request();
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
    return submittedEvent(request.postDataJSON())?.kind === "ak.space.create";
  });
  await byClass(page, "create-board-space-button").click();
  const event = submittedEvent((await create).postDataJSON());
  expect(event.payload.object.rank > "V").toBe(true);
  expect((await accepted).ok()).toBe(true);
  await expect(page.locator(".sidebar-board-link").filter({ hasText: "Aardvark" })).toBeVisible({ timeout: 120_000 });
  await page.getByRole("button", { name: "Switch board or chat", exact: true }).click();
  const rows = page.locator(".realm-content-menu:visible").getByRole("menuitem");
  await expect(rows.nth(2)).toHaveAccessibleName("Aardvark");
});

test("dragging a Board in management persists its new rank", async ({ page }) => {
  await openKanban(page);
  await expect(page.locator(".board-manage")).toHaveCount(0);
  const realm = new URL(page.url()).pathname.split("/")[2];
  await gotoAndDismissRecovery(page, `/realms/${realm}/settings`);
  await byClass(page, "realm-admin-nav-item-boards").click();
  await expect(page).toHaveURL(/\/settings\/boards$/);
  await expect(page.locator(".board-management-dialog")).toHaveCount(0);
  await byClass(page, "navigation-order-default").click();
  const rows = page.locator(".board-management-panel .board-order-row");
  await expect(rows).toHaveCount(2);
  const moved = await rows.nth(1).locator(".board-management-name").innerText();
  const grip = rows.nth(1).locator(".board-order-grip");
  await expect(grip).toBeVisible();
  let first = await rows.first().boundingBox();
  let handle = await grip.boundingBox();
  await expect.poll(async () => {
    first = await rows.first().boundingBox(); handle = await grip.boundingBox();
    return !!first && !!handle;
  }).toBe(true);
  if (!first || !handle) throw new Error("Board reorder rows have no layout boxes");
  const source = first;
  const update = page.waitForRequest(request => {
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
    return submittedEvent(request.postDataJSON())?.kind === "ak.space.update";
  }, {timeout:30_000});
  const x = handle.x + handle.width / 2;
  await page.mouse.move(x, handle.y + handle.height / 2);
  await page.mouse.down();
  await page.mouse.move(x, source.y + source.height / 4, { steps: 12 });
  await expect(rows.nth(1)).toHaveClass(/dragging/);
  await expect.poll(async () => (await rows.first().boundingBox())?.y ?? 0).toBeGreaterThan(source.y + 10);
  await page.mouse.up();
  const event = submittedEvent((await update).postDataJSON());
  expect(event.payload.patch).toEqual({ rank: { $op: "set", value: expect.stringMatching(/^[A-Za-z0-9]{1,128}$/) } });
  await expect(rows.first().locator(".board-management-name")).toHaveText(moved);
  await page.reload();
  await dismissBlockingRecoveryModal(page);

  await expect(rows.first().locator(".board-management-name")).toHaveText(moved);
});

test("Realm navigation lists boards before chats and preserves personal chat order", async ({ page }, testInfo) => {
  await openKanban(page);
  const realm = new URL(page.url()).pathname.split("/")[2];
  const group = page.locator(".sidebar-realm-group").filter({
    has: page.locator(".realm-tree-item").filter({ hasText: "Arkret Demo Realm" }),
  });
  const boardLinks = group.locator(".sidebar-board-link");
  const chatLinks = group.locator(".sidebar-chat-link");
  await expect(boardLinks).toHaveCount(2);
  await expect.poll(() => chatLinks.count()).toBeGreaterThanOrEqual(3);
  expect(await group.locator(".sidebar-realm-content").evaluateAll(nodes =>
    nodes.map(node => node.classList.contains("sidebar-board-link") ? "board" : "chat"),
  )).toEqual(["board", "board", ...Array(await chatLinks.count()).fill("chat")]);
  const selected = await chatLinks.last().innerText();
  const href = await chatLinks.last().getAttribute("href");
  await chatLinks.last().click();
  await expect(page).toHaveURL(href!);
  await expect(page.locator(".discussion-chat-head h1")).toHaveText(selected);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(page.locator(".discussion-chat-head h1")).toHaveText(selected);
  await expect(group.locator(".sidebar-chat-link.is-active")).toHaveText(selected);

  const inventoryReads: string[] = [];
  const observeReads = (request: import("@playwright/test").Request) => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET" && path.includes(realm) && /\/(spaces|strands)$/.test(path)) {
      inventoryReads.push(path);
    }
  };
  page.on("request", observeReads);
  await inputByClass(page, "chat-input").fill("Navigation stays in place while sending");
  const receipt = page.waitForResponse(response => response.request().method() === "POST"
    && new URL(response.url()).pathname === "/_arkret/self/events"
    && submittedEvent(response.request().postDataJSON())?.kind === "ak.message.create");
  await byClass(page, "send-chat-button").click();
  expect((await receipt).status()).toBe(200);
  await expect(page.locator(".discussion-main-panel")).toContainText("Navigation stays in place while sending");
  await expect(group.locator(".sidebar-chat-link.is-active")).toHaveText(selected);
  expect(inventoryReads).toEqual([]);
  page.off("request", observeReads);
  await gotoAndDismissRecovery(page, `/realms/${realm}/settings`);
  await byClass(page, "realm-admin-nav-item-chats").click();
  const rows = page.locator(".realm-chat-management .realm-order-row");
  await expect.poll(() => rows.count()).toBeGreaterThanOrEqual(3);
  const original = await rows.locator(".realm-order-name").allTextContents();
  const expected = [original.at(-1)!, ...original.slice(0, -1)];
  const start = (await rows.last().locator(".realm-order-grip").boundingBox())!;
  const first = (await rows.first().boundingBox())!;
  await page.mouse.move(start.x + start.width / 2, start.y + start.height / 2);
  await page.mouse.down();
  await page.mouse.move(start.x + start.width / 2, first.y + first.height / 4, { steps: 12 });
  await expect(rows.last()).toHaveClass(/dragging/);
  await page.mouse.up();
  await expect(rows.locator(".realm-order-name")).toHaveText(expected);
  await expect(chatLinks).toHaveText(expected);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissHistoryRecoveryModal(page);
  await dismissBlockingRecoveryModal(page);
  await expect(rows.locator(".realm-order-name")).toHaveText(expected);
  await expect(chatLinks).toHaveText(expected);
  await page.screenshot({ path: testInfo.outputPath("realm-personal-chat-order.png") });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await group.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test("List drag follows the pointer and preserves each drop across receipts", async ({ page }) => {
  test.setTimeout(300_000);
  await page.setViewportSize({ width: 1700, height: 850 });
  await openKanban(page);
  const grid = page.locator(".kanban-board-grid");
  const columns = grid.locator(".kanban-column");
  const titles = grid.locator(".kanban-column-title");
  const initial = ["To Do", "In Progress", "Done"];
  await expect(titles).toHaveText(initial);
  const source = columns.filter({ has: page.getByRole("button", { name: /^To Do \(/ }) });
  const header = source.locator(".board-column-head");
  const space = (await source.locator(".kanban-column-title").getAttribute("aria-label"))!.match(/\((ak:space:[^)]+)\)/)![1];
  let held: Promise<void> | undefined;
  const writes: Record<string, any>[] = [];
  await page.route("**/_arkret/self/events", async route => {
    if (route.request().method() === "POST") {
      const event = submittedEvent(route.request().postDataJSON());
      if (event?.kind === "ak.space.update") {
        writes.push(event.payload);
        if (held) await held;
      }
    }
    await route.fallback();
  });
  await page.evaluate(() => {
    const frames: string[] = [];
    Object.assign(window, { listDragFrames: frames });
    function sample() {
      const grid = document.querySelector(".kanban-board-grid");
      const value = grid?.querySelector(".list-drag-source") ? "drag"
        : [...grid?.querySelectorAll(".kanban-column-title") ?? []].map(el => el.textContent).join("|");
      if (frames.at(-1) !== value) frames.push(value);
      requestAnimationFrame(sample);
    }
    requestAnimationFrame(sample);
  });
  const frames = () => page.evaluate(() => (window as Window & { listDragFrames: string[] }).listDragFrames);
  async function pickup() {
    const box = (await header.boundingBox())!;
    const at = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    await page.mouse.move(at.x, at.y);
    await page.mouse.down();
    return at;
  }
  async function drop(targetIndex: number, after: boolean, order: string[]) {
    const target = (await columns.nth(targetIndex).boundingBox())!;
    const original = (await source.boundingBox())!;
    const at = await pickup();
    const x = target.x + target.width * (after ? 0.8 : 0.2);
    const y = target.y + 25;
    const start = (await frames()).length;
    await page.mouse.move(x, y, { steps: 10 });
    await expect(source).toHaveClass(/list-drag-source/);
    const floating = (await source.boundingBox())!;
    expect(Math.abs(floating.x - original.x - x + at.x)).toBeLessThan(3);
    expect(Math.abs(floating.y - original.y - y + at.y)).toBeLessThan(3);
    const gap = grid.locator(".board-list-placeholder");
    await expect(gap).toHaveCount(1);
    await expect.poll(async () => Math.round((await gap.boundingBox())!.width)).toBe(Math.round(original.width));
    const gapBox = (await gap.boundingBox())!;
    await expect.poll(() => columns.evaluateAll((els, left) =>
      els.filter(el => !el.classList.contains("list-drag-source") && el.getBoundingClientRect().x < left - 1).length, gapBox.x)).toBe(order.indexOf("To Do"));
    const count = writes.length;
    let release!: () => void;
    held = new Promise(resolve => { release = resolve; });
    const receipt = page.waitForResponse(response => response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/events"
      && submittedEvent(response.request().postDataJSON())?.kind === "ak.space.update");
    try {
      await page.mouse.up();
      await expect(titles).toHaveText(order);
      await expect.poll(() => writes.length).toBe(count + 1);
      expect(writes[count].space_id).toBe(space);
      expect(writes[count].patch).toEqual({ rank: { $op: "set", value: expect.stringMatching(/^[A-Za-z0-9]{1,128}$/) } });
    } finally {
      held = undefined;
      release();
    }
    expect((await receipt).ok()).toBe(true);
    await expect(page.locator(".topbar-context").getByRole("button", { name: "Changes saved" })).toBeVisible();
    expect((await frames()).slice(start)).toEqual(["drag", order.join("|")]);
    await expect(gap).toHaveCount(0);
  }
  const origin = await pickup();
  await page.mouse.move(origin.x + 12, origin.y, { steps: 4 });
  await expect(source).toHaveClass(/list-drag-source/);
  await page.mouse.up();
  await expect(source).not.toHaveClass(/list-drag-source/);
  await expect(titles).toHaveText(initial);
  expect(writes).toHaveLength(0);
  await drop(2, true, ["In Progress", "Done", "To Do"]);
  await drop(1, false, ["In Progress", "To Do", "Done"]);
  await drop(0, false, initial);
  await pickup();
  const realmHeader = (await page.locator(".realm-header:visible").boundingBox())!;
  await page.mouse.move(realmHeader.x + realmHeader.width / 2, realmHeader.y + 5, { steps: 8 });
  await page.mouse.up();
  await expect(titles).toHaveText(initial);
  await expect(grid.locator(".board-list-placeholder, .list-drag-source")).toHaveCount(0);
  await drop(2, true, ["In Progress", "Done", "To Do"]);
  expect(writes).toHaveLength(4);
  await page.reload({ waitUntil: "domcontentloaded" });
  await dismissBlockingRecoveryModal(page);
  await expect(titles).toHaveText(["In Progress", "Done", "To Do"]);
});

test("List drag follows the visible edge to an offscreen destination", async ({ page }) => {
  await page.setViewportSize({ width: 900, height: 760 });
  await openKanban(page);
  const grid = page.locator(".kanban-board-grid");
  const titles = grid.locator(".kanban-column-title");
  await expect(titles).toHaveText(["To Do", "In Progress", "Done"]);
  const bounds = (await grid.boundingBox())!;
  expect(await grid.evaluate(el => el.scrollWidth - el.clientWidth)).toBeGreaterThan(80);
  const header = (await grid.locator(".board-column-head").first().boundingBox())!;
  await page.mouse.move(header.x + header.width / 2, header.y + header.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width - 8, header.y + 10, { steps: 12 });
  await expect.poll(() => grid.evaluate(el => el.scrollLeft)).toBeGreaterThan(50);
  // Keep the pointer stationary until the Board has carried the last List
  // under it and the preview has opened the trailing slot.
  await expect.poll(() => grid.evaluate(el => {
    const slot = el.querySelector(".board-list-placeholder")?.getBoundingClientRect();
    const last = [...el.querySelectorAll(".kanban-column")].at(-1)?.getBoundingClientRect();
    return !!slot && !!last && slot.x >= last.right - 1;
  })).toBe(true);
  await page.mouse.up();
  await expect(titles).toHaveText(["In Progress", "Done", "To Do"]);
  await expect(page.locator(".topbar-context").getByRole("button", { name: "Changes saved" })).toBeVisible();
});

test("card stays visible through create, reorder and cross-list receipts", async ({ page }) => {
  test.setTimeout(300_000);
  await openKanban(page);
  const title = "Continuous card";
  const columns = page.locator(".kanban-column");
  const todo = columns.filter({ has: page.getByRole("button", { name: /^To Do \(/ }) });
  const progress = columns.filter({ has: page.getByRole("button", { name: /^In Progress \(/ }) });
  const tile = page.locator(".kanban-card").filter({ hasText: title });
  const review = todo.locator(".kanban-card").filter({ hasText: "Legal review for public beta" });
  const onboarding = progress.locator(".kanban-card").filter({ hasText: "Onboarding copy" });

  // Sample presented frames from the first optimistic paint, through both
  // independently delayed writes. Track the List and order on every change.
  await page.evaluate((title) => {
    const state = { frames: [] as string[], started: false };
    Object.assign(window, { cardTrace: state });
    function sample() {
      const cards = [...document.querySelectorAll<HTMLElement>(".kanban-card")];
      const matching = cards.filter(el => el.querySelector(".board-card-title")?.textContent === title);
      if (matching.length) state.started = true;
      if (state.started) {
        const el = matching[0];
        const list = el?.closest(".kanban-column");
        const rows = [...list?.querySelectorAll(".kanban-card") ?? []];
        const value = el?.classList.contains("dragging-source") ? "dragging"
          : matching.length === 1 ? list?.querySelector(".kanban-column-title")?.textContent + "/" + rows.indexOf(el)
          : "count-" + matching.length;
        if (state.frames.at(-1) !== value) state.frames.push(value);
      }
      requestAnimationFrame(sample);
    }
    requestAnimationFrame(sample);
  }, title);
  const accepted: string[] = [];
  page.on("response", response => {
    const request = response.request();
    if (new URL(request.url()).pathname === "/_arkret/self/events" && request.method() === "POST" && response.ok()) {
      accepted.push(submittedEvent(request.postDataJSON())?.kind);
    }
  });
  let holdDrop: Promise<void> | undefined;
  await page.route("**/_arkret/self/events", async route => {
    if (route.request().method() === "POST") {
      if (holdDrop) await holdDrop;
      else await new Promise(resolve => setTimeout(resolve, 450));
    }
    await route.fallback();
  });
  await todo.locator(".add-card-button").click();
  await inputByClass(page, "new-card-title-input").fill(title);
  await byClass(page, "save-card-button").click();
  await expect(tile).toBeVisible();
  await expect.poll(() => accepted).toContain("ak.strand.move");
  await expect(tile).not.toHaveClass(/is-draft/);
  const trace = () => page.evaluate(() => (window as Window & { cardTrace?: { frames: string[] } }).cardTrace!.frames);
  expect(await trace()).toEqual(["To Do/1"]);

  async function drag(target: typeof tile, after: boolean, kind: string, expected: string) {
    const sourceBox = (await tile.boundingBox())!;
    const targetBox = (await target.boundingBox())!;
    const start = { x: sourceBox.x + 24, y: sourceBox.y + 16 };
    const dest = { x: targetBox.x + 30, y: targetBox.y + targetBox.height * (after ? 0.75 : 0.25) };
    const count = accepted.filter(event => event === kind).length;
    const offset = (await trace()).length;
    await page.mouse.move(start.x, start.y);
    await page.mouse.down();
    await page.mouse.move(dest.x,dest.y,{steps:10});
    await expect(tile).toHaveClass(/dragging-source/);
    await expect(page.locator(".board-card-placeholder")).toHaveCount(1);
    const ghost = (await tile.boundingBox())!;
    expect(Math.abs(ghost.x - (dest.x - 24))).toBeLessThan(3);
    expect(Math.abs(ghost.y - (dest.y - 16))).toBeLessThan(3);
    let release!: () => void;
    holdDrop = new Promise(resolve => { release = resolve; });
    try {
      await page.mouse.up();
      await expect.poll(async () => (await trace()).at(-1)).toBe(expected);
      expect(accepted.filter(event => event === kind)).toHaveLength(count);
    } finally {
      holdDrop = undefined;
      release();
    }
    await expect.poll(() => accepted.filter(event => event === kind).length).toBe(count + 1);
    await expect(page.locator(".topbar-context").getByRole("button", {name:"Changes saved"})).toBeVisible();
    expect((await trace()).slice(offset)).toEqual(["dragging", expected]);
    await expect(page.locator(".board-card-placeholder")).toHaveCount(0);
  }
  await drag(review,false,"ak.strand.reorder","To Do/0");
  await drag(review,true,"ak.strand.reorder","To Do/1");
  await drag(onboarding,false,"ak.strand.move","In Progress/0");
  expect(await trace()).toEqual([
    "To Do/1", "dragging", "To Do/0", "dragging", "To Do/1", "dragging", "In Progress/0",
  ]);
  const source = (await tile.boundingBox())!;
  const top = (await page.locator(".realm-header:visible").boundingBox())!;
  const count = accepted.length;
  await page.mouse.move(source.x + 20, source.y + 15);
  await page.mouse.down();
  await page.mouse.move(top.x + top.width / 2, top.y + 10, { steps: 8 });
  await expect(tile).toHaveClass(/dragging-source/);
  await expect(page.locator(".board-card-placeholder")).toHaveCount(0);
  await page.mouse.up();
  await expect(tile).not.toHaveClass(/dragging-source/);
  await expect(progress.locator(".kanban-card").first()).toContainText(title);
  expect(accepted).toHaveLength(count);
  await page.reload({waitUntil:"domcontentloaded"});
  await dismissBlockingRecoveryModal(page);
  await expect(progress.locator(".kanban-card").first()).toContainText(title);
});

test("kanban board routes keep the board Space under its home Realm", async ({
  page,
}) => {
  await refreshServer(page);

  await gotoAndDismissRecovery(
    page,
    `/kanban/${DEMO_REALM}/board/${DEMO_BOARD_SPACE}`,
  );
  await expect(byClass(page, "kanban-panel")).toBeVisible();
  await expect(byClass(page, "selected-realm-id")).toHaveText(DEMO_REALM);
  expect(new URL(page.url()).pathname).toBe(
    `/kanban/${DEMO_REALM}/board/${DEMO_BOARD_SPACE}`,
  );
});

test("card detail embeds discussion directly without discussion chrome", async ({
  page,
}) => {
  await refreshServer(page);
  await openDiscussion(page);
  await expect(byClass(page, "discussion-main-panel")).toBeVisible();
  await expect(byClass(page, "discussion-main-panel")).toContainText(
    "No messages yet",
  );
  await expect(byClass(page, "discussion-list-panel")).toHaveCount(0);
  await expect(byClass(page, "discussion-list-rail")).toHaveCount(0);
  await expect(byClass(page, "open-channel-dialog")).toHaveCount(0);
  await expect(byClass(page, "discussion-users-toggle")).toHaveCount(0);
  await expect(byClass(page, "discussion-settings-toggle")).toHaveCount(0);
  await expect(byClass(page, "channel-create-modal")).toHaveCount(0);
  await expect(byClass(page, "new-channel-members")).toHaveCount(0);
  await expect(byClass(page, "open-primary-discussion")).toHaveCount(0);
  await expect(byClass(page, "card-strand-tracks")).toHaveCount(0);
  await expect(byClass(page, "discussion-main-panel")).not.toContainText(
    "Launch board discussion",
  );
  await expect(byClass(page, "discussion-main-panel")).not.toContainText(
    "Primary discussion",
  );

  let chatSubmitPosts = 0;
  page.on("request", (request) => {
    if (
      request.method() === "POST" &&
      request.url().endsWith("/_arkret/self/events")
    ) {
      chatSubmitPosts += 1;
    }
  });
  await inputByClass(page, "chat-input")
    .fill("hello @did:web:bob.example about #ak:task:123");
  await expect(page.getByRole("alert")).toContainText(
    "Waiting for this device's encryption keys. Keep this conversation open to receive the MLS Welcome.",
  );
  await expect(byClass(page, "send-chat-button")).toBeDisabled();
  expect(chatSubmitPosts).toBe(0);
  await expect(inputByClass(page, "chat-input")).toHaveValue(
    "hello @did:web:bob.example about #ak:task:123",
  );
  await expect(byClass(page, "chat-message")).toHaveCount(0);
  await byClass(page, "card-detail-tab-synthesis").click();
  await expect(byClass(page, "card-synthesis-panel")).toBeVisible();
  await expect(byClass(page, "card-discussion-panel")).toHaveCount(1);
  await expect(byClass(page, "card-discussion-panel")).toBeHidden();
  await byClass(page, "card-detail-tab-discussion").click();
  await expect(inputByClass(page, "chat-input")).toHaveValue(
    "hello @did:web:bob.example about #ak:task:123",
  );
});
