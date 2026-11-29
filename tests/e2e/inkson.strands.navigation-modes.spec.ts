import { expect, test, type Locator, type Page } from '@playwright/test';
import { mockArkretApi } from './mockArkretApi';
import { addSessionGrantInjection, byClass, DEMO_REALM, gotoAndDismissRecovery, observedAccountSubscribeDeliveries,
  openKanban, registerStrandsBeforeEach, selectRealmChat, submittedEvent } from './strandsHarness';

registerStrandsBeforeEach();
const group = (page: Page) => page.locator('.sidebar-realm-group').filter({ has: page.getByText('Arkret Demo Realm', { exact:true }) });
const seededChats = ['Operations', 'Planning', 'Team discussion'];
const cardTitles = ['Legal review for public beta', 'Onboarding copy', 'Security sign-off', 'Secondary board card', 'Card discussion stays on its Card'];
const privatePath = '/_arkret/self/account-data/ak.client.ui_state';
async function privateNavigationCache(page: Page) {
  return page.evaluate(async () => {
    if(!(await indexedDB.databases()).some(database=>database.name==='inkson.secret.inkson')) return [];
    const result = <T>(req: IDBRequest<T>) => new Promise<T>((resolve,reject) => {req.onsuccess=()=>resolve(req.result); req.onerror=()=>reject(req.error);});
    const db = await result(indexedDB.open('inkson.secret.inkson'));
    try {
      const key = await result(db.transaction('wrapping_keys').objectStore('wrapping_keys').get('primary'));
      const names = await result(db.transaction('entries').objectStore('entries').getAllKeys());
      const read = async (name: string) => {
        const entry = await result(db.transaction('entries').objectStore('entries').get(name));
        const raw = await crypto.subtle.decrypt({name:'AES-GCM',iv:entry.iv},key,entry.ct);
        const [bound, value] = JSON.parse(new TextDecoder().decode(raw));
        if(bound !== name) throw new Error('Local evidence key mismatch');
        return value as string;
      };
      const caches: unknown[] = [];
      for (const name of names) {
        if(typeof name !== 'string' || !name.includes('/records/plain_local_data/')) continue;
        const row = JSON.parse(await read(name));
        if(row.path?.[1] !== 'realm_navigation_preferences.v1') continue;
        const chunks: number[] = [];
        for(let index=0; index<row.chunks; index++) {
          const hex = await read(`${name.split('/records/')[0]}/chunks/${row.blob}/${String(index).padStart(10,'0')}`);
          chunks.push(...hex.match(/../g)!.map(value=>parseInt(value,16)));
        }
        caches.push(JSON.parse(JSON.parse(new TextDecoder().decode(new Uint8Array(chunks)))));
      }
      return caches;
    } finally { db.close(); }
  });
}
test.afterEach(async ({page},info) => {
  if(info.status !== 'passed' && !page.isClosed()) {
    await info.attach('navigation-cache-on-failure.json',{contentType:'application/json',
      body:Buffer.from(JSON.stringify(await privateNavigationCache(page)))});
  }
});
test('Reset a personal Board order restores Realm defaults after its private receipt', async ({page},info) => {
  await openKanban(page);
  await gotoAndDismissRecovery(page, `/realms/${DEMO_REALM}/settings/boards`);
  const rows = page.locator('.board-management-panel .board-order-row');
  await expect(rows).toHaveCount(2);
  const baseline = await rows.locator('.board-management-name').allTextContents();
  const write = async (action:()=>Promise<unknown>) => {
    const response = page.waitForResponse(response => response.request().method()==='PUT'
      && decodeURIComponent(new URL(response.url()).pathname)===privatePath,{timeout:30_000});
    await action(); expect((await response).status()).toBe(200);
  };
  await write(()=>dragLastBeforeFirst(page,rows,'board-order-grip'));
  await expect(rows.locator('.board-management-name')).toHaveText([...baseline].reverse());
  await write(()=>byClass(page,'navigation-order-reset').click());
  await expect(rows.locator('.board-management-name')).toHaveText(baseline);
  await expect(group(page).locator('.sidebar-board-link')).toHaveText(baseline);
  await info.attach('reset-private-cache.json',{contentType:'application/json',body:Buffer.from(JSON.stringify(await privateNavigationCache(page)))});
});
const traceNavigation = (titles: string[]) => {
  const violations: string[] = [];
  Object.assign(window, {navigationModeViolations:violations});
  const observer = new MutationObserver(() => {
    for (const node of document.querySelectorAll('.sidebar-chat-link, .realm-content-menu [role="menuitem"], .realm-chat-management .realm-order-name')) {
      const text = node.textContent?.trim();
      if (text && titles.includes(text)) violations.push(text);
    }
  });
  observer.observe(document, {subtree:true, childList:true, characterData:true});
};

async function dragLastBeforeFirst(page: Page, rows: Locator, gripClass: string) {
  const handle = rows.last().locator(`.${gripClass}`);
  await expect(handle).toBeVisible();
  // Use normal pointer actionability before reading coordinates: the previous
  // drop may have updated DOM order while its settling motion is still active.
  await handle.hover();
  let grip = await handle.boundingBox();
  let first = await rows.first().boundingBox();
  await expect.poll(async () => {
    grip = await handle.boundingBox(); first = await rows.first().boundingBox();
    return !!grip && !!first;
  }).toBe(true);
  if (!grip || !first) throw new Error('Reorder rows have no layout boxes');
  await page.evaluate(({x,y}) => {
    const hit = document.elementFromPoint(x,y);
    const observations = (window as any).boardPointerObservations ??= [];
    observations.push({x,y,hit:hit?.closest('.board-order-row, .realm-order-row')?.textContent,
      rows:[...document.querySelectorAll('.board-order-row')].map(row=>({
        name:row.textContent,rect:row.getBoundingClientRect().toJSON(),
        grip:row.querySelector('.board-order-grip')?.getBoundingClientRect().toJSON(),
      }))});
  },{x:grip.x+grip.width/2,y:grip.y+grip.height/2});
  await page.mouse.move(grip.x + grip.width/2, grip.y + grip.height/2);
  await page.mouse.down();
  await page.mouse.move(grip.x + grip.width/2, first.y + first.height/4, { steps:12 });
  await page.mouse.up();
}

test('Realm Chat defaults use exact Strand CAS while personal order wins through receipts and refresh', async ({page},info) => {
  test.setTimeout(360_000);
  await openKanban(page);
  await gotoAndDismissRecovery(page,`/realms/${DEMO_REALM}/settings/chats`);
  const rows=page.locator('.realm-chat-management .realm-order-row');
  const names=rows.locator('.realm-order-name');
  const sidebar=group(page).locator('.sidebar-chat-link');
  await expect(rows).toHaveCount(3);
  const baseline=await names.allTextContents();
  const personal=[baseline[2],baseline[0],baseline[1]];
  const privateWrite=(action:()=>Promise<unknown>)=>{
    const receipt=page.waitForResponse(response=>response.request().method()==='PUT'
      && decodeURIComponent(new URL(response.url()).pathname)===privatePath);
    return action().then(async()=>expect((await receipt).status()).toBe(200));
  };
  await privateWrite(()=>dragLastBeforeFirst(page,rows,'realm-order-grip'));
  await expect(names).toHaveText(personal);
  await page.reload();
  await expect(names).toHaveText(personal);
  await byClass(page,'navigation-order-default').click();
  await expect(names).toHaveText(baseline);
  await page.evaluate(expected=>{
    const failures:string[][]=[];
    const observer=new MutationObserver(()=>{
      const realm=[...document.querySelectorAll('.sidebar-realm-group')].find(node=>node.textContent?.includes('Arkret Demo Realm'));
      const current=[...realm!.querySelectorAll('.sidebar-chat-link')].map(node=>node.textContent!.trim());
      if(current.length && JSON.stringify(current)!==JSON.stringify(expected)) failures.push(current);
    });
    observer.observe(document,{subtree:true,childList:true,characterData:true});
    Object.assign(window,{chatPrivateOrderFailures:failures,stopChatPrivateTrace:()=>observer.disconnect()});
  },personal);
  const accepted:any[]=[];
  let firstHeld=false;
  let releaseFirst!:()=>void;
  const holdFirst=new Promise<void>(resolve=>releaseFirst=resolve);
  await page.route('**/_arkret/self/events',async route=>{
    const event=route.request().method()==='POST' ? submittedEvent(route.request().postDataJSON()) : undefined;
    if(!firstHeld && event?.kind==='ak.strand.update' && event.payload.patch?.chat_rank) {
      firstHeld=true; await holdFirst;
    }
    await route.fallback();
  });
  let expected=baseline;
  for(let index=0;index<2;index++) {
    const landing=[expected[2],expected[0],expected[1]];
    await page.evaluate(landing=>{
      let observed=false; const failures:string[][]=[];
      const observer=new MutationObserver(()=>{
        const current=[...document.querySelectorAll('.realm-chat-management .realm-order-name')].map(node=>node.textContent!.trim());
        if(JSON.stringify(current)===JSON.stringify(landing)) observed=true;
        else if(observed) failures.push(current);
      });
      observer.observe(document,{subtree:true,childList:true,characterData:true});
      Object.assign(window,{chatDefaultOrderFailures:failures,stopChatDefaultTrace:()=>observer.disconnect()});
    },landing);
    const movedTitle=expected[2];
    const link=sidebar.filter({hasText:movedTitle});
    const movedId=decodeURIComponent((await link.getAttribute('href'))!.split('/').at(-1)!);
    const receipt=page.waitForResponse(response=>response.request().method()==='POST'
      && new URL(response.url()).pathname==='/_arkret/self/events'
      && submittedEvent(response.request().postDataJSON())?.payload.strand_id===movedId
      && submittedEvent(response.request().postDataJSON())?.payload.patch?.chat_rank,{timeout:45_000});
    await dragLastBeforeFirst(page,rows,'realm-order-grip');
    if(index===0) {
      await expect.poll(()=>firstHeld).toBe(true);
      try { await expect(names).toHaveText(landing); }
      finally { releaseFirst(); }
    }
    const response=await receipt;
    expect(response.status()).toBe(200);
    const event=submittedEvent(response.request().postDataJSON()); accepted.push(event);
    expect(event.kind).toBe('ak.strand.update');
    expect(Object.keys(event.payload.patch)).toEqual(['chat_rank']);
    expect(event.payload.expected_state_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expected=[expected[2],expected[0],expected[1]];
    await expect(names).toHaveText(expected);
    await expect(sidebar).toHaveText(personal);
    await expect.poll(()=>observedAccountSubscribeDeliveries(page).some(row=>row.body.includes(event.event_id))).toBe(true);
    await expect(names).toHaveText(expected);
    expect(await page.evaluate(()=>(window as any).chatDefaultOrderFailures)).toEqual([]);
    await page.evaluate(()=>(window as any).stopChatDefaultTrace());
  }
  expect(accepted[0].payload.strand_id).not.toBe(accepted[1].payload.strand_id);
  expect(await page.evaluate(()=>(window as any).chatPrivateOrderFailures)).toEqual([]);
  await page.evaluate(()=>(window as any).stopChatPrivateTrace());
  await byClass(page,'navigation-order-personal').click();
  await expect(names).toHaveText(personal);
  await privateWrite(()=>byClass(page,'navigation-order-reset').click());
  await expect(names).toHaveText(expected);
  await expect(sidebar).toHaveText(expected);
  await page.reload();
  await expect(names).toHaveText(expected);
  await page.locator('.realm-header').getByRole('button',{name:'Switch board or chat',exact:true}).click();
  const menu=page.locator('.realm-content-menu:visible');
  await expect(menu.getByRole('menuitem')).toHaveCount(5);
  await expect(menu.getByRole('menuitem').last()).toHaveText(expected[2]);
  await page.keyboard.press('Escape');
  await info.attach('shared-chat-ranks.json',{contentType:'application/json',body:Buffer.from(JSON.stringify(accepted))});
  await page.screenshot({path:info.outputPath('shared-chat-defaults.png')});
  expect((await page.pageErrors()).map(error=>error.message)).toEqual([]);
});

test('Chat shared order is read-only without Strand permission while personal ordering stays available',async({page})=>{
  await openKanban(page);
  let deniedChecks=0;
  let sharedWrites=0;
  page.on('request',request=>{
    if(request.method()==='POST' && new URL(request.url()).pathname==='/_arkret/self/events'
      && submittedEvent(request.postDataJSON())?.payload.patch?.chat_rank) sharedWrites++;
  });
  await page.route('**/_arkret/self/authz/check',async route=>{
    if(route.request().postData()?.includes('ak.strand.update')) {
      deniedChecks++;
      await route.fulfill({contentType:'application/json',body:JSON.stringify({decision:'hard_deny',reason_code:'capability_denied',matched_grants:[],applied_constraints:[],policy_evaluations:[],missing_proofs:[],obligations:[]})});
    } else await route.fallback();
  });
  await gotoAndDismissRecovery(page,`/realms/${DEMO_REALM}/settings/chats`);
  const rows=page.locator('.realm-chat-management .realm-order-row');
  await expect(rows).toHaveCount(3);
  await byClass(page,'navigation-order-default').click();
  await expect.poll(()=>deniedChecks).toBeGreaterThan(0);
  await expect(page.locator('.realm-chat-management .realm-order-grip:visible')).toHaveCount(0);
  await byClass(page,'navigation-order-personal').click();
  await expect(page.locator('.realm-chat-management .realm-order-grip:visible')).toHaveCount(3);
  const receipt=page.waitForResponse(response=>response.request().method()==='PUT'
    && decodeURIComponent(new URL(response.url()).pathname)===privatePath);
  await dragLastBeforeFirst(page,rows,'realm-order-grip');
  expect((await receipt).status()).toBe(200);
  expect(sharedWrites).toBe(0);
});

test('Consecutive Realm Board drags submit the visible Board under the pointer', async ({page},info) => {
  await openKanban(page);
  await gotoAndDismissRecovery(page, `/realms/${DEMO_REALM}/settings/boards`);
  await byClass(page,'navigation-order-default').click();
  const rows=page.locator('.board-management-panel .board-order-row');
  await expect(rows).toHaveCount(2);
  const events: unknown[]=[];
  page.on('request',request=>{
    if(request.method()==='POST' && new URL(request.url()).pathname==='/_arkret/self/events')
      events.push(submittedEvent(request.postDataJSON()));
  });
  try {
    for(let index=0;index<2;index++) {
      const names=await rows.locator('.board-management-name').allTextContents();
      const href=await group(page).locator('.sidebar-board-link').filter({hasText:names.at(-1)!}).getAttribute('href');
      const moved=decodeURIComponent(href!.split('/board/')[1]);
      const response=page.waitForResponse(response=>response.request().method()==='POST'
        && new URL(response.url()).pathname==='/_arkret/self/events'
        && submittedEvent(response.request().postDataJSON())?.payload.space_id===moved,{timeout:30_000});
      await dragLastBeforeFirst(page,rows,'board-order-grip');
      expect((await response).status()).toBe(200);
      await expect(rows.locator('.board-management-name')).toHaveText([...names].reverse());
    }
  } finally {
    await info.attach('consecutive-drag-evidence.json',{contentType:'application/json',body:Buffer.from(JSON.stringify({
      events,pointers:await page.evaluate(()=>(window as any).boardPointerObservations),
    }))});
  }
});

test('Card creation never discovers its Discussion as a Chat before acceptance, after acceptance, or after refresh', async ({page}, info) => {
  test.setTimeout(300_000);
  await page.addInitScript(traceNavigation, cardTitles);
  await openKanban(page);
  const chats = group(page).locator('.sidebar-chat-link');
  await expect.poll(async () => (await chats.allTextContents()).sort()).toEqual(seededChats);
  const selector = page.locator('.realm-header').getByRole('button', {name:'Switch board or chat',exact:true});
  await selector.click();
  const menu = page.locator('.realm-content-menu:visible');
  await expect(menu.getByRole('menuitem')).toHaveCount(5);
  for (const title of cardTitles) await expect(menu.getByRole('menuitem', {name:title,exact:true})).toHaveCount(0);
  await page.keyboard.press('Escape');

  let release!: () => void;
  const gate = new Promise<void>(resolve => release = resolve);
  let create: any;
  await page.route('**/_arkret/self/events', async route => {
    const event = route.request().method() === 'POST' ? submittedEvent(route.request().postDataJSON()) : undefined;
    if (event?.kind === 'ak.strand.create' && event.payload.object.tracks.synthesis?.is_primary) {
      create = event; await gate;
    }
    await route.fallback();
  });
  const title = cardTitles.at(-1)!;
  const card = page.locator('.kanban-card').filter({hasText:title});
  await byClass(page,'add-card-button').first().click();
  await page.locator('.new-card-title-input textarea, .new-card-title-input input, textarea.new-card-title-input').first().fill(title);
  await byClass(page,'save-card-button').click();
  await expect.poll(() => create?.event_id).toMatch(/^ak:event:/);
  await expect(card).toBeVisible();
  await expect(chats).toHaveCount(3);
  const receipt = page.waitForResponse(response => response.request().method() === 'POST'
    && new URL(response.url()).pathname === '/_arkret/self/events'
    && submittedEvent(response.request().postDataJSON())?.event_id === create.event_id);
  release();
  expect((await receipt).status()).toBe(200);
  await expect.poll(() => observedAccountSubscribeDeliveries(page).some(delivery => delivery.body.includes(create.event_id))).toBe(true);
  await expect(card).toBeVisible();
  await expect(chats).toHaveCount(3);
  await card.click();
  await byClass(page,'card-detail-tab-discussion').click();
  await expect(page.locator('.card-detail-modal .chat-panel')).toBeVisible();
  await expect(chats).toHaveCount(3);
  expect(await page.evaluate(() => (window as any).navigationModeViolations)).toEqual([]);
  await page.keyboard.press('Escape');
  await gotoAndDismissRecovery(page, `/realms/${DEMO_REALM}/settings/chats`);
  const orderRows = page.locator('.realm-chat-management .realm-order-name');
  await expect.poll(async () => (await orderRows.allTextContents()).sort()).toEqual(seededChats);
  expect(await page.evaluate(() => (window as any).navigationModeViolations)).toEqual([]);
  await page.reload();
  await expect.poll(async () => (await orderRows.allTextContents()).sort()).toEqual(seededChats);
  await expect(chats).toHaveCount(3);

  // Create an actual Chat through the normal UI, including its optional
  // synthesis surface. It must have exactly one discussion primary.
  const row = group(page).locator('.realm-action-row').first();
  await row.hover();
  await row.getByRole('button', {name:'Realm actions',exact:true}).click();
  await page.locator('.realm-row-actions-panel:visible').getByRole('button', {name:'New Chat',exact:true}).click();
  const dialog = page.locator('.channel-create-modal:visible');
  await dialog.locator('.new-channel-name input, input.new-channel-name').fill('A real standalone Chat');
  await dialog.locator('.new-channel-create-card input, .new-channel-create-card [role="checkbox"]').first().check();
  const chatReceipt = page.waitForResponse(response => response.request().method() === 'POST'
    && new URL(response.url()).pathname === '/_arkret/self/events'
    && submittedEvent(response.request().postDataJSON())?.kind === 'ak.strand.create');
  await byClass(dialog,'create-channel-button').click();
  const accepted = await chatReceipt;
  expect(accepted.status()).toBe(200);
  const event = submittedEvent(accepted.request().postDataJSON());
  expect(event.payload.object.tracks.discussion.is_primary).toBe(true);
  expect(event.payload.object.tracks.synthesis.is_primary).not.toBe(true);
  await expect(chats.filter({hasText:'A real standalone Chat'})).toBeVisible();
  await page.reload();
  await expect(chats.filter({hasText:'A real standalone Chat'})).toBeVisible();
  await selector.click();
  await expect(menu.getByRole('menuitem', {name:'A real standalone Chat',exact:true})).toBeVisible();
  for (const title of cardTitles) await expect(menu.getByRole('menuitem', {name:title,exact:true})).toHaveCount(0);
  await page.keyboard.press('Escape');
  await gotoAndDismissRecovery(page, `/realms/${DEMO_REALM}/settings/chats`);
  await expect(orderRows.filter({hasText:'A real standalone Chat'})).toBeVisible();
  await expect(orderRows).toHaveCount(4);
  await page.screenshot({path:info.outputPath('only-actual-chats.png')});
  expect(await page.evaluate(() => (window as any).navigationModeViolations)).toEqual([]);
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});

test('Personal Board and Chat orders use encrypted own-Station data and override Realm Board defaults', async ({page, browser}, info) => {
  test.setTimeout(420_000);
  await openKanban(page);
  const privateEvents: any[] = [];
  const privateOrigins: string[] = [];
  const sharedEvents: any[] = [];
  page.on('request', request => {
    const path = decodeURIComponent(new URL(request.url()).pathname);
    if (request.method() === 'PUT' && path === privatePath) {
      privateEvents.push(submittedEvent(request.postDataJSON().set_event));
      privateOrigins.push(new URL(request.url()).origin);
    }
    if (request.method() === 'POST' && path === '/_arkret/self/events') sharedEvents.push(submittedEvent(request.postDataJSON()));
  });
  const privateWrite = (action: () => Promise<unknown>) => {
    const response = page.waitForResponse(response => response.request().method() === 'PUT'
      && decodeURIComponent(new URL(response.url()).pathname) === privatePath);
    return action().then(async () => { expect((await response).status()).toBe(200); });
  };
  await gotoAndDismissRecovery(page, `/realms/${DEMO_REALM}/settings/boards`);
  const boards = page.locator('.board-management-panel .board-order-row');
  await expect(boards).toHaveCount(2);
  const defaultBoards = await boards.locator('.board-management-name').allTextContents();
  const personalBoards = [...defaultBoards].reverse();
  await privateWrite(() => dragLastBeforeFirst(page, boards, 'board-order-grip'));
  await expect(boards.locator('.board-management-name')).toHaveText(personalBoards);
  await expect(group(page).locator('.sidebar-board-link')).toHaveText(personalBoards);
  expect(sharedEvents).toEqual([]);
  expect(privateOrigins.every(origin => origin === 'https://local.host')).toBe(true);
  await page.reload();
  await expect(boards.locator('.board-management-name')).toHaveText(personalBoards);

  await byClass(page,'realm-admin-nav-item-chats').click();
  const chats = page.locator('.realm-chat-management .realm-order-row');
  await expect(chats).toHaveCount(3);
  const initialChats = await chats.locator('.realm-order-name').allTextContents();
  const personalChats = [initialChats.at(-1)!, ...initialChats.slice(0,-1)];
  await privateWrite(() => dragLastBeforeFirst(page,chats,'realm-order-grip'));
  await expect(chats.locator('.realm-order-name')).toHaveText(personalChats);
  await expect(group(page).locator('.sidebar-chat-link')).toHaveText(personalChats);
  expect(sharedEvents).toEqual([]);
  for (const event of privateEvents) {
    expect(event.kind).toBe('ak.account_data.set');
    expect(event.payload.key).toBe('ak.client.ui_state');
    expect(event.realm_id).not.toBe(DEMO_REALM);
    expect(event.payload.encrypted_payload.ciphertext).toEqual(expect.any(String));
    expect(event.payload.body).toBeUndefined();
  }
  // A fresh browser profile has the provisioned account key, but none of the
  // IndexedDB navigation cache. It restores both orders from accepted private Events.
  const transferredKeys = await page.context().storageState({indexedDB:false});
  expect(JSON.stringify(transferredKeys)).not.toContain('realm_navigation_preferences.v1');
  // Provision the synthetic account's root key, just as recovery/verification
  // would on a trusted device. Copy neither the current index nor UI cache.
  // Secret bytes stay in test memory and are never attached to a report.
  const accountKeys = await page.evaluate(async () => {
    const request = <T>(req: IDBRequest<T>) => new Promise<T>((resolve,reject) => {req.onsuccess=()=>resolve(req.result); req.onerror=()=>reject(req.error);});
    const db = await request(indexedDB.open('inkson.secret.inkson'));
    const key = await request(db.transaction('wrapping_keys').objectStore('wrapping_keys').get('primary'));
    const keys = await request(db.transaction('entries').objectStore('entries').getAllKeys());
    const slots: Array<{key:string; bytes:number[]}> = [];
    for (const name of keys) {
      if (typeof name !== 'string' || !name.includes('inkson.mls_snapshot.account_secret')) continue;
      const entry = await request(db.transaction('entries').objectStore('entries').get(name));
      const bytes = await crypto.subtle.decrypt({name:'AES-GCM',iv:entry.iv},key,entry.ct);
      slots.push({key:name,bytes:Array.from(new Uint8Array(bytes))});
    }
    db.close(); return slots;
  });
  expect(accountKeys.length).toBeGreaterThan(0);
  const other = await browser.newContext({storageState:transferredKeys, baseURL:info.project.use.baseURL as string});
  const otherPage = await other.newPage();
  const otherLogs: string[] = [];
  otherPage.on('console', message => { if (/warn|error/i.test(message.type()+message.text())) otherLogs.push(message.text().slice(0,800)); });
  try {
    await otherPage.goto('/assets/app.css');
    await otherPage.evaluate(async slots => {
      const request = <T>(req: IDBRequest<T>) => new Promise<T>((resolve,reject) => {req.onsuccess=()=>resolve(req.result); req.onerror=()=>reject(req.error);});
      const opening = indexedDB.open('inkson.secret.inkson',1);
      opening.onupgradeneeded=()=>{opening.result.createObjectStore('entries'); opening.result.createObjectStore('wrapping_keys');};
      const db=await request(opening);
      const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
      await request(db.transaction('wrapping_keys','readwrite').objectStore('wrapping_keys').put(key,'primary'));
      for(const slot of slots) {
        const iv=crypto.getRandomValues(new Uint8Array(12));
        const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new Uint8Array(slot.bytes)));
        await request(db.transaction('entries','readwrite').objectStore('entries').put({iv,ct},slot.key));
      }
      db.close();
    },accountKeys);
    accountKeys.length=0;
    await mockArkretApi(otherPage,{initialAccountDataEvents:structuredClone(privateEvents)});
    await addSessionGrantInjection(otherPage);
    await gotoAndDismissRecovery(otherPage, `/realms/${DEMO_REALM}/settings/chats`);
    await expect(group(otherPage).locator('.sidebar-board-link')).toHaveText(personalBoards);
    await expect(group(otherPage).locator('.sidebar-chat-link')).toHaveText(personalChats);
    await otherPage.screenshot({path:info.outputPath('fresh-browser-private-order.png')});
  } finally {
    await otherPage.screenshot({path:info.outputPath('fresh-profile-state.png')});
    await info.attach('fresh-profile-state.json', {contentType:'application/json', body:Buffer.from(JSON.stringify({
      url:otherPage.url(), text:await otherPage.locator('body').innerText(), logs:otherLogs.slice(-25),
      localKeys:transferredKeys.origins.map(origin => origin.localStorage.map(entry => entry.name)),
    }))});
    await other.close();
  }

  // Realm-default mode is explicit and uses shared Space rank. Personal order
  // continues to win in the sidebar, even when the defaults are edited twice.
  await byClass(page,'realm-admin-nav-item-boards').click();
  await byClass(page,'navigation-order-default').click();
  await expect(boards.locator('.board-management-name')).toHaveText(defaultBoards);
  await page.evaluate(expected => {
    const violations: string[][] = [];
    Object.assign(window,{privateOrderViolations:violations});
    const observer = new MutationObserver(() => {
      const realm = [...document.querySelectorAll('.sidebar-realm-group')]
        .find(node => node.querySelector('.realm-sidebar-name')?.textContent === 'Arkret Demo Realm');
      const actual = [...realm?.querySelectorAll('.sidebar-board-link') ?? []].map(node => node.textContent?.trim() ?? '');
      if (actual.length === expected.length && JSON.stringify(actual) !== JSON.stringify(expected)) violations.push(actual);
    });
    observer.observe(document,{subtree:true,childList:true,characterData:true});
    Object.assign(window,{stopPrivateOrderTrace:()=>observer.disconnect()});
  },personalBoards);
  for (let index=0; index<2; index++) {
    const movedName = await boards.last().locator('.board-management-name').innerText();
    const movedLink = group(page).locator('.sidebar-board-link').filter({hasText:movedName});
    const movedId = decodeURIComponent((await movedLink.getAttribute('href'))!.split('/board/')[1]);
    const receipt = page.waitForResponse(response => response.request().method() === 'POST'
      && new URL(response.url()).pathname === '/_arkret/self/events'
      && submittedEvent(response.request().postDataJSON())?.kind === 'ak.space.update'
      && submittedEvent(response.request().postDataJSON())?.payload.space_id === movedId, {timeout:30_000});
    await dragLastBeforeFirst(page,boards,'board-order-grip');
    try { expect((await receipt).status()).toBe(200); }
    catch(error) {
      await info.attach('shared-rank-submissions.json',{contentType:'application/json',body:Buffer.from(JSON.stringify({
        index,movedId,movedName,events:sharedEvents.map(event=>({id:event.event_id,kind:event.kind,payload:event.payload})),
        rows:await boards.locator('.board-management-name').allTextContents(),
        classes:await boards.evaluateAll(rows=>rows.map(row=>row.className)),
        pointers:await page.evaluate(()=>(window as any).boardPointerObservations),
      }))});
      throw error;
    }
    await expect(boards.locator('.board-management-name')).toHaveText(index ? defaultBoards : personalBoards);
    await expect(group(page).locator('.sidebar-board-link')).toHaveText(personalBoards);
  }
  await byClass(page,'navigation-order-personal').click();
  await expect(boards.locator('.board-management-name')).toHaveText(personalBoards);
  expect(await page.evaluate(() => (window as any).privateOrderViolations)).toEqual([]);
  await page.evaluate(() => (window as any).stopPrivateOrderTrace());
  await privateWrite(() => byClass(page,'navigation-order-reset').click());
  try { await expect(boards.locator('.board-management-name')).toHaveText(defaultBoards); }
  finally { await info.attach('private-preferences-after-reset.json',{contentType:'application/json',body:Buffer.from(JSON.stringify(await privateNavigationCache(page)))}); }
  await expect(group(page).locator('.sidebar-board-link')).toHaveText(defaultBoards);
  await expect(group(page).locator('.sidebar-chat-link')).toHaveText(personalChats);
  const distinct = [...new Map(sharedEvents.map(event=>[event.event_id,event])).values()];
  expect(distinct.map(event => event.kind)).toEqual(['ak.space.update','ak.space.update']);
  await page.screenshot({path:info.outputPath('personal-and-realm-default-controls.png')});
  expect((await page.pageErrors()).map(error => error.message)).toEqual([]);
});
