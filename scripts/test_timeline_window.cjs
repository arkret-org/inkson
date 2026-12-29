const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const sandbox = { module: { exports: {} } };
const source = fs.readFileSync(path.join(__dirname, '../src/views/chat/timeline_window.js'), 'utf8').replaceAll('export ', '') + '\nmodule.exports = {TimelineLayout, mountVirtualTimeline};';
vm.runInNewContext(source, sandbox);
const { TimelineLayout } = sandbox.module.exports;

test('ten thousand variable-height rows have exact logarithmic offsets and bounded windows', () => {
  const keys = Array.from({length: 10000}, (_, i) => `message-${i}`);
  const heights = new Map(keys.map((key, i) => [key, 36 + (i % 23) * 19]));
  const layout = new TimelineLayout(keys, heights);
  let offset = 0;
  for (let i = 0; i < keys.length; i++) {
    assert.equal(layout.prefix(i), offset);
    assert.equal(layout.at(offset), i);
    assert.equal(layout.at(offset + heights.get(keys[i]) - 1), i);
    const window = layout.window(offset, 800);
    assert.ok(window.start <= i && window.end > i);
    assert.ok(window.end - window.start <= 120);
    assert.equal(window.top, layout.prefix(window.start));
    offset += heights.get(keys[i]) + 12;
  }
  assert.equal(layout.total(), offset - 12);
});

test('late image expansion corrects offsets without rebuilding message history', () => {
  const layout = new TimelineLayout(Array.from({length: 10000}, (_, i) => `${i}`));
  const oldTop = layout.prefix(5000);
  assert.equal(layout.measure(100, 1120), true);
  assert.equal(layout.prefix(5000), oldTop + 1000);
  assert.equal(layout.at(oldTop + 1000), 5000);
  assert.equal(layout.measure(100, 1120), false);
  assert.equal(layout.measure(100, NaN), false);
  assert.equal(layout.measure(10001, 99), false);
});

test('tiny rows and large viewports cannot create an unbounded DOM slice', () => {
  const keys = Array.from({length: 10000}, (_, i) => `${i}`);
  const layout = new TimelineLayout(keys, new Map(keys.map(key => [key, 1])));
  for (const top of [0, 13000, 65000, 129000]) {
    const window = layout.window(top, 10000);
    assert.ok(window.end - window.start <= 120);
    assert.ok(window.start <= layout.at(top) && window.end > layout.at(top));
  }
  const empty = new TimelineLayout();
  assert.deepEqual(JSON.parse(JSON.stringify(empty.window(0, 800))), { start: 0, end: 0, top: 0, total: 0 });
});

test('measured heights survive append and reorder by identity', () => {
  const heights = new Map();
  const first = new TimelineLayout(['a', 'b', 'c'], heights);
  first.measure(1, 500);
  const next = new TimelineLayout(['new', 'c', 'b', 'a'], heights);
  assert.equal(next.prefix(3) - next.prefix(2), 512);
  assert.equal(next.at(next.prefix(2) + 250), 2);
});

test('a rounded CSS height cannot strand an appended row outside the published window', () => {
  let frame, mutation, bridge, published, measured = 125;
  const nodes = [0, 1].map(i => ({
    id: 'chat-message-' + i,
    getBoundingClientRect: () => ({height: measured, top: i * 137, bottom: i * 137 + measured}),
  }));
  function makeList() {
    let height = '0px';
    return {
      style: {
        get height() { return height; },
        set height(value) { height = Number(Number.parseFloat(value).toPrecision(6)) + 'px'; },
      },
      getBoundingClientRect: () => ({top: 0}),
      querySelectorAll: () => nodes,
    };
  }
  let list = makeList();
  const feed = {
    isConnected: true, clientHeight: 184, scrollTop: 0, scrollHeight: 409,
    getBoundingClientRect: () => ({top: 0, bottom: 184, width: 640, height: 184}),
    querySelector: selector => selector === '.virtual-timeline' ? list : null,
    addEventListener() {}, removeEventListener() {},
  };
  class Observer { observe() {} unobserve() {} disconnect() {} }
  const context = {
    module: {exports: {}},
    document: {getElementById: () => feed, addEventListener() {}, removeEventListener() {}},
    ResizeObserver: Observer,
    MutationObserver: class extends Observer { constructor(fn) { super(); mutation = fn; } },
    requestAnimationFrame(fn) { frame = fn; return 1; },
    cancelAnimationFrame() { frame = undefined; },
  };
  vm.runInNewContext(source, context);
  bridge = context.module.exports.mountVirtualTimeline({feed_id: 'test', follows_latest: false}, value => {
    published = value;
    bridge.update({ack: true});
  });
  function pump() {
    for (let i = 0; frame && i < 12; i++) {
      const run = frame;
      frame = undefined;
      run();
    }
  }
  bridge.update({generation: 1, keys: ['0', '1']});
  pump();
  assert.equal(published.end, 2);
  measured = 132.515625;
  bridge.update({generation: 2, keys: ['0', '1', '2']});
  pump();
  assert.equal(published.end, 3);
  assert.equal(published.total, 409.03125);
  assert.equal(frame, undefined);
  list.style.height = '10px';
  mutation();
  pump();
  assert.equal(list.style.height, '409.031px');
  list = makeList();
  mutation();
  pump();
  assert.equal(list.style.height, '409.031px');
  assert.equal(frame, undefined);
  bridge.dispose();
});

test('bridge settles after scrolling ten thousand rows, tracks follow intent, and releases observers', async () => {
  let bridge, nodes = [], sent = [], frames = new Map(), nextFrame = 0, observers = [], prefix = 20;
  const deliver = value => value.dispose ? bridge.dispose() : bridge.update(value);
  const list = { style: {height: '0px'}, querySelectorAll: () => nodes,
    getBoundingClientRect: () => ({top: prefix - feed.scrollTop}) };
  let scrollTop = 0;
  const feed = {isConnected: true, clientHeight: 800, listeners: new Map(),
    get scrollTop() { return scrollTop; },
    set scrollTop(value) { scrollTop = Math.max(0, Math.min(value, this.scrollHeight - this.clientHeight)); },
    querySelector: () => list, getBoundingClientRect: () => ({top: 0, bottom: 800, height: 800, width: 640}),
    get scrollHeight() { return prefix + parseFloat(list.style.height); },
    addEventListener(name, fn) { this.listeners.set(name, fn); },
    removeEventListener(name) { this.listeners.delete(name); } };
  class Observer {
    constructor(callback) {this.callback = callback; this.targets = new Set(); observers.push(this);}
    observe(target) {this.targets.add(target);}
    unobserve(target) {this.targets.delete(target);}
    disconnect() {this.targets.clear(); this.disconnected = true;}
  }
  const document = {hidden: false, listeners: new Map(), getElementById: () => feed,
    addEventListener(name, fn) { this.listeners.set(name, fn); },
    removeEventListener(name) { this.listeners.delete(name); },
  };
  const context = {module: {exports: {}}, document,
    ResizeObserver: Observer, MutationObserver: Observer,
    requestAnimationFrame(fn) { const id = ++nextFrame; frames.set(id, fn); return id; },
    cancelAnimationFrame(id) { frames.delete(id); },
  };
  vm.runInNewContext(source, context);
  const savedPositions = [];
  bridge = context.module.exports.mountVirtualTimeline({feed_id:'test', follows_latest:true}, value => {
        sent.push(value);
        assert.ok(value.end - value.start <= 120);
        nodes = Array.from({length: value.end - value.start}, (_, i) => ({
          id: `chat-message-row-${value.start+i}`,
          getBoundingClientRect: () => {
            const top = prefix + (value.start + i) * 132 - feed.scrollTop;
            return {height: 120, top, bottom: top + 120};
          },
        }));
        deliver({ack: true});
        observers[1].callback();

  }, (top, followed) => savedPositions.push({top, followed}));
  const settle = async () => {
    for (let i = 0; i < 30; i++) {
      await new Promise(resolve => setImmediate(resolve));
      if (!frames.size) return;
      const pending = [...frames.values()]; frames.clear(); pending.forEach(fn => fn());
    }
    assert.fail('virtual bridge did not settle');
  };
  await settle();
  deliver({generation: 1, keys: Array.from({length: 10000}, (_, i) => `row-${i}`), focus: ''});
  await settle();
  assert.equal(sent.at(-1).end, 10000);
  prefix += 1000;
  observers[1].callback();
  await settle();
  assert.equal(feed.scrollTop + feed.clientHeight, feed.scrollHeight);
  feed.scrollTop = 660000 + prefix;
  feed.listeners.get('scroll')();
  assert.equal(savedPositions.at(-1).top, feed.scrollTop);
  assert.equal(savedPositions.at(-1).followed, false);
  await settle();
  assert.ok(sent.at(-1).start <= 5000 && sent.at(-1).end > 5000);
  assert.equal(sent.at(-1).visible_start, 5000);
  assert.equal(sent.at(-1).visible_end, 5007);
  assert.ok(sent.at(-1).visible_end < sent.at(-1).end, 'overscan must not advance a read cursor');
  document.hidden = true;
  document.listeners.get('visibilitychange')();
  await settle();
  assert.equal(sent.at(-1).visible_start, null);
  assert.equal(sent.at(-1).visible_end, null);
  document.hidden = false;
  document.listeners.get('visibilitychange')();
  await settle();
  assert.equal(sent.at(-1).visible_start, 5000);
  assert.equal(sent.at(-1).visible_end, 5007);
  const readerTop = feed.scrollTop;
  prefix += 1000;
  observers[1].callback();
  await settle();
  assert.equal(feed.scrollTop, readerTop + 1000);
  deliver({generation: 2, keys: [], focus: 'row-100'});
  await settle();
  deliver({generation: 3, keys: Array.from({length: 10000}, (_, i) => `row-${i}`), focus: 'row-100'});
  await settle();
  assert.ok(sent.at(-1).start <= 100 && sent.at(-1).end > 100);
  const unchanged = sent.length;
  for (let i = 0; i < 20; i++) observers[1].callback();
  await settle();
  assert.equal(sent.length, unchanged);
  assert.ok(observers[0].targets.size <= 121);
  deliver({dispose: true});
  assert.equal(savedPositions.at(-1).top, feed.scrollTop);
  await settle();
  assert.ok(observers.every(observer => observer.disconnected && observer.targets.size === 0));
  assert.equal(feed.listeners.size, 0);
  assert.equal(document.listeners.size, 0);
  assert.equal(frames.size, 0);
});
