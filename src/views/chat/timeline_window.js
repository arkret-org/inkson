// Variable-height presentation index. It contains no message content or authority.
export class TimelineLayout {
  constructor(keys = [], heights = new Map()) {
    this.keys = keys;
    this.heights = heights;
    this.sizes = keys.map(key => (heights.get(key) || 120) + 12);
    this.tree = new Float64Array(keys.length + 1);
    for (let i = 1; i < this.tree.length; i++) {
      this.tree[i] += this.sizes[i - 1];
      const parent = i + (i & -i);
      if (parent < this.tree.length) this.tree[parent] += this.tree[i];
    }
  }
  add(index, delta) {
    for (let i = index + 1; i < this.tree.length; i += i & -i) this.tree[i] += delta;
  }
  prefix(end) {
    let sum = 0;
    for (let i = end; i > 0; i -= i & -i) sum += this.tree[i];
    return sum;
  }
  total() { return Math.max(0, this.prefix(this.keys.length) - 12); }
  measure(index, height) {
    if (index < 0 || index >= this.keys.length || !Number.isFinite(height) || height <= 0) return false;
    const size = height + 12;
    if (Math.abs(this.sizes[index] - size) < 0.5) return false;
    this.heights.set(this.keys[index], height);
    this.add(index, size - this.sizes[index]);
    this.sizes[index] = size;
    return true;
  }
  at(offset) {
    let index = 0, sum = 0;
    let bit = 1;
    while (bit * 2 < this.tree.length) bit *= 2;
    for (; bit; bit >>= 1) {
      const next = index + bit;
      if (next < this.tree.length && sum + this.tree[next] <= offset) {
        index = next;
        sum += this.tree[next];
      }
    }
    return Math.min(index, Math.max(0, this.keys.length - 1));
  }
  window(top, viewport, maxRows = 120) {
    if (!this.keys.length) return { start: 0, end: 0, top: 0, total: 0 };
    let start = this.at(Math.max(0, top - 600));
    let end = Math.min(this.keys.length, this.at(top + viewport + 600) + 1);
    if (end - start > maxRows) {
      const center = this.at(top);
      start = Math.max(start, center - 12);
      end = Math.min(this.keys.length, start + maxRows);
    }
    return { start, end, top: this.prefix(start), total: this.total() };
  }
}

export function mountVirtualTimeline(config, publish, savePosition = () => {}) {
  const feed = document.getElementById(config.feed_id);
  let list = feed?.querySelector('.virtual-timeline');
  if (!feed || !list) return;
  let writtenHeight = null, serializedHeight = null;
  let heights = new Map(), layout = new TimelineLayout(), generation = 0, indices = new Map();
  let frame = 0, last = '', disposed = false;
  let mountedStart = -1, mountedEnd = -1;
  let followed = config.follows_latest !== false, pendingOffset = null, lastFocus = null;
  // The same Account/Device/Realm/Strand can briefly lose all disclosed
  // rows during refresh. Retain only its numeric scroll position, never rows.
  let readerTop = config.restore_top || 0;
  if (!followed) feed.scrollTop = readerTop;
  const observed = new Set();
  let previousOrigin = null, previousTotal = null;
  const origin = () => list.getBoundingClientRect().top - feed.getBoundingClientRect().top + feed.scrollTop;
  const schedule = () => { if (!disposed && !frame) frame = requestAnimationFrame(update); };
  const resize = new ResizeObserver(schedule);
  let previews;
  const observePreviews = () => {
    const next = feed.querySelector('.message-stream-previews');
    if (next === previews) return;
    if (previews) resize.unobserve(previews);
    previews = next;
    if (previews) resize.observe(previews);
  };
  const mutations = new MutationObserver(() => { observePreviews(); schedule(); });
  resize.observe(feed);
  // Streaming text changes are already covered by row/preview resize events.
  const observeList = () => {
    mutations.observe(feed, { childList: true, subtree: true });
    mutations.observe(list, { attributes: true, attributeFilter: ['style'] });
  };
  observeList();
  observePreviews();
  document.addEventListener('visibilitychange', schedule);
  const onScroll = () => {
    if (!layout.keys.length || !feed.isConnected) return;
    followed = feed.scrollHeight - feed.clientHeight - feed.scrollTop <= 32;
    // A reader can scroll between updateRows and its animation frame.
    // Only cancel the stale follow request, never an explicit focus target.
    if (!followed && pendingOffset === 'latest') pendingOffset = null;
    readerTop = feed.scrollTop;
    savePosition(readerTop, followed);
    schedule();
  };
  feed.addEventListener('scroll', onScroll, { passive: true });
  function update() {
    frame = 0;
    if (disposed || !feed.isConnected) return;
    const mounted = feed.querySelector('.virtual-timeline');
    if (!mounted) return;
    if (mounted !== list) {
      list = mounted;
      mutations.disconnect();
      observeList();
      writtenHeight = serializedHeight = null;
      last = '';
    }
    const bounds = feed.getBoundingClientRect();
    const offset = list.getBoundingClientRect().top - bounds.top + feed.scrollTop;
    const rowRects = new Map();
    const originShift = previousOrigin !== null && !followed && pendingOffset === null
      ? offset - previousOrigin : 0;
    const before = Math.max(0, feed.scrollTop + originShift - offset);
    const anchor = layout.at(before);
    const anchorOffset = before - layout.prefix(anchor);
    const nearEnd = followed;
    const nodes = [...list.querySelectorAll('.chat-message-row')];
    const active = new Set(nodes);
    for (const node of observed) if (!active.has(node)) { resize.unobserve(node); observed.delete(node); }
    let changed = false;
    for (const node of nodes) {
      if (!observed.has(node)) { resize.observe(node); observed.add(node); }
      const key = node.id.slice('chat-message-'.length);
      const index = indices.get(key);
      if (index === undefined || layout.keys[index] !== key) continue;
      const rect = node.getBoundingClientRect();
      rowRects.set(index, rect);
      changed = layout.measure(index, rect.height) || changed;
    }
    if (changed && pendingOffset === null) {
      pendingOffset = nearEnd ? 'latest' : offset + layout.prefix(anchor) + anchorOffset;
    }
    // Apply corrected height and scroll in one frame to keep an existing reader
    // anchored; browser auto-anchoring is disabled on this virtual container.
    if (pendingOffset === null && followed && (offset !== previousOrigin || layout.total() !== previousTotal)) pendingOffset = 'latest';
    if (pendingOffset === null && originShift) pendingOffset = feed.scrollTop + originShift;
    previousOrigin = offset;
    previousTotal = layout.total();
    // CSSOM can round fractional pixels. Remember both the exact layout value
    // and its readback so only a layout change or an external edit writes again.
    const height = layout.total();
    const resizeList = writtenHeight !== height || list.style.height !== serializedHeight;
    if (resizeList || pendingOffset !== null) {
      if (resizeList) {
        list.style.height = height + 'px';
        writtenHeight = height;
        serializedHeight = list.style.height;
      }
      if (pendingOffset !== null) {
        feed.scrollTop = pendingOffset === 'latest' ? Number.MAX_SAFE_INTEGER : pendingOffset;
        pendingOffset = null;
      }
      // Browser clamping, wrapping and row offsets settle on the next frame.
      // Read receipts must use actual rendered rows, never estimated heights.
      schedule();
      return;
    }
    if (layout.keys.length) {
      readerTop = feed.scrollTop;
      followed = feed.scrollHeight - feed.clientHeight - readerTop <= 32;
    }
    const window = layout.window(Math.max(0, feed.scrollTop - offset), feed.clientHeight);
    let visibleStart = null, visibleEnd = null;
    if (!document.hidden && bounds.height > 0 && bounds.width > 0) {
      for (const [index, rect] of rowRects) {
        if (index !== undefined && index >= window.start && index < window.end && rect.height > 0 && rect.bottom > bounds.top && rect.top < bounds.bottom) {
          visibleStart ??= index;
          visibleEnd = index + 1;
        }
      }
    }
    const signature = [generation, visibleStart, visibleEnd, window.start, window.end, window.top, window.total].join(':');
    if (signature !== last) {
      last = signature;
      // Publication is synchronous. Only a new slice needs a follow-up
      // measurement. Real scroll/resize/mutation events schedule independently.
      if (mountedStart !== window.start || mountedEnd !== window.end) {
        mountedStart = window.start;
        mountedEnd = window.end;
        schedule();
      }
      publish({ generation, visible_start: visibleStart, visible_end: visibleEnd, ...window });
    }
  }
  function updateRows(next) {
    if (disposed) return;
      const offset = origin();
      const index = layout.at(Math.max(0, feed.scrollTop - offset));
      const anchorKey = layout.keys[index];
      const anchorOffset = feed.scrollTop - offset - layout.prefix(index);
      const wasFollowing = followed;
      const wasEmpty = !layout.keys.length;
      const allowed = new Set(next.keys);
      for (const key of heights.keys()) if (!allowed.has(key)) heights.delete(key);
      layout = new TimelineLayout(next.keys, heights);
      indices = new Map(next.keys.map((key,index)=>[key,index]));
      generation = next.generation;
      last = '';
      const focusIndex = next.focus && next.focus !== lastFocus ? layout.keys.indexOf(next.focus) : -1;
      if (!next.focus || focusIndex >= 0) lastFocus = next.focus;
      const restored = layout.keys.indexOf(anchorKey);
      pendingOffset = focusIndex >= 0 ? offset + layout.prefix(focusIndex)
        : wasFollowing ? 'latest'
        : wasEmpty ? readerTop
        : restored >= 0 ? offset + layout.prefix(restored) + anchorOffset : feed.scrollTop;
      schedule();
  }
  function dispose() {
    if (disposed) return;
    savePosition(readerTop, followed);
    disposed = true;
    if (frame) cancelAnimationFrame(frame);
    resize.disconnect();
    mutations.disconnect();
    document.removeEventListener('visibilitychange', schedule);
    feed.removeEventListener('scroll', onScroll);
    observed.clear();
    heights.clear();
    indices.clear();
  }
  return {update: updateRows, dispose};
}
