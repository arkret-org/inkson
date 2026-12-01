const rootFor = id => document.querySelector(".composer-instance-" + id);
const formatters = new Map();

export function format_selection(id, kind) {
    formatters.get(id)?.(kind);
}

export function selection(id, expected) {
    const field = rootFor(id)?.querySelector("textarea.chat-input");
    return field && field.value === expected ? Uint32Array.of(field.selectionStart, field.selectionEnd) : new Uint32Array();
}

// A textarea has no DOM Range for its selected text. Lay out the same text
// offscreen with the field's real line breaks, width and font metrics.
function selectionMeasurer() {
    const mirror = document.createElement("div");
    mirror.setAttribute("aria-hidden", "true");
    mirror.style.cssText = "position:fixed;left:-100000px;top:0;visibility:hidden;pointer-events:none;box-sizing:border-box;border:0;margin:0;";
    const content = document.createTextNode("");
    mirror.append(content);
    const range = document.createRange();
    const properties = ["fontFamily", "fontSize", "fontWeight", "fontStyle", "fontStretch", "fontVariant",
        "fontKerning", "fontFeatureSettings", "fontVariationSettings", "lineHeight",
        "letterSpacing", "wordSpacing", "whiteSpace", "overflowWrap", "wordBreak", "tabSize", "textAlign",
        "textIndent", "textTransform", "direction", "paddingTop", "paddingRight", "paddingBottom", "paddingLeft"];
    return {
        line(field) {
            if (!mirror.isConnected) document.body.append(mirror);
            const style = getComputedStyle(field);
            for (const prop of properties) mirror.style[prop] = style[prop];
            mirror.style.width = field.clientWidth + "px";
            if (content.data !== field.value) content.data = field.value;
            range.setStart(content, field.selectionStart);
            range.setEnd(content, field.selectionEnd);
            const box = mirror.getBoundingClientRect();
            const scrollTop = field.scrollTop, scrollLeft = field.scrollLeft;
            let first = null;
            for (const rect of range.getClientRects()) {
                const top = rect.top - box.top - scrollTop;
                const bottom = rect.bottom - box.top - scrollTop;
                if (bottom <= 0 || top >= field.clientHeight) continue;
                if (first && top >= first.bottom - 1) break;
                const left = Math.max(0, rect.left - box.left - scrollLeft);
                const right = Math.min(field.clientWidth, rect.right - box.left - scrollLeft);
                if (right < left) continue;
                if (!first) first = {left, right, top: Math.max(0, top), bottom};
                else { first.left = Math.min(first.left, left); first.right = Math.max(first.right, right); }
            }
            return first;
        },
        clear() { mirror.remove(); content.data = ""; },
    };
}

// Glory owns the controlled textarea and candidate buttons. The browser supplies
// multiline caret positions and consumes list navigation before textarea defaults.
export function watch(id, update, format) {
    const abort = new AbortController();
    const listen = (event, handler) => window.addEventListener(event, handler, { capture: true, signal: abort.signal });
    let index = 0;
    let previousRows = null;
    let composing = false;
    let lastSelection;
    const measurer = selectionMeasurer();
    const fieldOf = root => root?.querySelector("textarea.chat-input");
    const rowsOf = root => [...root.querySelectorAll("button.mention-suggestion")];
    function showTools() {
        const root = rootFor(id), field = fieldOf(root);
        const tools = root?.querySelector(".composer-format-tools");
        if (!tools || !field) return;
        const focused = field === document.activeElement || tools.contains(document.activeElement);
        const visible = focused && !field.disabled && !composing && field.selectionStart !== field.selectionEnd &&
            !root.querySelector(".mention-picker, .attachment-menu:not(.attachment-menu-hidden)");
        const host = field.closest(".chat-input-host");
        const line = visible && measurer.line(field);
        tools.classList.toggle("has-selection", !!line);
        if (!line) {
            host.style.removeProperty("padding-top");
            if (!visible) measurer.clear();
            lastSelection = null;
            return;
        }
        const box = tools.getBoundingClientRect();
        const x = field.offsetLeft + field.clientLeft + (line.left + line.right) / 2 - box.width / 2;
        const y = field.clientTop + line.top - box.height - 4;
        tools.style.left = Math.max(0, Math.min(x, host.clientWidth - box.width)) + "px";
        tools.style.top = Math.max(0, y) + "px";
        host.style.paddingTop = Math.max(0, -y) + "px";
        const {value, selectionStart, selectionEnd} = field;
        const recipients = root.querySelector(".mention-chip-row");
        const signature = recipients?.textContent || "";
        if (lastSelection?.value === value && lastSelection.start === selectionStart &&
            lastSelection.end === selectionEnd && lastSelection.signature === signature) return;
        lastSelection = {value, start: selectionStart, end: selectionEnd, signature};
        const blank = !value.slice(selectionStart, selectionEnd).trim();
        for (const kind of ["bold", "italic", "code"]) {
            const button = tools.querySelector(".format-" + kind);
            if (!button) continue;
            button.title = button.getAttribute("aria-label") || "";
            // Delimiters inside a bound @mention can invalidate its recipient.
            button.disabled = blank || (!!signature && !format(value, selectionStart, selectionEnd, kind));
        }
    }
    function applyFormat(kind, deadline = performance.now() + 500) {
        const field = fieldOf(rootFor(id));
        if (!field || field.disabled || composing) return;
        const value = field.value;
        const startAtClick = field.selectionStart, endAtClick = field.selectionEnd;
        const edit = format(value, startAtClick, endAtClick, kind);
        // Native text insertion precedes Glory's controlled-value acknowledgement.
        // Keep a rapid second command tied to the exact text and range it targeted.
        if (edit === undefined && performance.now() < deadline) {
            requestAnimationFrame(() => {
                if (!abort.signal.aborted && field === document.activeElement && field.value === value &&
                    field.selectionStart === startAtClick && field.selectionEnd === endAtClick) applyFormat(kind, deadline);
            });
            return;
        }
        if (!edit) return;
        const [updated, selectionStart, selectionEnd] = edit;
        // Replace only the affected range, including delimiters when toggling a mark off.
        let start = 0, end = value.length, nextEnd = updated.length;
        while (start < field.selectionStart && start < nextEnd && value[start] === updated[start]) start++;
        while (end > field.selectionEnd && nextEnd > start && value[end - 1] === updated[nextEnd - 1]) {
            end--; nextEnd--;
        }
        const replacement = updated.slice(start, nextEnd);
        field.focus({preventScroll: true});
        field.setSelectionRange(start, end);
        // Native insertion keeps this command in the textarea's undo history.
        if (!document.execCommand("insertText", false, replacement)) {
            field.setRangeText(replacement, start, end, "end");
            field.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertText", data: replacement}));
        }
        field.setSelectionRange(selectionStart, selectionEnd);
        showTools();
    }
    formatters.set(id, applyFormat);
    for (const event of ["selectionchange", "select", "focusin", "focusout", "input", "pointerup"]) listen(event, showTools);
    function highlight(root, rows, reveal) {
        const field = fieldOf(root);
        if (!field) return;
        const picker = root.querySelector(".mention-picker");
        field.setAttribute("aria-autocomplete", "list");
        if (!picker) {
            field.removeAttribute("aria-controls");
            field.removeAttribute("aria-activedescendant");
            previousRows = null;
            return;
        }
        picker.id = "mention-list-" + id;
        picker.setAttribute("role", "listbox");
        picker.setAttribute("aria-label", picker.querySelector(".mention-picker-heading")?.textContent || "@");
        field.setAttribute("aria-controls", picker.id);
        if (rows[0] !== previousRows) index = 0;
        previousRows = rows[0];
        field.removeAttribute("aria-activedescendant");
        rows.forEach((row, i) => {
            row.id = picker.id + "-" + i;
            row.setAttribute("role", "option");
            row.setAttribute("aria-selected", String(i === index));
            row.tabIndex = -1;
            if (i === index) {
                field.setAttribute("aria-activedescendant", row.id);
                if (reveal) row.scrollIntoView({ block: "nearest" });
            }
        });
    }
    let geometryFrame = 0;
    function scheduleGeometry() {
        if (!geometryFrame) geometryFrame = requestAnimationFrame(() => { geometryFrame = 0; showTools(); });
    }
    const resize = new ResizeObserver(scheduleGeometry);
    listen("scroll", scheduleGeometry);
    listen("resize", scheduleGeometry);
    document.fonts?.addEventListener("loadingdone", scheduleGeometry, {signal: abort.signal});
    const observer = new MutationObserver(() => {
        const root = rootFor(id);
        if (root) { highlight(root, rowsOf(root), false); showTools(); }
    });
    // Attach the observer to this composer once its host has mounted.
    let frame = requestAnimationFrame(function mount() {
        const root = rootFor(id);
        if (!root) { frame = requestAnimationFrame(mount); return; }
        observer.observe(root, {childList: true, subtree: true});
        const field = fieldOf(root);
        if (field) resize.observe(field);
        const toolbar = root.querySelector(".composer-format-tools");
        if (toolbar) resize.observe(toolbar);
        highlight(root, rowsOf(root), false);
    });
    listen("compositionstart", e => { if (e.target === fieldOf(rootFor(id))) composing = true; });
    listen("compositionend", e => { if (e.target === fieldOf(rootFor(id))) composing = false; });
    listen("keydown", e => {
        const root = rootFor(id);
        if (!root || !root.contains(e.target)) return;
        if (composing || e.isComposing || e.keyCode === 229) {
            if (e.key === "Enter") e.stopImmediatePropagation();
            return;
        }
        const popup = root.querySelector(".mention-picker");
        const field = fieldOf(root);
        if (e.target === field && field.selectionStart !== field.selectionEnd && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey) {
            const format = {b: "bold", i: "italic", e: "code"}[e.key.toLowerCase()];
            if (format) { e.preventDefault(); e.stopImmediatePropagation(); if (!e.repeat) applyFormat(format); return; }
        }
        if (e.key === "Escape" && (popup || root.querySelector(".attachment-menu:not(.attachment-menu-hidden)"))) {
            e.preventDefault(); e.stopImmediatePropagation(); update(true); return;
        }
        if (!popup || e.target !== fieldOf(root) || e.shiftKey || e.altKey) return;
        const rows = rowsOf(root);
        if (!["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) return;
        e.preventDefault(); e.stopImmediatePropagation();
        if (e.key === "Enter") { if (!e.repeat) rows[index]?.click(); return; }
        if (rows.length) {
            index = (index + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length;
            highlight(root, rows, true);
        }
    });
    listen("keyup", e => {
        if (e.target === fieldOf(rootFor(id)) && !composing && ["ArrowLeft","ArrowRight","Home","End"].includes(e.key)) update(false);
    });
    listen("pointerdown", e => {
        const root = rootFor(id);
        if (!root) return;
        if (root.contains(e.target) && e.target.closest(".mention-suggestion, .composer-format-button")) e.preventDefault();
        else if (!root.contains(e.target) && (root.querySelector(".mention-picker") || root.querySelector(".attachment-menu:not(.attachment-menu-hidden)"))) update(true);
    });
    listen("click", e => {
        const root = rootFor(id);
        if (!root?.contains(e.target)) return;
        const button = e.target.closest(".composer-format-button");
        if (button && !button.disabled) {
            // Consume this activation with its current selection, before queued UI events.
            e.preventDefault();
            e.stopImmediatePropagation();
            const kind = ["bold", "italic", "code"].find(kind => button.classList.contains("format-" + kind));
            if (kind) applyFormat(kind);
        } else if (e.target === fieldOf(root) && !composing) update(false);
    });
    listen("dragenter", e => {
        const bar = rootFor(id)?.querySelector(".composer-input-surface");
        if (bar?.contains(e.target) && e.dataTransfer?.types.includes("Files")) bar.classList.add("is-file-drag");
    });
    listen("dragleave", e => {
        const bar = rootFor(id)?.querySelector(".composer-input-surface");
        if (bar?.contains(e.target) && !bar.contains(e.relatedTarget)) bar.classList.remove("is-file-drag");
    });
    for (const event of ["drop", "dragend"]) listen(event, () => rootFor(id)?.querySelector(".is-file-drag")?.classList.remove("is-file-drag"));
    return () => { formatters.delete(id); cancelAnimationFrame(frame); cancelAnimationFrame(geometryFrame); resize.disconnect(); observer.disconnect(); abort.abort(); measurer.clear(); };
}
