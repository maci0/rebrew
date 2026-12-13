// Dashboard core client (/app.js), loaded as a classic deferred script.
// The lazy /views.js chunk (dashboard_views.mjs) assigns its loaders onto
// globalThis; this file reads them off globalThis once the chunk lands.
// Shared const/let below would be invisible to that module import (classic
// script bindings are not global object properties), so the values the
// chunk reads or mutates are published with Object.assign. Edit here:
// Biome lints this file (see biome.json overrides for the cross-chunk
// globals), and dashboard_assets.py loads it verbatim with placeholders
// replaced, then squeezes comments for the wire copy.
// The status meanings and their painters ride the lazy /views.js chunk
// (globalThis.STATUS_REFERENCE and renderStatusReference in the chunk): the
// closed Status reference disclosure is never part of the first paint, so
// their bytes stay out of the cold entry flight. The core keeps only the
// last summary's statuses (statusReferenceByStatus, published below) so the
// chunk can paint them on arrival; opening the disclosure fetches the chunk
// through the same ensureLazyViews gate as a lazy-tab switch.
let targets = [];
let searchTimer = null;
let functionsSeq = 0;
let summarySeq = 0;
let initSeq = 0;
let functionsController = null;
let summaryController = null;
let loadedCount = 0;
let retryAppend = false;
let currentView = "functions";
let pendingStatus = "";
let pendingModule = "";
// Hash ``module=`` (present, empty) restores the blank-module filter.
let pendingModuleBlank = false;
// Hash writes start once init has restored state, so a reload keeps it.
let hashReady = false;
let lastNav = "";
const VIEWS = ["functions", "sections", "globals", "history"];
// Show-more used to request 500, then 250, then 100, then 50 rows; at 390 px
// with 4× CPU throttling the larger steps still recorded a long task on every
// sample (docs/PERFORMANCE.md). 25 matches one cold APPEND_CHUNK so each click
// inserts a single slice while the table is still small, halves JSON and nodes
// versus 50, and keeps every loaded row reachable; the first filtered page
// stays at PAGE_LIMIT (100) so a status/module/search change still fills the
// scrollport in one round trip.
const loadErrors = { summary: "", functions: "", view: "" };
const busyCounts = new Map();
// Chunk-shared state: bare names in /views.js resolve on the global object.
// The lazy views chunk owns lz.globalsSearchTimer/historySearchTimer/viewController
// (it is their only reassigner); the core reads them through this holder.
// PAGE_* keep their const names (shared with the chunk); object-literal keys
// would trip useNamingConvention, so they are assigned as properties next.
const PAGE_LIMIT = 100;
const PAGE_STEP = 25;
const PAGE_MAX = 5000;
Object.assign(globalThis, {
  $: (id) => document.getElementById(id),
  loadedGlobalsCount: 0,
  loadedHistoryCount: 0,
  retryGlobalsAppend: false,
  retryHistoryAppend: false,
  viewSeq: 0,
  lz: { globalsSearchTimer: null, historySearchTimer: null, viewController: null },
  viewLoaded: { functions: false, sections: false, globals: false, history: false },
  reason: (error) => (error && error.message ? " (" + error.message + ")" : ""),
  // The chunk's renderStatusReference/loadStatusReference read and write the
  // last summary's statuses through this property: a classic-core ``let``
  // would be invisible to the module chunk (see the header note).
  statusReferenceByStatus: null,
});
globalThis.PAGE_LIMIT = PAGE_LIMIT;
globalThis.PAGE_STEP = PAGE_STEP;
globalThis.PAGE_MAX = PAGE_MAX;
async function get(path, signal) {
  let r;
  try {
    r = await fetch(path, { signal });
  } catch (error) {
    if (signal && signal.aborted) throw error;
    throw new Error("the dashboard server did not respond; check that rebrew coverage serve is still running");
  }
  if (!r.ok) {
    let detail = "";
    try {
      detail = (await r.json()).error || "";
    } catch {
      // A non-JSON body leaves only the status code.
    }
    throw new Error("server returned " + r.status + (detail ? ", " + detail : ""));
  }
  return r.json();
}
async function whileBusy(id, operation) {
  const element = $(id);
  const count = (busyCounts.get(id) || 0) + 1;
  busyCounts.set(id, count);
  element.setAttribute("aria-busy", "true");
  try {
    return await operation();
  } finally {
    const remaining = (busyCounts.get(id) || 1) - 1;
    busyCounts.set(id, remaining);
    if (remaining === 0) element.setAttribute("aria-busy", "false");
  }
}
// One table, not one per matched character: esc() runs per cell per row.
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const ESCAPE_RE = /[&<>"']/g;
function esc(s) {
  return String(s).replace(ESCAPE_RE, (c) => ESCAPES[c]);
}
function announceEmpty(el) {
  // An empty result replaces the table, so a reader still needs the spoken
  // sentence and its action (WCAG 4.1.3). Callers fill textContent (the
  // role=status span) and the sibling action line while the wrapper is
  // hidden, so unhide first, then re-assert the sentence: a live region
  // mutated while display:none is outside the accessibility tree and its
  // update can be dropped, while the same write after the reveal speaks.
  // No focusable control lives inside the live region: the Clear/Reload
  // action is its sibling, so the announcement stays plain text and the
  // control is reached by tabbing on from the sentences that name it.
  // Already visible means this reveal already spoke; a later textContent
  // change announces on its own.
  if (!el.hidden) return;
  el.hidden = false;
  const live = (el.querySelector && el.querySelector('[role="status"]')) || el;
  // biome-ignore lint/correctness/noSelfAssign: Reannounce the now-visible status.
  if (live.textContent) live.textContent = live.textContent;
}
function setFunctionsEmptyMessage() {
  const el = $("empty-state");
  const action = $("empty-fn-action");
  if (filtersActive("functions")) {
    const m = moduleFilterState();
    const onlyQuery = !$("status").value && !m.blank && !m.value && !!$("q").value.trim();
    if (onlyQuery) {
      el.textContent = "No functions match this search.";
      action.innerHTML = "<button id='empty-clear-fn' class='link-button'>Clear filters</button> or try another query.";
    } else {
      el.textContent = "No functions match these filters.";
      action.innerHTML = "<button id='empty-clear-fn' class='link-button'>Clear filters</button>, or broaden Status and Module.";
    }
    bindEmptyClear("empty-clear-fn", "q");
  } else {
    el.textContent = "No functions recorded for this target yet. Register source files with rebrew source register, run rebrew test or rebrew verify to record verdicts, then";
    action.innerHTML = "<button id='empty-r-fn' class='link-button' aria-label='Reload and show functions for this target'>Reload</button>.";
  }
}
function bindEmptyClear(btnId, inputId) {
  const btn = $(btnId);
  if (btn) btn.onclick = () => { $(inputId).focus(); $("clear-filters").click(); };
}
function syncError() {
  const message = loadErrors.summary
    || (currentView === "functions" ? loadErrors.functions : "")
    || (currentView !== "functions" ? loadErrors.view : "");
  const box = $("dashboard-error");
  // A new alert scrolls into view: it renders above the tables, off screen.
  // role=alert announces every textContent write, and this runs on every view
  // switch, so an unchanged message must not be rewritten (WCAG 4.1.3).
  if (message && message !== box.textContent) {
    box.textContent = message;
    box.hidden = false;
    box.scrollIntoView?.({ block: "nearest", behavior: "auto" });
  } else if (message) {
    box.hidden = false;
  } else {
    box.textContent = "";
    box.hidden = true;
  }
  // Reload re-reads every input, so it is the way out of any load failure.
  // A failed bootstrap is the exception however it was reached: on the cold
  // flight targets is still empty, but a Reload pressed after a successful
  // boot keeps the loaded targets while its bootstrap fails, and the summary
  // error then names its own "Reload dashboard" button. Keying the exception
  // on targets alone showed that same action twice beside it (and focus
  // could land on either).
  const bootFailed = !!loadErrors.summary && !loadErrors.functions && !loadErrors.view
    && $("retry-summary").textContent === "Reload dashboard";
  if ((loadErrors.summary || loadErrors.functions || loadErrors.view) && !bootFailed) $("reload").hidden = false;
  $("retry-summary").hidden = !loadErrors.summary;
  $("retry-functions").hidden = !(loadErrors.functions && currentView === "functions");
  const showViewRetry = !!(loadErrors.view && currentView !== "functions");
  $("retry-view").hidden = !showViewRetry;
  // The one view whose load reports through its own button never shows this.
  $("retry-view").textContent = "Retry" + (currentView === "functions" ? "" : " " + currentView);
}
// Hiding or disabling the focused control drops focus to <body> (WCAG 2.4.3),
// so move it to the first usable id.  No-op when focus is held.
function restoreFocus(ids) {
  const active = document.activeElement;
  if (active && active !== document.body) return;
  for (const id of ids) {
    const el = $(id);
    if (el && !el.disabled && !el.closest("[hidden]")) {
      el.focus();
      return;
    }
  }
}
function setLoadError(source, message) {
  loadErrors[source] = message || "";
  syncError();
}
function moduleFilterState() {
  const select = $("module");
  const chosen = select.selectedOptions && select.selectedOptions[0];
  if (chosen && chosen.dataset && chosen.dataset.filter === "blank") {
    return { blank: true, value: "" };
  }
  return { blank: false, value: select.value || "" };
}
function selectAnyModule() {
  const select = $("module");
  select.value = "";
  pendingModule = "";
  pendingModuleBlank = false;
  // Two options share value="": "any" is first, "(no module)" is data-filter=blank.
  const any = select.querySelector && select.querySelector("option[value='']");
  if (any && (!any.dataset || any.dataset.filter !== "blank")) any.selected = true;
}
function filtersActive(view = currentView) {
  if (view === "globals") return !!$("gq").value.trim();
  if (view === "history") return !!$("hq").value.trim();
  if (view !== "functions") return false;
  const moduleState = moduleFilterState();
  return !!($("status").value || moduleState.blank || moduleState.value || $("q").value.trim());
}
function updateFilterActions() {
  // Mounted even when hidden, so enabling Clear never moves the tabs.
  const canFilter = currentView === "functions" || currentView === "globals" || currentView === "history";
  $("filter-actions").hidden = !canFilter;
  $("clear-filters").disabled = !filtersActive();
  $("clear-filters").textContent = currentView === "functions" ? "Clear filters" : "Clear search";
  // With a target per tab, the title is the only orientation cue.
  const t = $("target").value;
  if (t) {
    document.title = t + " - " + currentView[0].toUpperCase() + currentView.slice(1)
      + " - Rebrew coverage";
  }
  writeHash();
}
function writeHash() {
  if (!hashReady) return;
  const params = new URLSearchParams({ target: $("target").value });
  if (currentView !== "functions") params.set("view", currentView);
  const status = $("status").value || pendingStatus;
  const moduleState = moduleFilterState();
  if (status) params.set("status", status);
  if (moduleState.blank || pendingModuleBlank) params.set("module", "");
  else if (moduleState.value || pendingModule) params.set("module", moduleState.value || pendingModule);
  if ($("q").value.trim()) params.set("q", $("q").value.trim());
  if ($("gq").value.trim()) params.set("gq", $("gq").value.trim());
  if ($("hq").value.trim()) params.set("hq", $("hq").value.trim());
  // A view or target change is a place Back can return to, so it gets its
  // own entry; filter edits replace it, or typing floods the history.
  const url = "#" + params;
  if (lastNav === $("target").value + "|" + currentView) history.replaceState(null, "", url);
  else {
    lastNav = $("target").value + "|" + currentView;
    history.pushState(null, "", url);
  }
}
function syncViewChrome() {
  const isFunctions = currentView === "functions";
  const isGlobals = currentView === "globals";
  const isHistory = currentView === "history";
  $("filter-status").hidden = !isFunctions;
  $("filter-module").hidden = !isFunctions;
  $("filter-q").hidden = !isFunctions;
  $("filter-gq").hidden = !isGlobals;
  $("filter-hq").hidden = !isHistory;
  VIEWS.forEach(name => {
    $("view-" + name).hidden = name !== currentView;
  });
  document.querySelectorAll("#views button[data-view]").forEach(btn => {
    const on = btn.getAttribute("data-view") === currentView;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", on ? "true" : "false");
    btn.tabIndex = on ? 0 : -1;
  });
  updateFilterActions();
  syncCardActive();
  syncError();
}
function syncCardActive() {
  const current = currentView === "functions" ? $("status").value : "";
  document.querySelectorAll("#cards button[data-status]").forEach(btn => {
    const on = btn.getAttribute("data-status") === current;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  });
}
// The Status reference painters (renderStatusReference/loadStatusReference)
// ride /views.js with the meanings they paint: the closed disclosure never
// paints on the cold flight, so the core keeps only the handoff. renderSummary
// records the last summary's statuses on globalThis.statusReferenceByStatus
// and paints the loading row; the chunk paints the real rows on arrival (or
// the core swaps in the failure note when the chunk cannot be fetched).
// The toggle in bindControls is gated on the chunk landing, as the lazy-tab
// loaders are.
function setStatusOptions(byStatus) {
  const select = $("status");
  const previous = select.value || pendingStatus;
  const names = Object.keys(byStatus || {}).sort();
  select.innerHTML = "<option value=''>any</option>"
    + names.map(s => "<option value='" + esc(s) + "'>" + esc(s) + "</option>").join("");
  if (previous && names.includes(previous)) select.value = previous;
  else select.value = "";
}
function setModuleOptions(byModule) {
  const select = $("module");
  const previous = pendingModuleBlank ? "" : (select.value || pendingModule);
  const wasBlank = pendingModuleBlank || moduleFilterState().blank;
  const names = Object.keys(byModule || {}).filter((m) => m !== "").sort();
  const hasBlank = !!(byModule && Object.hasOwn(byModule, ""));
  let html = "<option value=''>any</option>";
  if (hasBlank) html += "<option value='' data-filter='blank'>(no module)</option>";
  html += names.map((m) => "<option value='" + esc(m) + "'>" + esc(m) + "</option>").join("");
  select.innerHTML = html;
  if (!wasBlank && previous && names.includes(previous)) select.value = previous;
  else if (wasBlank && hasBlank) {
    const blank = select.querySelector("option[data-filter=blank]");
    if (blank) blank.selected = true;
    else select.value = "";
  } else select.value = "";
  // Pending stays until renderSummary: loadSummary paints an empty menu first.
}
function setListPageMessage(opts) {
  const { count, total, noun, nounOne, hintId, moreWrapId, moreBtnId, tip, tipCapped, filtered } = opts;
  const hint = $(hintId);
  const more = moreWrapId ? $(moreWrapId) : null;  // null: sections is unpaged
  if (!total) {
    // "No functions match" is a claim about the filters, not the target.
    $("results-status").textContent = "No " + noun + (filtered ? " match" : " yet");
    hint.hidden = true;
    hint.textContent = "";
    if (more) more.hidden = true;
    return;
  }
  if (count < total) {
    const msg = "Showing " + count + " of " + total + " " + noun;
    const capped = count >= PAGE_MAX;
    $("results-status").textContent = msg;
    const tail = capped ? tipCapped : tip;
    hint.textContent = tail ? msg + ". " + tail : msg;
    hint.hidden = false;
    const next = Math.min(count + PAGE_STEP, total, PAGE_MAX);
    if (more) {
      more.hidden = capped;
      // The label counts this click; the running total is in the hint.
      const step = next - count;
      $(moreBtnId).textContent = "Show " + step + " more " + (step === 1 ? nounOne : noun);
    }
  } else {
    $("results-status").textContent = count + " " + (count === 1 ? nounOne : noun) + " shown";
    hint.textContent = "Showing " + (count === 1 ? ("1 " + nounOne) : (count + " " + noun));
    hint.hidden = false;
    if (more) more.hidden = true;
  }
}
// Drop rows, hint, and Show more before a fresh load: the busy veil is
// translucent, so stale rows would read as the new page's data.
function resetList(tableId, hintId, moreWrapId) {
  $(tableId).querySelector("tbody").innerHTML = "";
  $(hintId).hidden = true;
  if (moreWrapId) $(moreWrapId).hidden = true;
}
function resetPaging() {
  loadedCount = 0;
  retryAppend = false;
}
function resetGlobalsPaging() {
  loadedGlobalsCount = 0;
  retryGlobalsAppend = false;
}
function resetHistoryPaging() {
  loadedHistoryCount = 0;
  retryHistoryAppend = false;
}
const STATUS_MARK_RE = /^[A-Z][A-Z0-9_]*$/;
function statusMark(s) {
  return STATUS_MARK_RE.test(s || "") ? "st s-" + s : "";
}
function statusCell(s) {
  const mark = statusMark(s);
  return (mark ? "<td class='" + mark + "'>" : "<td>") + esc(s) + "</td>";
}
// Rows are positional arrays named by the response's ``cols``.
const rowHtml = (r) => {
  return "<tr><td class=va>" + esc(r[0] ?? "") + "</td><td>" + esc(r[1] || "")
    + "</td><td>" + esc(r[2] || "") + "</td><td>" + esc(r[3] ?? "")
    + "</td>" + statusCell(r[4] || "") + "<td>" + esc(r[5] || "")
    + "</td><td>" + esc(r[6] || "") + "</td></tr>";
};
// One Show-more page is PAGE_STEP rows: inserting and laying out hundreds of
// them in a single task measured 148-155 ms at 4x CPU / 390 px (Chromium
// longtask; see docs/PERFORMANCE.md), blocking the click's own feedback.
// Slices of 50 once kept every task under the threshold, but later throttled
// traces still recorded a long task on every large append; 25-row slices
// leave more headroom for layout/paint per frame and paint the first new
// rows sooner. Layout cost grows with live row count, so slices shrink past
// the first page (15 at 100+, 10 at 250+, 5 at 400+) while APPEND_CHUNK stays
// the cold first-page size, and PAGE_STEP itself is 25 so each click matches
// one cold slice (and half the JSON of a 50-row step). When the tbody already
// has rows, yield once before the first insert so the Show-more "Loading…"
// label and aria-busy paint instead of sharing the click task with the first
// slice; an empty body is the cold first page and keeps its first slice in
// this turn. The stale probe is the caller's seq/abort check, re-read per
// slice: a target or filter change mid-append supersedes this render, and
// its remaining slices must not land in the reset table. Counts advance
// per slice actually inserted, so an abandoned append never claims rows it
// did not add. Prefer scheduler.yield when input is actually pending
// (isInputPending) so a queued keystroke/click runs before the next slice
// without surrendering the frame otherwise; an unconditional yield
// resumes as a fresh task that can still precede paint and starve the
// "Loading…" feedback. requestAnimationFrame is the paint-aligned
// fallback; the bun/node test DOM has neither and keeps the same
// completion semantics via a microtask.
const APPEND_CHUNK = 25;
async function yieldForPaint() {
  const { scheduler } = globalThis;
  if (
    scheduler &&
    typeof scheduler.yield === "function" &&
    typeof scheduler.isInputPending === "function" &&
    scheduler.isInputPending()
  ) {
    await scheduler.yield();
    return;
  }
  if (globalThis.requestAnimationFrame) {
    await new Promise((resolve) => requestAnimationFrame(resolve));
    return;
  }
  if (scheduler && typeof scheduler.yield === "function") {
    await scheduler.yield();
    return;
  }
  await Promise.resolve();
}
function appendChunkSize(existingCount) {
  if (existingCount >= 400) return 5;
  if (existingCount >= 250) return 10;
  if (existingCount >= 100) return 15;
  return APPEND_CHUNK;
}
async function appendRows(body, rows, rowFn, stale, onSlice) {
  let existing = body.childElementCount;
  if (rows.length && existing > 0) await yieldForPaint();
  for (let i = 0; i < rows.length; ) {
    if (stale && stale()) return false;
    const chunk = appendChunkSize(existing);
    const slice = rows.slice(i, i + chunk);
    body.insertAdjacentHTML("beforeend", slice.map(rowFn).join(""));
    onSlice(slice.length);
    existing += slice.length;
    i += slice.length;
    if (i < rows.length) await yieldForPaint();
  }
  return !(stale && stale());
}
async function renderFunctions(data, options) {
  const append = !!(options && options.append);
  const body = $("rows").querySelector("tbody");
  if (append) {
    const done = await appendRows(body, data.functions, rowHtml,
      options.stale, (n) => { loadedCount += n; });
    if (!done) return;
  } else {
    body.innerHTML = "";
    loadedCount = 0;
    const done = await appendRows(body, data.functions, rowHtml,
      options && options.stale, (n) => { loadedCount += n; });
    if (!done) return;
  }
  const total = data.total ?? data.count;
  const shown = append ? loadedCount : data.count;
  setListPageMessage({
    count: shown,
    total,
    noun: "functions",
    nounOne: "function",
    hintId: "results-hint",
    moreWrapId: "show-more-wrap",
    moreBtnId: "show-more",
    tip: "Use Show more below, or narrow Status, Module, or Search.",
    tipCapped: "Narrow Status, Module, or Search: display stops at " + PAGE_MAX + " rows.",
    filtered: filtersActive("functions"),
  });
  setFunctionsEmptyMessage();
  if (!shown) announceEmpty($("empty-fn"));
  else $("empty-fn").hidden = true;
  $("results").hidden = shown === 0;
  viewLoaded.functions = true;
  syncError();
}
async function loadFunctions(options) {
  const grow = !!(options && options.append && viewLoaded.functions);
  clearTimeout(searchTimer);
  const t = $("target").value; if (!t) return;
  const seq = ++functionsSeq;
  if (functionsController) functionsController.abort();
  functionsController = new AbortController();
  const { signal } = functionsController;
  const offset = grow ? loadedCount : 0;
  const params = new URLSearchParams({
    target: t,
    limit: String(grow ? PAGE_STEP : PAGE_LIMIT),
    offset: String(offset),
  });
  if ($("status").value) params.set("status", $("status").value);
  const moduleState = moduleFilterState();
  if (moduleState.blank) params.set("module", "");
  else if (moduleState.value) params.set("module", moduleState.value);
  if ($("q").value.trim()) params.set("q", $("q").value.trim());
  updateFilterActions();
  try {
    setLoadError("functions", "");
    $("results").hidden = false;
    $("empty-fn").hidden = true;
    if (!grow) {
      resetPaging();
      viewLoaded.functions = false;
      resetList("rows", "results-hint", "show-more-wrap");
    }
    // aria-busy only: a polite-live "Loading…" per debounced keystroke is
    // chatter (WCAG 4.1.3).
    const data = await whileBusy("results", () => get("/api/functions?" + params, signal));
    if (seq !== functionsSeq || signal.aborted) return;
    await renderFunctions(data, {
      append: grow,
      stale: () => seq !== functionsSeq || signal.aborted,
    });
  } catch (error) {
    if (seq !== functionsSeq || signal.aborted) return;
    retryAppend = grow;
    if (!grow) {
      loadedCount = 0;
      $("rows").querySelector("tbody").innerHTML = "";
    }
    $("results").hidden = loadedCount === 0;
    $("empty-fn").hidden = true;
    // Loaded rows keep the count that hints at them.
    if (!loadedCount) {
      $("show-more-wrap").hidden = true;
      $("results-hint").hidden = true;
    }
    setLoadError("functions", grow && loadedCount > 0
      ? "Could not load more functions" + reason(error) + ". The rows already shown are unchanged; use Retry functions to fetch the next page again."
      : "Functions could not be loaded" + reason(error) + ". Use Retry functions to try again with the same filters.");
  }
}
function renderSummary(s) {
  const byStatus = s.function_stats.by_status || {};
  // The chunk paints the meanings when it has landed; until then the core
  // keeps the visible loading row the toggle opened with, and records the
  // statuses for the chunk's arrival repaint. A chunk that already landed
  // repaints synchronously, exactly as the in-core painter used to.
  statusReferenceByStatus = byStatus;
  if (globalThis.STATUS_REFERENCE && typeof renderStatusReference === "function") {
    renderStatusReference(byStatus);
  } else if (!globalThis.STATUS_REFERENCE) {
    $("status-reference-list").innerHTML = "<dt>Status meanings</dt><dd>Loading…</dd>";
    $("status-reference").hidden = false;
  }
  setStatusOptions(byStatus);
  setModuleOptions(s.function_stats.by_module_counts || {});
  pendingStatus = "";
  pendingModule = "";
  pendingModuleBlank = false;
  $("status").disabled = false;
  $("module").disabled = false;
  // Coverage arrives as a JSON number, but a nullish-only fallback lets a
  // corrupt NaN/Infinity (or a string) through: NaN prints "NaN%", a string
  // throws on .toFixed and blanks the cards. Read only a finite number,
  // else the same 0.0 the server reports for a missing .text. Floor to
  // 0.1 and clamp like the server (floor_pct): toFixed rounds to nearest,
  // so 99.99% would display as a false 100.0% and a negative or >100
  // payload would print outside the percent domain. Floor the raw
  // double with a 1e-10 nudge, not the toFixed(10) text: that text
  // rounds a value 4e-11 below a tenth (28.99999999996) up onto it,
  // while the bare product drops a whole tenth on computed-ratio dust
  // (0.29 * 100 = 28.999999999999996). The nudge sits between the two:
  // dust is ~1e-14 below the boundary, a genuine below-tenth share
  // from byte counts is a whole scaled unit below it.
  const coverageText = (v) => {
    const n = Number.isFinite(v) ? Math.min(100, Math.max(0, v)) : 0;
    const tenths = Math.floor(n * 10 + 1e-10);
    return (tenths / 10).toFixed(1) + "%";
  };
  const cards = [
    ["Functions", s.function_stats.total, null,
      "Functions — total for this target (cards below filter the Functions view)"],
    ["Matched coverage", coverageText(s.coverage_pct), null,
      "Matched coverage — share of .text bytes in byte-matched functions and identified libraries (cards below filter the Functions view). Alignment padding is not included."],
    ["Identified coverage", coverageText(s.identified_pct), null,
      "Identified coverage — share of .text bytes covered by any known function, including stubs (cards below filter the Functions view)"],
  ];
  // Same order as the Status select.
  for (const k of Object.keys(byStatus).sort()) cards.push([k, byStatus[k], k, "Filter Functions by " + k]);
  // A div cannot be named, so title rides in a visually-hidden span after the
  // visible text (WCAG 2.5.3); a button names itself with its visible text
  // (aria-label) and takes the hint as its accessible description, since
  // name-from-content would fold the hidden hint into the name and repeat it.
  $("cards").innerHTML = cards.map(([k, v, status, title], i) => {
    const mark = status ? statusMark(status) : "";
    const label = mark ? "<span class='label " + mark + "'>" : "<span class=label>";
    const inner = "<span class=value>" + esc(v) + "</span> " + label + esc(k) + "</span>";
    const hintId = "card-desc-" + i;
    if (status) {
      const pressed = currentView === "functions" && $("status").value === status;
      const active = pressed ? " active" : "";
      return "<button class='card" + active + "' data-status='" + esc(status)
        + "' aria-label='" + esc(v + " " + k) + "' aria-describedby='" + hintId
        + "' aria-pressed='" + (pressed ? "true" : "false") + "'>"
        + inner + "<span class=visually-hidden id='" + hintId + "'>" + esc(title) + "</span></button>";
    }
    return "<div class=card>" + inner
      + "<span class=card-hint>" + esc(title) + "</span></div>";
  }).join("");
  $("summary").hidden = false;
  updateFilterActions();
}
async function loadSummary() {
  const t = $("target").value; if (!t) return;
  const seq = ++summarySeq;
  if (summaryController) summaryController.abort();
  summaryController = new AbortController();
  const { signal } = summaryController;
  setStatusOptions({});
  setModuleOptions({});
  $("status-reference").hidden = true;
  $("status").disabled = true;
  $("module").disabled = true;
  $("cards").innerHTML = "<p>Loading coverage summary…</p>";
  $("summary").hidden = false;
  updateFilterActions();
  try {
    setLoadError("summary", "");
    const s = await whileBusy("summary", () =>
      get("/api/summary?target=" + encodeURIComponent(t), signal));
    if (seq !== summarySeq || signal.aborted) return;
    renderSummary(s);
    return true;
  } catch (error) {
    if (seq !== summarySeq || signal.aborted) return;
    $("cards").innerHTML = "";
    $("summary").hidden = true;
    $("status").disabled = false;  // loadSummary disabled them
    $("module").disabled = false;
    setLoadError("summary", "Function coverage could not be loaded" + reason(error) + ". Use Retry summary to try again.");
    return false;
  }
}
function scheduleSearch() {
  // Leaving before the debounce fires cancels the load, so the cached rows no
  // longer match the text still in the box. Reload them if the reader returns.
  viewLoaded.functions = false;
  if (functionsController) functionsController.abort();
  clearTimeout(searchTimer);
  updateFilterActions();
  searchTimer = setTimeout(() => {
    resetPaging();
    loadFunctions();
  }, 200);
}
// The Globals/History debounced searches ride the lazy chunk with their
// loaders (scheduleGlobalsSearch / scheduleHistorySearch and the gq/hq
// input bindings live in /views.js, bound by ensureLazyPanels): the shell
// carries those inputs disabled until the chunk binds them, and the
// loadGlobalsWhenReady/loadHistoryWhenReady wrappers below still surface a
// chunk-download failure to Clear filters and Retry.
function onStatusChange() {
  resetPaging();
  syncCardActive();
  updateFilterActions();
  loadFunctions();
}
function onModuleChange() {
  resetPaging();
  updateFilterActions();
  loadFunctions();
}
// The Sections, Globals and History loaders ride a second content-hashed
// chunk (/views.js) fetched on first use, so the Functions first paint does
// not pay their bytes in the initial congestion window. A failed chunk is a
// visible error with a Retry (loadCurrentView re-imports), never a silent
// missing view; loaded once, the immutable URL serves every later visit.
let lazyViewsPromise = null;
function viewsChunkReady() {
  return typeof loadSections === "function";
}
// A dynamic import() has no priority knob, so the chunk (3789 B br) fetched
// on first intent rode at default priority behind whatever else the browser
// was doing. A modulepreload link inserted at that same intent fetches it
// at high priority and the import reuses that fetch; inserting it here (not
// in the shell) keeps a Functions-only visit free of the chunk entirely.
// Guarded for the stub DOM, which has neither createElement nor a head.
function preloadLazyViews() {
  if (!document.createElement || !document.head || !document.head.appendChild) return;
  if (document.getElementById("views-preload")) return;
  const link = document.createElement("link");
  link.id = "views-preload";
  link.rel = "modulepreload";
  link.href = "__VIEWS_JS_URL__";
  link.setAttribute("fetchpriority", "high");
  document.head.appendChild(link);
}
async function ensureLazyViews() {
  if (viewsChunkReady()) return true;
  preloadLazyViews();
  lazyViewsPromise ??= import("__VIEWS_JS_URL__").then(() => viewsChunkReady());
  try {
    return await lazyViewsPromise;
  } catch {
    lazyViewsPromise = null;
    return false;
  }
}
function failViewsChunk(view) {
  const label = view[0].toUpperCase() + view.slice(1);
  setLoadError("view", label + " could not be loaded because its script failed to download. Use Retry " + view + " to try again, or Reload.");
  $("retry-view").textContent = "Retry " + view;
}
// First switch to a lazy view: the panel is an empty shell stub until the
// chunk lands and its loader injects the real panel, so a click on a slow
// network left a blank area with no sign anything was loading (warm-on-
// intent usually hides the gap for hover/focus, never for a quick tap).
// Paint the wait into the panel itself; the loader's ensureLazyPanels
// replaces it (it keys on the missing *-results node), and a failed chunk
// clears it so the error + Retry below is not under a stale Loading….
function paintLazyLoading(view) {
  const label = view[0].toUpperCase() + view.slice(1);
  $("view-" + view).innerHTML = "<p role='status'>Loading " + label.toLowerCase() + "…</p>";
}
function clearLazyLoading(view) {
  const panel = $("view-" + view);
  if (panel.innerHTML.includes("Loading ")) panel.innerHTML = "";
}
async function loadGlobalsWhenReady(options) {
  if (viewsChunkReady()) return loadGlobals(options);
  paintLazyLoading("globals");
  if (await ensureLazyViews()) return loadGlobals(options);
  if (currentView === "globals") clearLazyLoading("globals");
  // Typing, Enter, Clear search and Show more reach this wrapper directly:
  // a failed chunk must say so here too, not silently swallow the keystroke.
  failViewsChunk("globals");
}
async function loadHistoryWhenReady(options) {
  if (viewsChunkReady()) return loadHistory(options);
  paintLazyLoading("history");
  if (await ensureLazyViews()) return loadHistory(options);
  if (currentView === "history") clearLazyLoading("history");
  failViewsChunk("history");
}
async function loadCurrentView(force) {
  if (currentView === "functions") {
    if (force || !viewLoaded.functions) { resetPaging(); return loadFunctions(); }
    return;
  }
  if (!force && viewLoaded[currentView]) return;
  if (!viewsChunkReady()) {
    const view = currentView;
    paintLazyLoading(view);
    if (!(await ensureLazyViews())) {
      if (currentView === view) clearLazyLoading(view);
      failViewsChunk(view);
      return;
    }
    if (currentView !== view) return;
  }
  if (currentView === "sections") return loadSections();
  if (currentView === "globals") {
    if (force) resetGlobalsPaging();
    return loadGlobals();
  }
  if (currentView === "history") {
    if (force) resetHistoryPaging();
    return loadHistory();
  }
}
function setView(name) {
  if (!VIEWS.includes(name)) return;
  // A request for the view being left must not repaint or fail the view the
  // reader just opened. Cached destinations start no request of their own, so
  // cancel the old one here rather than relying on the next loader to abort it.
  if (name !== currentView) {
    viewSeq++;
    if (lz.viewController) lz.viewController.abort();
  }
  currentView = name;
  if (currentView !== "functions") clearTimeout(searchTimer);
  if (currentView !== "globals") clearTimeout(lz.globalsSearchTimer);
  if (currentView !== "history") clearTimeout(lz.historySearchTimer);
  setLoadError("view", "");
  syncViewChrome();
  loadCurrentView(false);
}
function bindControls() {
  // One document holds every view, so Back returns to the previous one:
  // assignment keeps re-binding idempotent.
  // Back rebuilds every control, so the focused one is gone and the browser
  // drops focus to <body> (WCAG 2.4.3).
  globalThis.onpopstate = () => { void start().then(() => restoreFocus(["main"])); };
  $("target").onchange = () => {
    $("status").value = "";
    selectAnyModule();
    pendingStatus = "";
    $("q").value = "";
    $("gq").value = "";
    $("hq").value = "";
    // Every view now shows the old target; each reloads when next shown.
    VIEWS.forEach((name) => {
      viewLoaded[name] = false;
    });
    resetPaging();
    resetGlobalsPaging();
    resetHistoryPaging();
    updateFilterActions();
    clearTimeout(searchTimer);
    clearTimeout(lz.globalsSearchTimer);
    clearTimeout(lz.historySearchTimer);
    void Promise.all([loadSummary(), (async () => {
      if (currentView === "functions") await loadFunctions();
      else await loadCurrentView(true);
    })()]);
  };
  $("status").onchange = onStatusChange;
  $("module").onchange = onModuleChange;
  $("q").oninput = scheduleSearch;
  $("q").onkeydown = (ev) => {
    if (ev.key === "Enter") {
      clearTimeout(searchTimer);
      resetPaging();
      loadFunctions();
    } else if (ev.key === "Escape" && ($("q").value || filtersActive("functions"))) {
      if (ev.preventDefault) ev.preventDefault();
      $("status").value = "";
      selectAnyModule();
      pendingStatus = "";
      $("q").value = "";
      clearTimeout(searchTimer);
      resetPaging();
      syncCardActive();
      updateFilterActions();
      loadFunctions();
      $("q").focus();
    }
  };
  // The gq/hq search bindings ride the lazy chunk (ensureLazyPanels binds
  // and enables them with the loaders they call); bindControls binds only
  // what the shell carries enabled.
  $("clear-filters").onclick = () => {
    if (currentView === "globals") {
      $("gq").value = "";
      clearTimeout(lz.globalsSearchTimer);
      resetGlobalsPaging();
      loadGlobalsWhenReady();
      updateFilterActions();
      restoreFocus(["gq", "main"]);
      return;
    }
    if (currentView === "history") {
      $("hq").value = "";
      clearTimeout(lz.historySearchTimer);
      resetHistoryPaging();
      loadHistoryWhenReady();
      updateFilterActions();
      restoreFocus(["hq", "main"]);
      return;
    }
    $("status").value = "";
    selectAnyModule();
    pendingStatus = "";
    $("q").value = "";
    resetPaging();
    syncCardActive();
    updateFilterActions();
    clearTimeout(searchTimer);
    loadFunctions();
    restoreFocus(["q", "main"]);
  };
  $("reload").onclick = async () => {
    $("reload").disabled = true;
    $("reload").textContent = "Reloading…";
    try {
      await start();
    } finally {
      $("reload").disabled = false;
      $("reload").textContent = "Reload";
    }
    restoreFocus(["target", "main"]);
  };
  $("retry-summary").onclick = async () => {
    const btn = $("retry-summary");
    const label = btn.textContent;
    const busyLabel = label.replace("Retry", "Retrying") + "…";
    btn.disabled = true;
    btn.textContent = busyLabel;
    try {
      const loaded = await loadSummary();
      // Saved Status and Module filters become usable only when the summary
      // restores their options. Reload rows that may have used the empty fallback.
      if (loaded) {
        viewLoaded.functions = false;
        if (currentView === "functions") {
          resetPaging();
          await loadFunctions();
        }
      }
    } finally {
      btn.disabled = false;
      // A landed summary clears the error and syncError hides this button,
      // leaving the in-flight label on a hidden control; restore ours only
      // when it still stands (a failed summary keeps the button visible).
      if (btn.textContent === busyLabel) btn.textContent = label;
    }
    restoreFocus(["retry-summary", "main"]);
  };
  $("retry-functions").onclick = async () => {
    const btn = $("retry-functions");
    const label = btn.textContent;
    const busyLabel = label.replace("Retry", "Retrying") + "…";
    btn.disabled = true;
    // As on Retry view: name the wait on the button itself. A landed load
    // clears the error and syncError hides (never relabels) this button, so
    // restore only when this click's label still stands.
    btn.textContent = busyLabel;
    try {
      await loadFunctions({ append: retryAppend });
    } finally {
      btn.disabled = false;
      if (btn.textContent === busyLabel) btn.textContent = label;
    }
    restoreFocus(["retry-functions", "results", "main"]);
  };
  $("retry-view").onclick = async () => {
    const btn = $("retry-view");
    const label = btn.textContent;
    const busyLabel = label.replace("Retry", "Retrying") + "…";
    btn.disabled = true;
    // A chunk re-download is awaited before any loader paints its busy veil,
    // so the greyed label is the only progress signal in that gap. Once a
    // loader starts it clears the view error and syncError repaints (then
    // hides) this button; a failed chunk repaints "Retry …" itself. Restore
    // only the label this click set, as Show more does.
    btn.textContent = busyLabel;
    try {
      if (currentView === "globals" && retryGlobalsAppend && loadedGlobalsCount > 0) {
        await loadGlobalsWhenReady({ append: true });
      } else if (currentView === "history" && retryHistoryAppend && loadedHistoryCount > 0) {
        await loadHistoryWhenReady({ append: true });
      } else {
        await loadCurrentView(true);
      }
    } finally {
      btn.disabled = false;
      if (btn.textContent === busyLabel) btn.textContent = label;
    }
    restoreFocus(["retry-view", currentView + "-results", "results", "main"]);
  };
  $("show-more").onclick = async () => {
    retryAppend = true;
    const btn = $("show-more");
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Loading more functions…";
    try {
      await loadFunctions({ append: true });
    } finally {
      btn.disabled = false;
      // A landed page repaints the counted label; restore only on failure.
      if (btn.textContent === "Loading more functions…") btn.textContent = label;
    }
    restoreFocus(["show-more", "retry-functions", "results", "main"]);
  };
  // The Globals/History Show more buttons ride the lazy /views.js chunk
  // with their panels (bound there): a Functions-only cold visit never
  // pays for them, and the core binds only what the shell carries.
  $("cards").onclick = (ev) => {
    const btn = ev.target.closest("button[data-status]");
    if (!btn) return;
    const wasFunctions = currentView === "functions";
    if (!wasFunctions) setView("functions");
    const status = btn.getAttribute("data-status");
    // Cards read as unpressed outside Functions, so clicking one there applies
    // that status even when the hidden Functions view already had it selected.
    $("status").value = wasFunctions && $("status").value === status ? "" : status;
    onStatusChange();
  };
  $("views").onclick = (ev) => {
    const btn = ev.target.closest("button[data-view]");
    if (!btn) return;
    setView(btn.getAttribute("data-view"));
  };
  // First-intent warm for the lazy chunk: hovering or focusing a lazy tab,
  // or opening the Status reference, starts its download while the reader
  // is still deciding, so the switch itself does not wait on the network.
  // pointerover (not pointerenter): entering the tablist from the Functions
  // tab never re-fires pointerenter, so a per-tab hover is the intent that
  // must warm. Touch has no hover and focuses only at tap, so pointerdown
  // warms at contact, before the click's import. A Functions-only visit
  // downloads nothing. loadCurrentView and the WhenReady wrappers import
  // on use either way, with a visible Retry when the chunk fails; these
  // handlers only move that fetch earlier.
  const warmOnIntent = (ev) => {
    const btn = ev.target.closest && ev.target.closest("button[data-view]");
    if (btn && btn.getAttribute("data-view") !== "functions") void ensureLazyViews();
  };
  $("views").onpointerover = warmOnIntent;
  $("views").onpointerdown = warmOnIntent;
  $("views").onfocusin = warmOnIntent;
  $("status-reference").ontoggle = (ev) => {
    if (!(ev.newState === "open" || $("status-reference").open)) return;
    // Opening the disclosure is first intent: fetch the chunk through the
    // same gate as a lazy-tab switch, then paint. A failed chunk swaps in
    // the visible failure note rather than leaving the loading row spinning.
    if (globalThis.STATUS_REFERENCE && typeof renderStatusReference === "function") {
      renderStatusReference(statusReferenceByStatus);
    } else {
      void ensureLazyViews().then((ready) => {
        if (ready && typeof renderStatusReference === "function") {
          renderStatusReference(statusReferenceByStatus);
        } else {
          $("status-reference-list").innerHTML =
            "<dt>Status meanings</dt><dd>Failed to load. <button id='empty-r-ref' class='link-button'>Reload dashboard</button> to try again.</dd>";
        }
      });
    }
  };
  $("views").onkeydown = (ev) => {
    const tab = ev.target.closest("button[data-view]");
    if (!tab || !$("views").contains(tab)) return;
    const tabs = Array.from($("views").querySelectorAll("button[data-view]"));
    const current = tabs.indexOf(tab);
    if (current < 0) return;
    // Manual activation (APG tabs): arrows move focus only, Enter/Space
    // activates the focused tab. Automatic activation switched views (and
    // fired a load) on every arrow press, so a keyboard or switch user
    // passing through tabs had no way to inspect them without committing
    // to each one (WCAG 2.1.1, 3.2.1). Native <button> Space/Enter click
    // handling still fires onclick for the focused tab.
    let next;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") next = (current + 1) % tabs.length;
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") next = (current - 1 + tabs.length) % tabs.length;
    else if (ev.key === "Home") next = 0;
    else if (ev.key === "End") next = tabs.length - 1;
    else if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      setView(tab.getAttribute("data-view"));
      return;
    } else return;
    ev.preventDefault();
    // Roving tabindex follows focus, not selection (APG tabs): Tab back into
    // the tablist lands on the tab the reader left, selected or not.
    tabs.forEach((t) => { t.tabIndex = -1; });
    tabs[next].tabIndex = 0;
    tabs[next].focus();
  };
}
async function init() {
  // A reload or Back navigation can arrive while a page append is still in
  // flight.  Invalidate those responses before awaiting the new bootstrap so
  // an old offset cannot append to the freshly rendered first page.
  const seq = ++initSeq;
  functionsSeq++;
  summarySeq++;
  viewSeq++;
  if (functionsController) functionsController.abort();
  if (summaryController) summaryController.abort();
  if (lz.viewController) lz.viewController.abort();
  clearTimeout(searchTimer);
  clearTimeout(lz.globalsSearchTimer);
  clearTimeout(lz.historySearchTimer);
  let boot;
  try {
    boot = await get("/api/bootstrap");
  } catch (error) {
    if (seq !== initSeq) return;
    throw error;
  }
  if (seq !== initSeq) return;
  $("boot-status").hidden = true;
  $("boot-status").textContent = "";
  $("boot-action").hidden = true;
  $("boot-action").innerHTML = "";
  VIEWS.forEach((name) => {
    viewLoaded[name] = false;
  });
  $("reload").hidden = false;
  targets = boot.targets || [];
  if (boot.failures) {
    // Same sibling-action Reload as the other empty states; the status line
    // itself stays plain text (no focusable control inside the live region),
    // and textContent keeps a target or error carrying markup as text.
    // Reveal before writing (WCAG 4.1.3): a status mutated while hidden can
    // be dropped by assistive tech, as in announceEmpty.
    $("boot-status").hidden = false;
    $("boot-status").textContent = Object.entries(boot.failures).map(([target, error]) => target + ": " + error).join("; ")
      + ". Fix the coverage inputs, then";
    $("boot-action").innerHTML = "<button id='empty-r-boot' class='link-button' aria-label='Reload coverage after fixing inputs'>Reload</button>.";
    $("boot-action").hidden = false;
  }
  bindControls();
  $("empty-targets").hidden = !!targets.length;
  if (!targets.length) {
    // The sentence is static shell markup inside a hidden live region, so
    // the reveal alone may not announce it (WCAG 4.1.3): re-assert it now
    // that the wrapper is visible, as announceEmpty does.
    const noTargets = $("no-targets");
    // biome-ignore lint/correctness/noSelfAssign: Reannounce the now-visible status.
    if (noTargets && noTargets.textContent) noTargets.textContent = noTargets.textContent;
    $("controls").hidden = true;
    $("views").hidden = true;
    $("summary").hidden = true;
    // Every view is hidden, but their hints and empty states sit outside the
    // panels: a Reload that lands here must not leave the old target's
    // "Showing N functions" (or an empty state) speaking beside "No readable
    // targets".  filter-actions is hidden with the controls it drives.
    VIEWS.forEach((name) => {
      $("view-" + name).hidden = true;
    });
    // The lazy panels' inners ride /views.js, so they may not exist yet;
    // a missing node is already hidden (it has not been injected).
    ["results-hint", "globals-hint", "history-hint", "sections-hint",
     "empty-fn", "empty-sections", "empty-gq", "empty-hq",
     "filter-actions"].forEach((id) => { const el = $(id); if (el) el.hidden = true; });
    ["show-more-wrap", "globals-show-more-wrap", "history-show-more-wrap"]
      .forEach((id) => { const el = $(id); if (el) el.hidden = true; });
    $("cards").innerHTML = "";
    $("target").innerHTML = "";
    $("target").disabled = true;
    loadErrors.summary = loadErrors.functions = loadErrors.view = "";
    syncError();
    document.title = "Rebrew coverage dashboard";
    $("results-status").textContent = "No targets in the coverage documents";
    return;
  }
  $("controls").hidden = false;
  $("views").hidden = false;
  $("target").innerHTML = targets.map(t =>
    "<option value='" + esc(t) + "'>" + esc(t) + "</option>").join("");
  $("target").disabled = false;
  const saved = new URLSearchParams(location.hash.slice(1));
  const savedTarget = saved.get("target");
  const targetRestored = targets.includes(savedTarget);
  $("target").value = targetRestored ? savedTarget : targets[0];
  // A shared or bookmarked link naming a removed target must not silently
  // open the first target as if it were the one asked for: say so, and that
  // its filters were dropped, where the boot failures and no-targets note
  // already speak. Reuse boot-status (role=status) so the notice is announced
  // once. When the boot also failed to read sibling targets, both notices
  // belong on screen: keep the failure line (with its Reload) and append the
  // stale-link sentence after it instead of replacing it.
  if (savedTarget && !targetRestored) {
    const stale = "Target " + savedTarget + " is no longer in the coverage documents; showing " + targets[0] + " instead, without the saved filters. Pick another target in the Target list below.";
    // boot.failures already filled the line with its own Reload button, so the
    // stale-link sentence appends after it rather than replacing it. Reveal
    // first (WCAG 4.1.3), as the failures write above: boot-status starts
    // hidden on a cold boot, and a write while hidden may not announce.
    $("boot-status").hidden = false;
    if (boot.failures) $("boot-status").textContent += " " + stale;
    else $("boot-status").textContent = stale;
  }
  // The hash is the whole navigation state, so a hash without a view names the
  // first one: Back to an entry written before the reader switched views
  // returns to Functions rather than keeping the view they left.
  currentView = VIEWS.includes(saved.get("view")) ? saved.get("view") : "functions";
  // Filters belong to the named target. A stale link must not silently apply
  // them to the first target in the list.
  pendingStatus = targetRestored ? saved.get("status") || "" : "";
  pendingModule = targetRestored ? saved.get("module") || "" : "";
  pendingModuleBlank = targetRestored && saved.has("module") && !saved.get("module");
  $("q").value = targetRestored ? saved.get("q") || "" : "";
  $("gq").value = targetRestored ? saved.get("gq") || "" : "";
  $("hq").value = targetRestored ? saved.get("hq") || "" : "";
  // The hash is authoritative. Drop values left by the entry being navigated
  // away from before the summary restores the saved options.
  $("status").value = "";
  $("module").value = "";
  // The bootstrap payload covers the first target with no filters.
  const bootFits = $("target").value === targets[0];
  syncViewChrome();
  // A hash that names a lazy view is first intent for its chunk: start the
  // import now so it overlaps the summary/functions fetches below instead
  // of waiting for loadCurrentView() after them. Functions-only visits
  // start nothing, and a failed import still surfaces through
  // loadCurrentView()'s Retry error.
  if (currentView !== "functions") ensureLazyViews();
  let summaryLoad = null;
  let viewLoad = null;
  if (boot.summary && bootFits) {
    setLoadError("summary", "");
    renderSummary(boot.summary);
  } else {
    summaryLoad = loadSummary();
    // Restored Status/Module values become options only once the summary
    // renders; without them, functions and the view load alongside it.
    // A restored lazy view is already named above, so its load starts
    // here too: the import is in flight, and its data fetch need not wait
    // for the summary that only gates the Functions filters.
    if (pendingStatus || pendingModule || pendingModuleBlank) {
      if (currentView !== "functions") viewLoad = loadCurrentView(false);
      await summaryLoad;
    }
  }
  if (seq !== initSeq) return;
  // The restored state is where this session already is, so the first write
  // replaces the entry the reader arrived on rather than stacking a copy of it.
  lastNav = $("target").value + "|" + currentView;
  hashReady = true;
  updateFilterActions();
  const moduleState = moduleFilterState();
  const unfiltered = !$("status").value && !moduleState.blank && !moduleState.value && !$("q").value.trim();
  let functionsLoad;
  if (boot.functions && bootFits && unfiltered) {
    setLoadError("functions", "");
    $("results").hidden = false;
    // Same promise slot as loadFunctions(): chunked append must finish (or
    // abort on stale) before init settles, and a reject must not float.
    functionsLoad = renderFunctions(boot.functions, { stale: () => seq !== initSeq });
  } else {
    functionsLoad = loadFunctions();
  }
  viewLoad ??= currentView === "functions" ? null : loadCurrentView(false);
  await Promise.all([summaryLoad, functionsLoad, viewLoad]);
  // No idle warm: /views.js (4107 B zstd) is fetched on first intent only
  // (lazy-tab hover/focus, opening the Status reference, switching to a
  // lazy view, or a hash that names one: init() starts its import above,
  // overlapping the summary fetch). A Functions-only cold visit pays only
  // the entry flight plus bootstrap.
}
function start() {
  return init().catch(error => {
    $("boot-status").hidden = true;
    $("boot-action").hidden = true;
    $("reload").hidden = true;
    $("retry-summary").textContent = "Reload dashboard";
    setLoadError("summary", "Dashboard failed to load" + reason(error)
      + ". Use Reload dashboard to try again.");
    $("retry-summary").onclick = async () => {
      setLoadError("summary", "");
      // Name the wait on the button itself, as the shared Reload handler
      // does ("Reloading…"), and disable both recovery buttons: a merely
      // disabled-looking or still-enabled button invites a second click
      // while a slow boot is already running.
      $("retry-summary").textContent = "Reloading…";
      $("retry-summary").disabled = true;
      $("reload").disabled = true;
      $("boot-status").hidden = false;
      $("boot-status").textContent = "Loading coverage…";
      try {
        await start();
      } finally {
        $("retry-summary").disabled = false;
        $("reload").disabled = false;
        // A landed boot repaints through bindControls/init; a failed one
        // relabels this button "Reload dashboard" again in the catch above.
        // Restore the plain label only when neither repainted it.
        if ($("retry-summary").textContent === "Reloading…") {
          $("retry-summary").textContent = "Retry summary";
        }
      }
      restoreFocus(["target", "main"]);
    };
    // syncError reveals the shared Reload button for every load failure, but a
    // failed bootstrap runs before bindControls(). Give it the same recovery
    // action so the visible button is not inert on the first failure.
    $("reload").onclick = $("retry-summary").onclick;
    // Two buttons run the same recovery, but only one is visible: syncError
    // keeps the shared Reload hidden while retry-summary carries the
    // "Reload dashboard" label above, in every boot-failure case. Focusing
    // the hidden shared Reload would strand the reader on <body> with the
    // alert beside it and no visible control.
    if (!$("retry-summary").hidden) $("retry-summary").focus();
    else $("reload").focus();
  });
}
document.addEventListener?.("click", (ev) => {
  const b = ev.target.closest && ev.target.closest("button[id^='empty-r-']");
  if (b) $("reload").click();
});
// Set before start() so the boot guard sees a client that ran; synchronous, so
// the guard's DOMContentLoaded check (which a deferred client always precedes)
// sees a client that got this far.
globalThis.__rebrewBooted = true;
start();
