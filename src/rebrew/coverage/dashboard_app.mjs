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
// A target with one module gets no Module filter and no Module column.
let moduleCount = 0;
// Hash writes start once init has restored state, so a reload keeps it.
let hashReady = false;
let lastNav = "";
const VIEWS = ["functions", "sections", "globals", "history"];
// From status_style.py.
const CELL_SHAPES = __CELL_SHAPES__;
// Heading and count line of each view: a visited view keeps its own.
const heads = {};
const hints = {};
let summaryShown = false;
// Show-more used to request 500, then 250, then 100, then 50 rows; at 390 px
// with 4× CPU throttling the larger steps still recorded a long task on every
// sample (docs/PERFORMANCE.md). 25 matches one cold APPEND_CHUNK so each click
// inserts a single slice while the table is still small, halves JSON and nodes
// versus 50, and keeps every loaded row reachable; the first filtered page
// stays at PAGE_LIMIT (100) so a status/module/search change still fills the
// scrollport in one round trip.
const loadErrors = { summary: "", functions: "", view: "" };
const busy = {};
// Chunk-shared state: bare names in /views.js resolve on the global object.
// The lazy views chunk owns lz.globalsSearchTimer/historySearchTimer/viewController
// (it is their only reassigner); the core reads them through this holder.
// PAGE_* keep their const names (shared with the chunk); object-literal keys
// would trip useNamingConvention, so they are assigned as properties next.
const PAGE_LIMIT = 100;
const PAGE_STEP = 25;
/** Rows of a view's next Show-more click: the whole rest when it is less than two steps. */
const moreStep = {};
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
globalThis.moreStep = moreStep;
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
  const turn = {};
  busy[id] = turn;
  element.setAttribute("aria-busy", "true");
  try {
    return await operation();
  } finally {
    // A later load of the same region is still running and clears the mark itself.
    if (busy[id] === turn) element.setAttribute("aria-busy", "false");
  }
}
// One table, not one per matched character: esc() runs per cell per row.
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const ESCAPE_RE = /[&<>"']/g;
function esc(s) {
  return String(s).replace(ESCAPE_RE, (c) => ESCAPES[c]);
}
/** *value* with thousands separators; anything but a number stays as it is. */
function num(value) {
  return typeof value === "number" ? value.toLocaleString("en-US") : esc(value ?? "");
}
/**
 * Run *operation* with the button disabled and its label naming the wait. A landed load
 * relabels the button itself, so the old label returns only where the busy one still stands.
 */
async function busyButton(id, operation, focusIds, wait) {
  const btn = $(id);
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = wait;
  try {
    await operation();
  } finally {
    btn.disabled = false;
    if (btn.textContent === wait) btn.textContent = label;
  }
  restoreFocus(focusIds);
}
function viewTitle(view) {
  return view[0].toUpperCase() + view.slice(1);
}
function clearSearchTimers() {
  clearTimeout(searchTimer);
  clearTimeout(lz.globalsSearchTimer);
  clearTimeout(lz.historySearchTimer);
}
/** Drop the Functions filters and the page they led to; the caller loads. */
function clearFunctionFilters() {
  $("status").value = "";
  selectAnyModule();
  pendingStatus = "";
  $("q").value = "";
  clearTimeout(searchTimer);
  resetPaging();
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
    // Clear filters stands in the filter row above.
    el.textContent = "No functions match these filters.";
    action.innerHTML = "";
  } else {
    el.innerHTML = "No functions recorded for this target yet. Register sources with <code>rebrew source register</code>, run <code>rebrew verify</code>, then";
    action.innerHTML = "<button id='empty-r-fn' class='link-button' aria-label='Reload and show functions for this target'>Reload</button>.";
  }
}
/** The error of what is on screen, with its Retry; the summary's comes first. */
function syncError() {
  const message = loadErrors.summary || loadErrors[currentView === "functions" ? "functions" : "view"];
  const box = $("error");
  const text = $("dashboard-error");
  box.hidden = !message;
  // role=alert announces every textContent write, and this runs on every view
  // switch, so an unchanged message must not be rewritten (WCAG 4.1.3).
  if (message === text.textContent) return;
  text.textContent = message;
  // The box stands above the tables, which can be off screen.
  if (message) box.scrollIntoView?.({ block: "nearest", behavior: "auto" });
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
  $("clear-filters").disabled = !filtersActive();
  $("clear-filters").textContent = currentView === "functions" ? "Clear filters" : "Clear search";
  const t = $("target").value;
  if (t) {
    $("name").textContent = t;
    $("sub").textContent = "Rebrew coverage";
    document.title = t + " - " + viewTitle(currentView) + " - Rebrew coverage";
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
  for (const key of ["q", "gq", "hq"]) if ($(key).value.trim()) params.set(key, $(key).value.trim());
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
  paintHead();
  syncError();
}
/** The heading, its note and the count line of the current view; the map goes with Functions. */
function paintHead() {
  const isFunctions = currentView === "functions";
  // Sections has no filter, and an empty list nothing to filter: the row is then there for the target alone.
  const bare = !filtersActive() && (currentView === "sections" || heads[currentView] === "");
  $("controls").hidden = bare && targets.length < 2;
  $("filter-status").hidden = $("filter-q").hidden = bare || !isFunctions;
  $("filter-module").hidden = bare || !isFunctions || moduleCount < 2;
  $("filter-gq").hidden = bare || currentView !== "globals";
  $("filter-hq").hidden = bare || currentView !== "history";
  $("heading").hidden = false;
  $("heading").textContent = heads[currentView] || viewTitle(currentView);
  $("summary").hidden = !(isFunctions && summaryShown);
  let note = "";
  if (isFunctions && heads.functions) note = "1 cell per function, by status";
  else if (currentView === "sections" && heads.sections) note = "1 cell per function, global or block of other bytes";
  $("note").textContent = note;
  $("results-hint").textContent = hints[currentView] || "";
  $("results-hint").hidden = !hints[currentView];
}
function setHint(view, text) {
  hints[view] = text;
  paintHead();
}
/** Without rows on screen the heading and the hint count nothing. */
function dropCounts(view) {
  heads[view] = null;
  setHint(view, "");
}
function syncCardActive() {
  const current = $("status").value;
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
  // The server lists the statuses in canonical order.
  const names = Object.keys(byStatus);
  select.innerHTML = "<option value=''>Any</option>"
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
  let html = "<option value=''>Any</option>";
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
  const { view, count, total, noun, nounOne, moreWrapId, moreBtnId, filtered } = opts;
  const more = moreWrapId ? $(moreWrapId) : null;  // null: sections is unpaged
  const phrase = num(total) + " " + (total === 1 ? nounOne : noun);
  const partial = count < total;
  const capped = partial && count >= PAGE_MAX;
  // The summary counts the functions of the target; the other lists count their own rows.
  if (view !== "functions") heads[view] = total ? phrase : "";
  let hint = "";
  if (partial) hint = num(count) + " of " + phrase + (capped ? ". The list ends here: narrow the filters to see the others." : "");
  else if (total && filtered && view === "functions") hint = phrase;
  setHint(view, hint);
  // "No functions match" is a claim about the filters, not the target.
  $("results-status").textContent = total ? hint || phrase : "No " + noun + (filtered ? " match" : " yet");
  if (!more) return;
  more.hidden = !partial || capped;
  if (partial) {
    // The label counts this click; the running total is in the hint.
    const rest = Math.min(total, PAGE_MAX) - count;
    const step = rest < 2 * PAGE_STEP ? rest : PAGE_STEP;
    moreStep[view] = step;
    $(moreBtnId).textContent = "Show " + step + " more " + (step === 1 ? nounOne : noun);
  }
}
// Drop rows, hint, and Show more before a fresh load: the busy veil is
// translucent, so stale rows would read as the new page's data.
function resetList(tableId, view, moreWrapId) {
  $(tableId).querySelector("tbody").innerHTML = "";
  setHint(view, "");
  if (moreWrapId) $(moreWrapId).hidden = true;
}
function resetPaging() {
  loadedCount = 0;
  retryAppend = false;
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
  return "<tr>" + nameCell(r[1]) + "<td class=va>" + esc(r[0] ?? "") + "</td><td class='num size'>" + num(r[3])
    + "</td>" + statusCell(r[4] || "") + "<td class=mono>" + breakable(r[2] || "") + "</td><td class=file>"
    + breakable(r[6] || "") + "</td><td class='module'>" + esc(r[5] || "") + "</td></tr>";
};
/** A name past 44 characters may break on a wide screen too. */
function nameCell(name) {
  const text = String(name || "");
  return "<td class='name" + (text.length > 44 ? " long" : "") + "'>" + breakable(text) + "</td>";
}
/** Escaped *text* that may break between the words of a name. */
function breakable(text) {
  return esc(text).replace(/(?<=.)[_$/\\:](?=\w)|@(?=[^\W\d])|[a-z0-9](?=[A-Z]\w)/g, "$&<wbr>");
}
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
    view: "functions",
    noun: "functions",
    nounOne: "function",
    moreWrapId: "show-more-wrap",
    moreBtnId: "show-more",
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
    limit: String(grow ? moreStep.functions : PAGE_LIMIT),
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
      resetList("rows", "functions", "show-more-wrap");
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
      setHint("functions", "");
    }
    setLoadError("functions", "Could not load the " + (loadedCount ? "next page" : "functions") + reason(error) + ".");
  }
}
// Columns of the map, largest cell first, as in report.py: the next number is tried
// when the map would stand taller than 140px at *width*. A cell has a shape from 8px.
const MAP_WIDE = [48, 64, 88, 116, 174, 232];
const MAP_NARROW = [16, 22, 32, 44, 60, 90, 120];
/** One drawing of the map: a dashed line per row of one status, a dash per function. */
function mapSvg(runs, total, kind, width, grids) {
  const columns = grids.find((c) => Math.ceil(total / c) * width <= 140 * c) || grids[grids.length - 1];
  const shaped = width / columns >= 8;
  const gap = shaped ? .125 : .25;
  const side = 1 - gap;
  let at = 0;
  const parts = runs.map(([status, count]) => {
    const lines = [];
    for (const end = at + count; at < end; ) {
      const x = at % columns;
      const cells = Math.min(columns - x, end - at);
      lines.push([x, (at - x) / columns + side / 2, cells]);
      at += cells;
    }
    const draw = (mark, inset, height) => "<path class='" + mark + "' stroke-width='" + height + "' stroke-dasharray='"
      + (side - 2 * inset) + " " + (gap + 2 * inset) + "' d='"
      + lines.map(([x, y, cells]) => "M" + (x + inset) + " " + y + "h" + (cells - gap - 2 * inset)).join("") + "'/>";
    const shape = shaped && CELL_SHAPES[status];
    // The gap between two bars runs through the cells, or their sides leave a hairline.
    const inner = shape === "bars" ? [-gap / 2, side / 4] : [side / 4, side / 2];
    if (shape === "dot") return draw(statusMark(status), ...inner);
    return draw(statusMark(status), 0, side) + (shape ? draw("hole", ...inner) : "");
  });
  return "<svg class=" + kind + " viewBox='0 0 " + (columns - gap) + " " + (Math.ceil(total / columns) - gap)
    + "' aria-hidden=true>" + parts.join("") + "</svg>";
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
  const modules = s.function_stats.by_module_counts || {};
  setModuleOptions(modules);
  moduleCount = Object.keys(modules).length;
  $("rows").setAttribute("data-modules", moduleCount < 2 ? 1 : 2);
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
  const share = (v, part) => {
    const n = Number.isFinite(v) ? Math.min(100, Math.max(0, v)) : 0;
    const tenths = Math.floor(n * 10 + 1e-10);
    return (part && !tenths ? "<0.1" : (tenths / 10).toFixed(1)) + "%";
  };
  const { total, matched_bytes: matchedBytes, covered_bytes: coveredBytes, total_bytes: textBytes } = s.function_stats;
  $("cards").innerHTML = Object.keys(byStatus).map((k) => {
    const pressed = $("status").value === k;
    return "<button class='" + [statusMark(k), CELL_SHAPES[k], pressed ? "active" : ""].join(" ").trim() + "' data-status='" + esc(k) + "' aria-pressed='" + pressed
      + "'><u>" + esc(k) + "</u> <b>" + num(byStatus[k]) + "</b></button>";
  }).join("");
  const matched = (byStatus.EXACT || 0) + (byStatus.RELOC || 0);
  const bytes = (part, v) => (textBytes ? num(part) + " of " + num(textBytes) + " bytes (" + share(v, part) + ")" : share(v, 0));
  const shares = [["Matched code", bytes(matchedBytes, s.coverage_pct)], ["Identified code", bytes(coveredBytes, s.identified_pct)]];
  if (total) shares.unshift(["Matched", num(matched) + " of " + num(total) + " (" + share(matched * 100 / total, matched) + ")"]);
  $("shares").innerHTML = shares.map(([k, v]) => "<span>" + k + " <b>" + esc(v) + "</b></span>").join("");
  const runs = Object.entries(byStatus);
  $("map").innerHTML = total ? mapSvg(runs, total, "wide", 1392, MAP_WIDE) + mapSvg(runs, total, "narrow", 358, MAP_NARROW) : "";
  heads.functions = total ? num(total) + (total === 1 ? " function" : " functions") : "";
  summaryShown = true;
  syncViewChrome();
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
  $("map").innerHTML = $("shares").innerHTML = "";
  summaryShown = true;
  dropCounts("functions");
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
    summaryShown = false;
    paintHead();
    $("status").disabled = false;  // loadSummary disabled them
    $("module").disabled = false;
    setLoadError("summary", "Could not load the coverage summary" + reason(error) + ".");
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
// The Sections, Globals and History loaders ride a second content-hashed
// chunk (/views.js) fetched on first use, so the Functions first paint does
// not pay their bytes in the initial congestion window. A failed chunk is a
// visible error with a Retry (loadCurrentView re-imports), never a silent
// missing view; loaded once, the immutable URL serves every later visit.
let lazyViewsPromise = null;
function viewsChunkReady() {
  return typeof loadSections === "function";
}
async function ensureLazyViews() {
  if (viewsChunkReady()) return true;
  lazyViewsPromise ??= import("__VIEWS_JS_URL__").then(() => viewsChunkReady());
  try {
    return await lazyViewsPromise;
  } catch {
    lazyViewsPromise = null;
    return false;
  }
}
/** Load *view* through its chunk; a failed download says so in the view and offers Retry. */
async function loadLazyView(view, options) {
  if (!viewsChunkReady()) {
    // The panel is an empty stub until the chunk paints it, so the wait goes into it.
    const panel = $("view-" + view);
    panel.innerHTML = "<p role='status'>Loading " + view + "…</p>";
    if (!(await ensureLazyViews())) {
      panel.innerHTML = "";
      setLoadError("view", "Could not load the " + view + " (the script did not download).");
      return;
    }
    // Not the view on screen any more: it loads when the reader returns to it.
    if (currentView !== view) return;
  }
  return globalThis["load" + viewTitle(view)](options);
}
// Typing, Enter, Clear search and Show more reach these directly.
function loadGlobalsWhenReady(options) {
  return loadLazyView("globals", options);
}
function loadHistoryWhenReady(options) {
  return loadLazyView("history", options);
}
function loadCurrentView(force) {
  if (!force && viewLoaded[currentView]) return null;
  if (currentView !== "functions") return loadLazyView(currentView);
  resetPaging();
  return loadFunctions();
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
  clearSearchTimers();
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
    clearFunctionFilters();
    $("gq").value = "";
    $("hq").value = "";
    // Every view now shows the old target; each reloads when next shown.
    VIEWS.forEach((name) => {
      viewLoaded[name] = false;
      heads[name] = null;
    });
    updateFilterActions();
    clearSearchTimers();
    void loadSummary();
    void loadCurrentView(true);
  };
  $("status").onchange = onStatusChange;
  $("module").onchange = onStatusChange;
  $("q").oninput = scheduleSearch;
  $("q").onkeydown = (ev) => {
    if (ev.key === "Enter") {
      clearTimeout(searchTimer);
      resetPaging();
      loadFunctions();
    } else if (ev.key === "Escape" && ($("q").value || filtersActive("functions"))) {
      if (ev.preventDefault) ev.preventDefault();
      $("clear-filters").onclick();
    }
  };
  // The gq/hq search bindings ride the lazy chunk (ensureLazyPanels binds
  // and enables them with the loaders they call); bindControls binds only
  // what the shell carries enabled.
  $("clear-filters").onclick = () => {
    const lazy = { globals: ["gq", loadGlobalsWhenReady], history: ["hq", loadHistoryWhenReady] }[currentView];
    if (lazy) {
      const [box, load] = lazy;
      $(box).value = "";
      clearSearchTimers();
      load();
      updateFilterActions();
      $(box).focus();
      return;
    }
    clearFunctionFilters();
    syncCardActive();
    updateFilterActions();
    loadFunctions();
    // The button has just hidden itself, and the browser drops its focus only later.
    $("q").focus();
  };
  $("reload").onclick = () => busyButton("reload", start, ["target", "main"], "Reloading…");
  $("retry").onclick = () => busyButton("retry", async () => {
    if (loadErrors.summary) {
      // Saved Status and Module filters become usable only when the summary
      // restores their options. Reload rows that may have used the empty fallback.
      if (!(await loadSummary())) return null;
      viewLoaded.functions = false;
      return currentView === "functions" ? loadCurrentView(true) : null;
    }
    if (currentView === "functions") return loadFunctions({ append: retryAppend });
    if (currentView === "globals" && retryGlobalsAppend && loadedGlobalsCount > 0) return loadGlobalsWhenReady({ append: true });
    if (currentView === "history" && retryHistoryAppend && loadedHistoryCount > 0) return loadHistoryWhenReady({ append: true });
    return loadCurrentView(true);
  }, ["retry", "show-more" + (currentView === "functions" ? "" : "-" + currentView),
    currentView === "functions" ? "results" : currentView + "-results", "main"], "Retrying…");
  $("show-more").onclick = () => {
    retryAppend = true;
    return busyButton("show-more", () => loadFunctions({ append: true }),
      // A failed page says so above the table: focus goes there, beside the message.
      ["retry", "show-more", "results", "main"], "Loading more functions…");
  };
  // The Globals/History Show more buttons ride the lazy /views.js chunk
  // with their panels (bound there): a Functions-only cold visit never
  // pays for them, and the core binds only what the shell carries.
  $("cards").onclick = (ev) => {
    const btn = ev.target.closest("button[data-status]");
    if (!btn) return;
    const status = btn.getAttribute("data-status");
    $("status").value = $("status").value === status ? "" : status;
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
    // Opening the disclosure is first intent: the chunk paints the meanings when it
    // lands. A failed one swaps in the visible note rather than leaving the loading row.
    void ensureLazyViews().then((ready) => {
      if (!ready) $("status-reference-list").innerHTML =
        "<dt>Status meanings</dt><dd>Could not load them. <button id='empty-r-ref' class='link-button'>Reload</button></dd>";
    });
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
    if (ev.key === "ArrowRight") next = (current + 1) % tabs.length;
    else if (ev.key === "ArrowLeft") next = (current - 1 + tabs.length) % tabs.length;
    else if (ev.key === "Home") next = 0;
    else if (ev.key === "End") next = tabs.length - 1;
    else return;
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
  for (const controller of [functionsController, summaryController, lz.viewController]) controller?.abort();
  clearSearchTimers();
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
  // syncViewChrome shows the current one again; without a target none is left.
  VIEWS.forEach((name) => {
    viewLoaded[name] = false;
    $("view-" + name).hidden = true;
    heads[name] = null;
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
    summaryShown = false;
    $("summary").hidden = $("heading").hidden = true;
    $("note").textContent = "";
    $("name").textContent = "Rebrew coverage";
    $("sub").textContent = "";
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
  $("filter-target").hidden = targets.length < 2;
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
    const stale = "Target " + savedTarget + " is no longer in the coverage documents; showing " + targets[0] + " instead, without the saved filters.";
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
  const restored = (key) => (targetRestored && saved.get(key)) || "";
  pendingStatus = restored("status");
  pendingModule = restored("module");
  pendingModuleBlank = targetRestored && saved.has("module") && !saved.get("module");
  for (const key of ["q", "gq", "hq"]) $(key).value = restored(key);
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
    setLoadError("summary", "Could not load the dashboard" + reason(error) + ".");
    // This runs before bindControls() on the first failure. Reload in the title band stays
    // hidden: Retry stands in the message and does the same.
    $("retry").onclick = () => {
      setLoadError("summary", "");
      $("boot-status").hidden = false;
      $("boot-status").textContent = "Loading coverage…";
      return busyButton("retry", start, ["target", "main"], "Retrying…");
    };
    $("retry").focus();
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
