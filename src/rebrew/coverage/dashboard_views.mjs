// Dashboard lazy chunk (/views.js), imported on first intent. Its loaders
// assign themselves onto globalThis for the classic core script
// (dashboard_app.mjs) to call. Edit here: Biome lints this file (see
// biome.json overrides for the cross-chunk globals), and
// dashboard_assets.py loads it verbatim with placeholders replaced, then
// squeezes comments for the wire copy.
// The status meanings and their painters ride this chunk: the closed Status
// reference is never first paint, so their bytes stay out of the cold entry
// flight. The core records the last summary's statuses on
// globalThis.statusReferenceByStatus and shows the loading row; this chunk
// paints the real rows on arrival. loadStatusReference stays on globalThis
// for the core toggle's failed-chunk fallback shape (see the Object.assign
// at the foot of this file).
globalThis.STATUS_REFERENCE = __STATUS_REFERENCE__;
function renderStatusReference(byStatus) {
  statusReferenceByStatus = byStatus;
  const reference = globalThis.STATUS_REFERENCE;
  if (!reference) {
    // Defensive: the core paints this loading row before the chunk lands.
    // A caller reaching here without the meanings keeps the disclosure
    // visible instead of flashing it away.
    $("status-reference-list").innerHTML = "<dt>Status meanings</dt><dd>Loading…</dd>";
    $("status-reference").hidden = false;
    return;
  }
  const rows = reference.filter(([status]) =>
    Object.hasOwn(byStatus, status));
  $("status-reference-list").innerHTML = rows.map(([status, meaning]) =>
    "<dt class='" + statusMark(status) + "'>" + esc(status) + "</dt><dd>" + esc(meaning) + "</dd>").join("");
  $("status-reference").hidden = rows.length === 0;
}
function loadStatusReference() {
  if (!statusReferenceByStatus || globalThis.STATUS_REFERENCE) return;
  renderStatusReference(statusReferenceByStatus);
}
// Paint on arrival: the core shows a Loading… row from the last summary
// until this chunk lands, and the usual arrival is a tab switch or warm
// import, not the disclosure toggle (which repaints when it opens). Without
// this, an already-open reference keeps its Loading… row forever. The
// statuses live on globalThis (see the core's Object.assign): this chunk
// can evaluate before the core's ``let`` binding exists.
if (globalThis.statusReferenceByStatus) {
  renderStatusReference(globalThis.statusReferenceByStatus);
}
// The legend's open-contents rules ride this chunk with the meanings they
// style: the shell keeps only the closed disclosure's chrome above the
// fold. Importing this chunk is the intent that opens the disclosure or a
// lazy view, so inject once here, before the core paints the rows.
if (document.createElement && document.head && !document.getElementById("legend-style")) {
  const legendStyle = document.createElement("style");
  legendStyle.id = "legend-style";
  legendStyle.textContent = ".legend dl{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1.25rem;margin:.75rem 0 .25rem}"
    + ".legend dt{font-family:__MONO_STACK__;font-weight:600}"
    + ".legend dd{margin:0}"
    + "@media (max-width:40rem){.legend dl{grid-template-columns:1fr;gap:.15rem .5rem}.legend dd{margin-bottom:.35rem}}";
  document.head.appendChild(legendStyle);
}
// The three lazy views' table skeletons ride this chunk with their loaders:
// the shell carries only the hidden panel shells, hints and empty states,
// so a Functions-only cold visit downloads none of this markup (the table
// heads alone were 1048 raw bytes). ensureLazyTable runs at loader entry,
// and the ids the core toggles in the no-targets path all stay in the shell.
const LAZY_TABLES = {
  "sections-results": "<table id='sections-rows'><caption class='visually-hidden'>Per-section cell stats</caption><thead><tr><th scope='col'>Section</th><th scope='col'>Size</th><th scope='col'>Cells</th><th scope='col'>Exact</th><th scope='col'>Reloc</th><th scope='col'>Near</th><th scope='col'>Stub</th><th scope='col'>Proven</th><th scope='col'>Size mismatch</th><th scope='col'>Thunk</th><th scope='col'>Data</th><th scope='col'>Padding</th><th scope='col'>Unclassified</th><th scope='col'>Other</th></tr></thead><tbody></tbody></table>",
  "globals-results": "<table id='globals-rows'><caption class='visually-hidden'>Global data symbols</caption><thead><tr><th scope='col'>VA</th><th scope='col'>Name</th><th scope='col'>Decl</th><th scope='col'>Size</th><th scope='col'>Module</th></tr></thead><tbody></tbody></table>",
  "history-results": "<table id='history-rows'><caption class='visually-hidden'>Recent status changes</caption><thead><tr><th scope='col'>VA</th><th scope='col'>Name</th><th scope='col'>Old status</th><th scope='col'>New status</th><th scope='col'>When</th></tr></thead><tbody></tbody></table>",
};
// The Globals/History debounced searches ride this chunk with their
// loaders: ensureLazyPanels binds (and enables) their inputs, so the core
// shell spends no cold-flight bytes on handlers for controls that stay
// hidden until a lazy view opens. The load*WhenReady wrappers in the core
// still surface a chunk-download failure when Clear filters or Retry
// reaches them before the chunk lands.
function scheduleHistorySearch() {
  viewLoaded.history = false;
  if (lz.viewController) lz.viewController.abort();
  clearTimeout(lz.historySearchTimer);
  updateFilterActions();
  lz.historySearchTimer = setTimeout(() => {
    resetHistoryPaging();
    loadHistoryWhenReady();
  }, 200);
}
function scheduleGlobalsSearch() {
  viewLoaded.globals = false;
  if (lz.viewController) lz.viewController.abort();
  clearTimeout(lz.globalsSearchTimer);
  updateFilterActions();
  lz.globalsSearchTimer = setTimeout(() => {
    resetGlobalsPaging();
    loadGlobalsWhenReady();
  }, 200);
}
function bindLazySearches() {
  const gqInput = $("gq");
  gqInput.oninput = scheduleGlobalsSearch;
  gqInput.onkeydown = (ev) => {
    if (ev.key === "Enter") {
      clearTimeout(lz.globalsSearchTimer);
      resetGlobalsPaging();
      loadGlobalsWhenReady();
    } else if (ev.key === "Escape" && gqInput.value) {
      if (ev.preventDefault) ev.preventDefault();
      gqInput.value = "";
      clearTimeout(lz.globalsSearchTimer);
      resetGlobalsPaging();
      loadGlobalsWhenReady();
      gqInput.focus();
      updateFilterActions();
    }
  };
  gqInput.disabled = false;
  const hqInput = $("hq");
  hqInput.oninput = scheduleHistorySearch;
  hqInput.onkeydown = (ev) => {
    if (ev.key === "Enter") {
      clearTimeout(lz.historySearchTimer);
      resetHistoryPaging();
      loadHistoryWhenReady();
    } else if (ev.key === "Escape" && hqInput.value) {
      if (ev.preventDefault) ev.preventDefault();
      hqInput.value = "";
      clearTimeout(lz.historySearchTimer);
      resetHistoryPaging();
      loadHistoryWhenReady();
      hqInput.focus();
      updateFilterActions();
    }
  };
  hqInput.disabled = false;
}
// Called at loader/render entry, not at module top level: $ is the core
// script's const, initialized before any loader runs (and after this chunk
// in the concatenated test harness). Idempotent: a host that already holds
// a table (a second import, or the harness stub) is left alone.
function ensureLazyTable(hostId) {
  const host = $(hostId);
  if (host && !host.querySelector("table")) host.innerHTML = LAZY_TABLES[hostId];
}
// The lazy panels' shells (heading, hint, empty state, results region,
// Show more) ride this chunk with their tables: the shell carries only
// the empty hidden view-* stubs syncViewChrome toggles, so a
// Functions-only cold visit downloads none of this markup (194 B zstd).
// ensureLazyPanels runs at loader entry, with the table injection, and
// binds the Show more buttons and the Globals/History search inputs the
// core no longer binds. Idempotent: a
// panel already injected (a second import, or the harness stub) is left
// alone, but its Show more binding is (re)made, since onclick assignment
// is idempotent too.
const LAZY_PANELS = {
  "view-sections": "<h2 class='visually-hidden'>Sections</h2><p id='sections-hint' hidden></p><div id='empty-sections' hidden><p id='sections-empty' role='status'>No section stats for this target yet. Section stats come from a coverage export; run <code>rebrew coverage export --output snapshots/</code> (or <code>rebrew coverage report</code> for the static site), then <button id='empty-r-sections' class='link-button' aria-label='Reload and show section stats'>Reload</button>.</p></div><div id='sections-results' class='table-scroll' tabindex='0' role='region' aria-label='Section results' hidden></div>",
  "view-globals": "<h2 class='visually-hidden'>Globals</h2><p id='globals-hint' hidden></p><div id='empty-gq' hidden><span id='globals-empty' role='status'></span> <span id='empty-gq-action'></span></div><div id='globals-results' class='table-scroll' tabindex='0' role='region' aria-label='Global results' hidden></div><div id='globals-show-more-wrap' hidden><button class='btn' id='show-more-globals'>Show more globals</button></div>",
  "view-history": "<h2 class='visually-hidden'>Status history</h2><p id='history-hint' hidden></p><div id='empty-hq' hidden><span id='history-empty' role='status'>No status changes recorded for this target yet. Run rebrew test or rebrew verify to record history, then</span> <span id='empty-hq-action'></span></div><div id='history-results' class='table-scroll' tabindex='0' role='region' aria-label='History results' hidden></div><div id='history-show-more-wrap' hidden><button class='btn' id='show-more-history'>Show more history</button></div>",
};
function ensureLazyPanels() {
  // The lazy panels' hint/empty/show-more rules ride this chunk with the
  // panels they style: the shell keeps only its own ids, so a
  // Functions-only cold visit pays none of these selectors. Injected
  // once, before the panels are painted, under style-src 'unsafe-inline'.
  if (!document.getElementById("lazy-panels-style") && document.createElement) {
    const style = document.createElement("style");
    style.id = "lazy-panels-style";
    style.textContent = "#empty-sections,#empty-gq,#empty-hq{color:__FAINT_COLOR__;margin:1rem 0}"
      + "#globals-hint,#history-hint,#sections-hint{color:__FAINT_COLOR__;font-size:__SIZE_NOTE__;margin:.25rem 0 .5rem}"
      + "#globals-show-more-wrap,#history-show-more-wrap{margin:.35rem 0 .75rem}";
    document.head.appendChild(style);
  }
  for (const id of ["view-sections", "view-globals", "view-history"]) {
    const host = $(id);
    if (host && !host.querySelector("#" + id.slice(5) + "-results")) host.innerHTML = LAZY_PANELS[id];
  }
  bindLazySearches();
  const globalsBtn = $("show-more-globals");
  if (globalsBtn) globalsBtn.onclick = async () => {
    retryGlobalsAppend = true;
    const btn = $("show-more-globals");
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Loading more globals…";
    try {
      await loadGlobalsWhenReady({ append: true });
    } finally {
      btn.disabled = false;
      if (btn.textContent === "Loading more globals…") btn.textContent = label;
    }
    restoreFocus(["show-more-globals", "retry-view", "globals-results", "main"]);
  };
  const historyBtn = $("show-more-history");
  if (historyBtn) historyBtn.onclick = async () => {
    retryHistoryAppend = true;
    const btn = $("show-more-history");
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Loading more history…";
    try {
      await loadHistoryWhenReady({ append: true });
    } finally {
      btn.disabled = false;
      if (btn.textContent === "Loading more history…") btn.textContent = label;
    }
    restoreFocus(["show-more-history", "retry-view", "history-results", "main"]);
  };
}
let whenFormat = null;
function formatWhen(value) {
  if (!value) return "";
  // Zone-less date-times are stored in UTC.
  let raw = String(value).trim();
  if (__ZONELESS_INSTANT_RE__.test(raw)) {
    raw += "Z";
  }
  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) return String(value);
  try {
    // Reuse the formatter and distinguish repeated daylight-saving hours.
    whenFormat ??= new Intl.DateTimeFormat(undefined, {
      year: "numeric", month: "short", day: "numeric",
      hour: "numeric", minute: "2-digit",
      timeZoneName: "short",
    });
    return whenFormat.format(parsed);
  } catch {
    return String(value);
  }
}
const sectionRowHtml = (r) => {
  return "<tr><td>" + esc(r[0] || "") + "</td><td>"
    + esc(r[1] ?? "") + "</td><td>" + esc(r[2] ?? "") + "</td><td>"
    + esc(r[3] ?? 0) + "</td><td>" + esc(r[4] ?? 0) + "</td><td>"
    + esc(r[5] ?? 0) + "</td><td>" + esc(r[6] ?? 0) + "</td><td>"
    + esc(r[7] ?? 0) + "</td><td>" + esc(r[8] ?? 0) + "</td><td>"
    + esc(r[9] ?? 0) + "</td><td>" + esc(r[10] ?? 0) + "</td><td>"
    + esc(r[11] ?? 0) + "</td><td>" + esc(r[12] ?? 0) + "</td><td>"
    + esc(r[13] ?? 0) + "</td></tr>";
};
async function renderSections(data, options) {
  ensureLazyPanels(); ensureLazyTable("sections-results");
  const rows = data.sections || [];
  const body = $("sections-rows").querySelector("tbody");
  // Sections is unpaged, so a target with hundreds of sections would render
  // in one synchronous join-and-layout task. Ride the same APPEND_CHUNK slices
  // (with the caller's stale probe) as the paged views instead.
  body.innerHTML = "";
  const done = await appendRows(body, rows, sectionRowHtml,
    options && options.stale, () => { /* unpaged: counts stay at row total */ });
  if (!done) return;
  if (!rows.length) announceEmpty($("empty-sections"));
  else $("empty-sections").hidden = true;
  $("sections-results").hidden = rows.length === 0;
  syncError();
  // Unpaged, so the shared message counts the rows as the whole list.
  setListPageMessage({
    count: rows.length,
    total: rows.length,
    noun: "sections",
    nounOne: "section",
    hintId: "sections-hint",
    moreWrapId: null,
    filtered: false,
  });
}
const globalRowHtml = (r) => {
  return "<tr><td class=va>" + esc(r[0] ?? "") + "</td><td>" + esc(r[1] || "")
    + "</td><td>" + esc(r[2] || "") + "</td><td>" + esc(r[3] ?? "")
    + "</td><td>" + esc(r[4] || "") + "</td></tr>";
};
// Only renderGlobals/renderHistory call these, so they ride the lazy chunk
// instead of the cold entry script; ensureLazyViews gates every caller.
function setHistoryEmptyMessage() {
  const el = $("history-empty");
  const action = $("empty-hq-action");
  if ($("hq").value.trim()) {
    el.textContent = "No history entries match this search.";
    action.innerHTML = "<button id='empty-clear-hq' class='link-button'>Clear search</button> or try another query.";
    bindEmptyClear("empty-clear-hq", "hq");
  } else {
    el.textContent = "No status changes recorded for this target yet. Run rebrew test or rebrew verify to record history, then";
    action.innerHTML = "<button id='empty-r-history' class='link-button' aria-label='Reload and show status history'>Reload</button>.";
  }
}
function setGlobalsEmptyMessage() {
  const el = $("globals-empty");
  const action = $("empty-gq-action");
  if (filtersActive("globals")) {
    el.textContent = "No globals match this search.";
    action.innerHTML = "<button id='empty-clear-gq' class='link-button'>Clear search</button> or try another query.";
    bindEmptyClear("empty-clear-gq", "gq");
  } else {
    el.textContent = "No globals recorded for this target yet. Register globals in data metadata, then";
    action.innerHTML = "<button id='empty-r-gq' class='link-button' aria-label='Reload and show globals'>Reload</button>.";
  }
}
async function renderGlobals(data, options) {
  ensureLazyPanels(); ensureLazyTable("globals-results");
  const append = !!(options && options.append);
  const body = $("globals-rows").querySelector("tbody");
  const rows = data.globals || [];
  if (append) {
    const done = await appendRows(body, rows, globalRowHtml,
      options.stale, (n) => { loadedGlobalsCount += n; });
    if (!done) return;
  } else {
    body.innerHTML = "";
    loadedGlobalsCount = 0;
    const done = await appendRows(body, rows, globalRowHtml,
      options && options.stale, (n) => { loadedGlobalsCount += n; });
    if (!done) return;
  }
  const total = data.total ?? loadedGlobalsCount;
  setGlobalsEmptyMessage();
  if (!loadedGlobalsCount) announceEmpty($("empty-gq"));
  else $("empty-gq").hidden = true;
  $("globals-results").hidden = loadedGlobalsCount === 0;
  setListPageMessage({
    count: loadedGlobalsCount,
    total,
    noun: "globals",
    nounOne: "global",
    hintId: "globals-hint",
    moreWrapId: "globals-show-more-wrap",
    moreBtnId: "show-more-globals",
    tip: "Use Show more below, or narrow the search.",
    tipCapped: "Narrow the search: display stops at " + PAGE_MAX + " rows.",
    filtered: filtersActive("globals"),
  });
  viewLoaded.globals = true;
  updateFilterActions();
  syncError();
}
const historyRowHtml = (r) => {
  // A blank old status is the first recorded change, not a missing value.
  return "<tr><td class=va>" + esc(r[0] ?? "") + "</td><td>" + esc(r[1] || "")
    + "</td>" + statusCell(r[2] || "(first change)") + statusCell(r[3] || "")
    + "<td>" + esc(formatWhen(r[4])) + "</td></tr>";
};
async function renderHistory(data, options) {
  ensureLazyPanels(); ensureLazyTable("history-results");
  const append = !!(options && options.append);
  const body = $("history-rows").querySelector("tbody");
  const rows = data.history || [];
  if (append) {
    const done = await appendRows(body, rows, historyRowHtml,
      options.stale, (n) => { loadedHistoryCount += n; });
    if (!done) return;
  } else {
    body.innerHTML = "";
    loadedHistoryCount = 0;
    const done = await appendRows(body, rows, historyRowHtml,
      options && options.stale, (n) => { loadedHistoryCount += n; });
    if (!done) return;
  }
  setHistoryEmptyMessage();
  if (!loadedHistoryCount) announceEmpty($("empty-hq"));
  else $("empty-hq").hidden = true;
  $("history-results").hidden = loadedHistoryCount === 0;
  syncError();
  viewLoaded.history = true;
  updateFilterActions();
  const total = data.total ?? loadedHistoryCount;
  setListPageMessage({
    count: loadedHistoryCount,
    total,
    noun: "history entries",
    nounOne: "history entry",
    hintId: "history-hint",
    moreWrapId: "history-show-more-wrap",
    moreBtnId: "show-more-history",
    tip: "Use Show more below to load older entries, or narrow the search.",
    tipCapped: "Narrow the search: display stops at " + PAGE_MAX + " rows.",
    filtered: filtersActive("history"),
  });
}
async function loadSections() {
  ensureLazyPanels(); ensureLazyTable("sections-results");
  const t = $("target").value; if (!t) return;
  const seq = ++viewSeq;
  if (lz.viewController) lz.viewController.abort();
  lz.viewController = new AbortController();
  const { signal } = lz.viewController;
  $("empty-sections").hidden = true;
  viewLoaded.sections = false;
  resetList("sections-rows", "sections-hint");
  $("sections-results").hidden = false;
  try {
    setLoadError("view", "");
    const data = await whileBusy("sections-results", () =>
      get("/api/sections?target=" + encodeURIComponent(t), signal));
    if (seq !== viewSeq || signal.aborted) return;
    viewLoaded.sections = true;
    await renderSections(data, {
      stale: () => seq !== viewSeq || signal.aborted,
    });
  } catch (error) {
    if (seq !== viewSeq || signal.aborted) return;
    $("sections-results").hidden = true;
    $("empty-sections").hidden = true;
    $("sections-hint").hidden = true;
    setLoadError("view", "Sections could not be loaded" + reason(error) + ". Use Retry sections to try again.");
  }
}
async function loadGlobals(options) {
  ensureLazyPanels(); ensureLazyTable("globals-results");
  const grow = !!(options && options.append && viewLoaded.globals);
  clearTimeout(lz.globalsSearchTimer);
  const t = $("target").value; if (!t) return;
  const seq = ++viewSeq;
  if (lz.viewController) lz.viewController.abort();
  lz.viewController = new AbortController();
  const { signal } = lz.viewController;
  const offset = grow ? loadedGlobalsCount : 0;
  const params = new URLSearchParams({
    target: t,
    limit: String(grow ? PAGE_STEP : PAGE_LIMIT),
    offset: String(offset),
  });
  if ($("gq").value.trim()) params.set("q", $("gq").value.trim());
  updateFilterActions();
  $("empty-gq").hidden = true;
  if (!grow) {
    resetGlobalsPaging();
    viewLoaded.globals = false;
    resetList("globals-rows", "globals-hint", "globals-show-more-wrap");
  }
  $("globals-results").hidden = false;
  try {
    setLoadError("view", "");
    const data = await whileBusy("globals-results", () =>
      get("/api/globals?" + params, signal));
    if (seq !== viewSeq || signal.aborted) return;
    await renderGlobals(data, {
      append: grow,
      stale: () => seq !== viewSeq || signal.aborted,
    });
  } catch (error) {
    if (seq !== viewSeq || signal.aborted) return;
    retryGlobalsAppend = grow;
    if (!grow) {
      loadedGlobalsCount = 0;
      $("globals-rows").querySelector("tbody").innerHTML = "";
    }
    $("globals-results").hidden = loadedGlobalsCount === 0;
    $("empty-gq").hidden = true;
    // Loaded rows keep the count that hints at them.
    if (!loadedGlobalsCount) {
      $("globals-show-more-wrap").hidden = true;
      $("globals-hint").hidden = true;
    }
    setLoadError("view", grow && loadedGlobalsCount > 0
      ? "Could not load more globals" + reason(error) + ". The rows already shown are unchanged; use Retry globals to fetch the next page again."
      : "Globals could not be loaded" + reason(error) + ". Use Retry globals to try again.");
  }
}
async function loadHistory(options) {
  ensureLazyPanels(); ensureLazyTable("history-results");
  const grow = !!(options && options.append);
  clearTimeout(lz.historySearchTimer);
  const t = $("target").value; if (!t) return;
  const seq = ++viewSeq;
  if (lz.viewController) lz.viewController.abort();
  lz.viewController = new AbortController();
  const { signal } = lz.viewController;
  const offset = grow ? loadedHistoryCount : 0;
  const params = new URLSearchParams({
    target: t,
    limit: String(grow ? PAGE_STEP : PAGE_LIMIT),
    offset: String(offset),
  });
  if ($("hq").value.trim()) params.set("q", $("hq").value.trim());
  updateFilterActions();
  $("empty-hq").hidden = true;
  if (!grow) {
    viewLoaded.history = false;
    resetList("history-rows", "history-hint", "history-show-more-wrap");
  }
  $("history-results").hidden = false;
  try {
    setLoadError("view", "");
    const data = await whileBusy("history-results", () =>
      get("/api/history?" + params, signal));
    if (seq !== viewSeq || signal.aborted) return;
    await renderHistory(data, {
      append: grow,
      stale: () => seq !== viewSeq || signal.aborted,
    });
  } catch (error) {
    if (seq !== viewSeq || signal.aborted) return;
    retryHistoryAppend = grow;
    if (!grow) {
      loadedHistoryCount = 0;
      $("history-rows").querySelector("tbody").innerHTML = "";
    }
    $("history-results").hidden = loadedHistoryCount === 0;
    $("empty-hq").hidden = true;
    // Loaded rows keep the count that hints at them.
    if (!loadedHistoryCount) {
      $("history-show-more-wrap").hidden = true;
      $("history-hint").hidden = true;
    }
    setLoadError("view", grow && loadedHistoryCount > 0
      ? "Could not load more history" + reason(error) + ". The rows already shown are unchanged; use Retry history to fetch the next page again."
      : "History could not be loaded" + reason(error) + ". Use Retry history to try again.");
  }
}
Object.assign(globalThis, { loadSections, loadGlobals, loadHistory, scheduleGlobalsSearch, scheduleHistorySearch, renderStatusReference, loadStatusReference });
