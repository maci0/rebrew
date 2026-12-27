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
const SHARE_REFERENCE = [
  ["Matched", "EXACT or RELOC."],
  ["Matched code", "Bytes of .text in matched functions and identified libraries, without alignment fill."],
  ["Identified code", "Bytes of .text in any known function, stubs included."],
];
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
  const states = reference.filter(([status]) =>
    Object.hasOwn(byStatus, status));
  const rows = states.length ? [...states, ...SHARE_REFERENCE] : [];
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
  legendStyle.textContent = ".legend dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.25rem;margin:0;padding-bottom:.75rem}"
    + ".legend dd{margin:0;color:__MUTED_COLOR__}"
    + "@media (max-width:40rem){.legend dl{grid-template-columns:1fr;gap:0}.legend dd{margin-bottom:.35rem}}";
  document.head.appendChild(legendStyle);
}
// The three lazy views' table skeletons ride this chunk with their loaders:
// the shell carries only the hidden panel shells, hints and empty states,
// so a Functions-only cold visit downloads none of this markup (the table
// heads alone were 1048 raw bytes). ensureLazyTable runs at loader entry,
// and the ids the core toggles in the no-targets path all stay in the shell.
const LAZY_TABLES = {
  "sections-results": "<table id='sections-rows'><caption class='visually-hidden'>Cells of each section by state</caption><thead></thead><tbody></tbody></table>",
  "globals-results": "<table id='globals-rows'><caption class='visually-hidden'>Global data symbols</caption><thead><tr><th scope='col'>Name</th><th scope='col' class='va'>Address</th><th scope='col' class='num'>Bytes</th><th scope='col'>Declaration</th><th scope='col' class='module'>Module</th></tr></thead><tbody></tbody></table>",
  "history-results": "<table id='history-rows'><caption class='visually-hidden'>Recent status changes</caption><thead><tr><th scope='col'>Name</th><th scope='col' class='va'>Address</th><th scope='col' class='st'>Old status</th><th scope='col' class='st'>New status</th><th scope='col'>Changed</th></tr></thead><tbody></tbody></table>",
};
// The Globals/History debounced searches ride this chunk with their
// loaders: ensureLazyPanels binds (and enables) their inputs, so the core
// shell spends no cold-flight bytes on handlers for controls that stay
// hidden until a lazy view opens. The load*WhenReady wrappers in the core
// still surface a chunk-download failure when Clear filters or Retry
// reaches them before the chunk lands.
function resetGlobalsPaging() {
  loadedGlobalsCount = 0;
  retryGlobalsAppend = false;
}
function resetHistoryPaging() {
  loadedHistoryCount = 0;
  retryHistoryAppend = false;
}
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
  "view-sections": "<div id='empty-sections' class='empty' hidden><span id='sections-empty' role='status'>No section stats for this target yet. Run <code>rebrew coverage export <span>--output snapshots/</span></code> to record them, then</span> <button id='empty-r-sections' class='link-button' aria-label='Reload and show section stats'>Reload</button>.</div><div id='sections-results' class='table-scroll' tabindex='0' role='region' aria-label='Section results' hidden></div>",
  "view-globals": "<div id='empty-gq' class='empty' hidden><span id='globals-empty' role='status'></span> <span id='empty-gq-action'></span></div><div id='globals-results' class='table-scroll' tabindex='0' role='region' aria-label='Global results' hidden></div><div id='globals-show-more-wrap' class='more' hidden><button class='btn' id='show-more-globals'>Show more globals</button></div>",
  "view-history": "<div id='empty-hq' class='empty' hidden><span id='history-empty' role='status'>No status changes recorded for this target yet. Run <code>rebrew test</code> or <code>rebrew verify</code> to record history, then</span> <span id='empty-hq-action'></span></div><div id='history-results' class='table-scroll' tabindex='0' role='region' aria-label='History results' hidden></div><div id='history-show-more-wrap' class='more' hidden><button class='btn' id='show-more-history'>Show more changes</button></div>",
};
function ensureLazyPanels() {
  // The rules of the lazy tables ride this chunk with them. Injected once, before the
  // panels are painted, under style-src 'unsafe-inline'. Below 64rem a section is a
  // paragraph of labeled counts, and a status change names its old status. On paper a
  // section with more counts than an upright page has room for is such a paragraph too.
  if (!document.getElementById("lazy-panels-style") && document.createElement) {
    const style = document.createElement("style");
    style.id = "lazy-panels-style";
    const counts = (rows) => rows + " tr{display:block}" + rows + " td{display:inline-block;margin-right:1.25rem}"
      + rows + " td.name{display:block}" + rows + " td:empty{display:none}"
      + rows + " [data-label]::before{content:attr(data-label) ' ';color:__MUTED_COLOR__}";
    style.textContent = "#sections-rows th{width:auto}"
      + "@media print{#sections-rows.wide,.wide tbody{display:block}.wide thead{display:none}"
      + ".wide tr{height:auto;padding:.4rem 0;border-bottom:1px solid __PRESSED_COLOR__}.wide td{border:0;padding:0}" + counts(".wide") + "}"
      + "@media screen and (max-width:63.99rem){#globals-rows tr{grid-template-columns:minmax(0,1fr) 6rem 5rem}#globals-rows .mono,#globals-rows .module{grid-column:1/-1}"
      + "#history-rows tr{grid-template-columns:minmax(0,1fr) 6rem 10.5rem 8.5rem}#history-rows .when{grid-area:2/1/auto/-1}"
      + "#history-rows .old{text-align:right}#history-rows .old.st::before{content:'from ';font-weight:400;color:__MUTED_COLOR__}"
      + counts("#sections-rows") + "}"
      + "@media (max-width:40rem){#history-rows tr{grid-template-columns:minmax(0,1fr) auto auto}#history-rows .name{grid-column:1/3}#history-rows .st{grid-area:1/3}#history-rows .old{grid-area:2/2/auto/4}#history-rows .when{grid-area:3/1/auto/-1}"
      + "#globals-rows tr{grid-template-columns:minmax(0,1fr) auto}#globals-rows .name{grid-column:1/-1}#globals-rows .size{grid-area:2/2}}";
    document.head.appendChild(style);
  }
  for (const id of ["view-sections", "view-globals", "view-history"]) {
    const host = $(id);
    if (host && !host.querySelector("#" + id.slice(5) + "-results")) host.innerHTML = LAZY_PANELS[id];
  }
  bindLazySearches();
  const globalsBtn = $("show-more-globals");
  if (globalsBtn) globalsBtn.onclick = () => {
    retryGlobalsAppend = true;
    return busyButton("show-more-globals", () => loadGlobalsWhenReady({ append: true }),
      ["retry", "show-more-globals", "globals-results", "main"], "Loading more globals…");
  };
  const historyBtn = $("show-more-history");
  if (historyBtn) historyBtn.onclick = () => {
    retryHistoryAppend = true;
    return busyButton("show-more-history", () => loadHistoryWhenReady({ append: true }),
      ["retry", "show-more-history", "history-results", "main"], "Loading more changes…");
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
// The counts of a section row: label and position in the response's cols.
const SECTION_COLUMNS = [
  ["Bytes", 1], ["Cells", 2], ["EXACT", 3], ["RELOC", 4], ["PROVEN", 7], ["NEAR_MATCHING", 5], ["STUB", 6],
  ["SIZE_MISMATCH", 8], ["Thunk", 9], ["Data", 10], ["Padding", 11], ["Unclassified", 12], ["Other", 13],
];
async function renderSections(data, options) {
  ensureLazyPanels(); ensureLazyTable("sections-results");
  const rows = data.sections || [];
  const body = $("sections-rows").querySelector("tbody");
  // Sections is unpaged, so a target with hundreds of sections would render
  // in one synchronous join-and-layout task. Ride the same APPEND_CHUNK slices
  // (with the caller's stale probe) as the paged views instead.
  body.innerHTML = "";
  // A state no section has gets no column, and a count of zero stays an empty cell.
  const columns = SECTION_COLUMNS.filter(([, at]) => at < 3 || rows.some((r) => r[at]));
  $("sections-rows").className = columns.length > 9 ? "wide" : "";
  $("sections-rows").querySelector("thead").innerHTML = "<tr><th scope='col'>Section</th>"
    + columns.map(([label]) => "<th scope='col' class='num " + statusMark(label) + "'>" + label + "</th>").join("")
    + "</tr>";
  const sectionRowHtml = (r) => "<tr>" + nameCell(r[0]) + columns.map(([label, at]) =>
    "<td class='num' data-label='" + label + "'>" + (r[at] || at < 3 ? num(r[at]) : "") + "</td>").join("") + "</tr>";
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
    view: "sections",
    noun: "sections",
    nounOne: "section",
    moreWrapId: null,
    filtered: false,
  });
}
// A global of a type without a known size is stored with 0 bytes.
const globalRowHtml = (r) => {
  return "<tr>" + nameCell(r[1]) + "<td class=va>" + esc(r[0] ?? "") + "</td><td class='num size'>" + num(r[3] || "")
    + "</td><td class=mono>" + breakable(r[2] || "") + "</td><td class=module>" + esc(r[4] || "") + "</td></tr>";
};
// Only renderGlobals/renderHistory call these, so they ride the lazy chunk
// instead of the cold entry script; ensureLazyViews gates every caller.
function setHistoryEmptyMessage() {
  const el = $("history-empty");
  const action = $("empty-hq-action");
  if ($("hq").value.trim()) {
    el.textContent = "No status changes match this search.";
    action.innerHTML = "";
  } else {
    el.innerHTML = "No status changes recorded for this target yet. Run <code>rebrew test</code> or <code>rebrew verify</code> to record history, then";
    action.innerHTML = "<button id='empty-r-history' class='link-button' aria-label='Reload and show status history'>Reload</button>.";
  }
}
function setGlobalsEmptyMessage() {
  const el = $("globals-empty");
  const action = $("empty-gq-action");
  if (filtersActive("globals")) {
    el.textContent = "No globals match this search.";
    action.innerHTML = "";
  } else {
    el.innerHTML = "No globals recorded for this target yet. Run <code>rebrew data annotate</code> to record them, then";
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
  // One module in every row says nothing about a row.
  const modules = new Set([...body.querySelectorAll(".module")].map((cell) => cell.textContent));
  $("globals-rows").setAttribute("data-modules", modules.size < 2 ? 1 : 2);
  setListPageMessage({
    count: loadedGlobalsCount,
    total,
    view: "globals",
    noun: "globals",
    nounOne: "global",
    moreWrapId: "globals-show-more-wrap",
    moreBtnId: "show-more-globals",
    filtered: filtersActive("globals"),
  });
  viewLoaded.globals = true;
  updateFilterActions();
  syncError();
}
const historyRowHtml = (r) => {
  // A blank old status is the first recorded change, not a missing value.
  return "<tr>" + nameCell(r[1]) + "<td class=va>" + esc(r[0] ?? "") + "</td><td class='old " + statusMark(r[2]) + "'>" + esc(r[2] || "(first change)")
    + "</td>" + statusCell(r[3] || "") + "<td class=when>" + esc(formatWhen(r[4])) + "</td></tr>";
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
    view: "history",
    noun: "status changes",
    nounOne: "status change",
    moreWrapId: "history-show-more-wrap",
    moreBtnId: "show-more-history",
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
  resetList("sections-rows", "sections");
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
    dropCounts("sections");
    setLoadError("view", "Could not load the sections" + reason(error) + ".");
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
    limit: String(grow ? moreStep.globals : PAGE_LIMIT),
    offset: String(offset),
  });
  if ($("gq").value.trim()) params.set("q", $("gq").value.trim());
  updateFilterActions();
  $("empty-gq").hidden = true;
  if (!grow) {
    resetGlobalsPaging();
    viewLoaded.globals = false;
    resetList("globals-rows", "globals", "globals-show-more-wrap");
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
      dropCounts("globals");
    }
    setLoadError("view", "Could not load the " + (loadedGlobalsCount ? "next page" : "globals") + reason(error) + ".");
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
    limit: String(grow ? moreStep.history : PAGE_LIMIT),
    offset: String(offset),
  });
  if ($("hq").value.trim()) params.set("q", $("hq").value.trim());
  updateFilterActions();
  $("empty-hq").hidden = true;
  if (!grow) {
    resetHistoryPaging();
    viewLoaded.history = false;
    resetList("history-rows", "history", "history-show-more-wrap");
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
      dropCounts("history");
    }
    setLoadError("view", "Could not load the " + (loadedHistoryCount ? "next page" : "history") + reason(error) + ".");
  }
}
Object.assign(globalThis, { loadSections, loadGlobals, loadHistory, scheduleGlobalsSearch, scheduleHistorySearch, renderStatusReference, loadStatusReference });
