"""Embedded HTML/JS/SVG assets and precompressed payloads for the dashboard server."""

from __future__ import annotations

import re
from functools import lru_cache
lazy import base64
lazy import hashlib
lazy import json

from rebrew.compression import precompress
from rebrew.status_style import STATUS_LEGEND_ORDER, STATUS_SUMMARIES, status_text_css
from rebrew.theme import FAVICON_SVG as FAVICON_SVG
from rebrew.theme import SOCIAL_SVG as SOCIAL_SVG
from rebrew.theme import TOKENS, inline, squeeze_css

FAVICON_PATH = "/favicon.svg"
SOCIAL_PATH = "/og.svg"
# Zone-less date-times are UTC.  Held as a raw string so the digit-class
# escapes are JS escapes, not Python ones, then spliced into the client.
ZONELESS_INSTANT_RE = r"/^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/"

#: The report's one-line status meanings, in the same canonical order. The
#: dashboard renders only the tokens present in the selected target's summary.
STATUS_REFERENCE_JS = json.dumps(
    [
        [status, STATUS_SUMMARIES[status]]
        for status in STATUS_LEGEND_ORDER
        if status in STATUS_SUMMARIES
    ],
    ensure_ascii=True,
    separators=(",", ":"),
)

APP_JS = """
const $ = (id) => document.getElementById(id);
// The status meanings ride the lazy /views.js chunk (globalThis.STATUS_REFERENCE):
// the closed Status reference disclosure is never part of the first paint, so
// its 815 raw bytes stay out of the cold entry flight. renderStatusReference
// keeps the last summary's statuses so the chunk can paint them on arrival.
let targets = [];
let searchTimer = null;
let globalsSearchTimer = null;
let historySearchTimer = null;
let functionsSeq = 0;
let summarySeq = 0;
let viewSeq = 0;
let initSeq = 0;
let functionsController = null;
let summaryController = null;
let viewController = null;
let loadedCount = 0;
let loadedGlobalsCount = 0;
let loadedHistoryCount = 0;
let retryAppend = false;
let retryGlobalsAppend = false;
let retryHistoryAppend = false;
let currentView = "functions";
let pendingStatus = "";
let pendingModule = "";
// Hash ``module=`` (present, empty) restores the blank-module filter.
let pendingModuleBlank = false;
// Hash writes start once init has restored state, so a reload keeps it.
let hashReady = false;
let lastNav = "";
const VIEWS = ["functions", "sections", "globals", "history"];
const PAGE_LIMIT = 100;
const PAGE_STEP = 500;
const PAGE_MAX = 5000;
const loadErrors = { summary: "", functions: "", view: "" };
const busyCounts = new Map();
const viewLoaded = { functions: false, sections: false, globals: false, history: false };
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
const reason = (error) => (error && error.message ? " (" + error.message + ")" : "");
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
  // hidden; unhiding speaks the sentence. No focusable control lives inside
  // the live region: the Clear/Reload action is its sibling, so the
  // announcement stays plain text and the control is reached by tabbing on
  // from the sentences that name it. Already visible means this reveal
  // already spoke; a later textContent change announces on its own.
  if (!el.hidden) return;
  el.hidden = false;
}
function setFunctionsEmptyMessage() {
  const el = $("empty-state");
  const action = $("empty-fn-action");
  if (filtersActive("functions")) {
    const m = moduleFilterState();
    const onlyQuery = !$("status").value && !m.blank && !m.value && !!$("q").value.trim();
    if (onlyQuery) {
      el.textContent = "No functions match this search.";
      action.innerHTML = "<button type='button' id='empty-clear-fn' class='link-button'>Clear filters</button> or try another query.";
    } else {
      el.textContent = "No functions match these filters.";
      action.innerHTML = "<button type='button' id='empty-clear-fn' class='link-button'>Clear filters</button>, or broaden Status and Module.";
    }
    bindEmptyClear("empty-clear-fn", "q");
  } else {
    el.textContent = "No functions recorded for this target yet. Register their source bindings, then Reload.";
    action.innerHTML = "<button type='button' id='empty-r-fn' class='link-button'>Reload</button>.";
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
  // A failed bootstrap is the exception: the summary error already names its
  // own "Reload dashboard" button, so the shared Reload beside it is the
  // same action twice (and focus can land on either).
  const bootFailed = !targets.length && !!loadErrors.summary && !loadErrors.functions && !loadErrors.view;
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
let statusReferenceByStatus = null;
function loadStatusReference() {
  if (!statusReferenceByStatus || globalThis.STATUS_REFERENCE) return;
  void ensureLazyViews().then(() => {
    if (!statusReferenceByStatus) return;
    if (globalThis.STATUS_REFERENCE) renderStatusReference(statusReferenceByStatus);
    else $("status-reference-list").innerHTML =
      "<dd>Status meanings failed to load. <button type='button' id='empty-r-ref' class='link-button'>Reload dashboard</button> to try again.</dd>";
  });
}
function renderStatusReference(byStatus) {
  statusReferenceByStatus = byStatus;
  const reference = globalThis.STATUS_REFERENCE;
  if (!reference) {
    // The meanings ride /views.js, fetched on first intent (opening this
    // disclosure or switching views), never on the cold flight: keep the
    // disclosure visible with a loading row instead of flashing it away,
    // and paint the real rows when the chunk lands; a failed chunk swaps
    // in a note. bindControls wires the details toggle to loadStatusReference.
    $("status-reference-list").innerHTML = "<dd>Loading status meanings…</dd>";
    $("status-reference").hidden = false;
    return;
  }
  const rows = reference.filter(([status]) =>
    Object.prototype.hasOwnProperty.call(byStatus, status));
  $("status-reference-list").innerHTML = rows.map(([status, meaning]) =>
    "<dt class='" + statusMark(status) + "'>" + esc(status) + "</dt><dd>" + esc(meaning) + "</dd>").join("");
  $("status-reference").hidden = rows.length === 0;
}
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
  const hasBlank = !!(byModule && Object.prototype.hasOwnProperty.call(byModule, ""));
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
function statusMark(s) {
  return /^[A-Z][A-Z0-9_]*$/.test(s || "") ? "st s-" + s : "";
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
// One Show-more page is 500 rows: inserting and laying out all of them in a
// single task measured 148-155 ms at 4x CPU / 390 px (Chromium longtask; see
// the rebrew repo's docs/PERFORMANCE.md), blocking the click's own feedback. Slices of 50 rows
// with a frame between them kept every task under the longtask threshold and
// painted the first new rows sooner, at a modest total-time cost. The stale
// probe is the caller's seq/abort check, re-read per slice: a target or
// filter change mid-append supersedes this render, and its remaining slices
// must not land in the reset table. Counts advance per slice actually
// inserted, so an abandoned append never claims rows it did not add. The
// initial (non-append) render inserts through the same slices: its 100-row
// page is the first paint, so the first slice lands after one 50-row insert
// instead of after the whole page's join and layout.
// requestAnimationFrame is absent only in the bun/node test DOM, where the
// microtask fallback keeps the same completion semantics.
const APPEND_CHUNK = 50;
async function appendRows(body, rows, rowFn, stale, onSlice) {
  for (let i = 0; i < rows.length; i += APPEND_CHUNK) {
    if (stale && stale()) return false;
    const slice = rows.slice(i, i + APPEND_CHUNK);
    body.insertAdjacentHTML("beforeend", slice.map(rowFn).join(""));
    onSlice(slice.length);
    if (i + APPEND_CHUNK < rows.length) {
      if (globalThis.requestAnimationFrame) {
        await new Promise((resolve) => requestAnimationFrame(resolve));
      } else {
        await Promise.resolve();
      }
    }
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
  renderStatusReference(byStatus);
  setStatusOptions(byStatus);
  setModuleOptions(s.function_stats.by_module_counts || {});
  pendingStatus = "";
  pendingModule = "";
  pendingModuleBlank = false;
  $("status").disabled = false;
  $("module").disabled = false;
  const cards = [
    ["Functions", s.function_stats.total, null,
      "Functions — total for this target (cards below filter the Functions view)"],
    ["Matched coverage", (s.coverage_pct ?? 0).toFixed(1) + "%", null,
      "Matched coverage — share of .text bytes in byte-matched functions and identified libraries (cards below filter the Functions view). Alignment padding is not included."],
    ["Identified coverage", (s.identified_pct ?? 0).toFixed(1) + "%", null,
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
      return "<button type=button class='card" + active + "' data-status='" + esc(status)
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
function failViewsChunk(view) {
  const label = view[0].toUpperCase() + view.slice(1);
  setLoadError("view", label + " could not be loaded because its script failed to download. Use Retry " + view + " to try again, or Reload dashboard.");
  $("retry-view").textContent = "Retry " + view;
}
async function loadGlobalsWhenReady(options) {
  if (viewsChunkReady()) return loadGlobals(options);
  if (await ensureLazyViews()) return loadGlobals(options);
  // Typing, Enter, Clear search and Show more reach this wrapper directly:
  // a failed chunk must say so here too, not silently swallow the keystroke.
  failViewsChunk("globals");
}
async function loadHistoryWhenReady(options) {
  if (viewsChunkReady()) return loadHistory(options);
  if (await ensureLazyViews()) return loadHistory(options);
  failViewsChunk("history");
}
async function loadCurrentView(force) {
  if (currentView === "functions") {
    if (force || !viewLoaded.functions) { resetPaging(); return loadFunctions(); }
    return;
  }
  if (!force && viewLoaded[currentView]) return;
  if (!viewsChunkReady() && !(await ensureLazyViews())) {
    failViewsChunk(currentView);
    return;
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
    if (viewController) viewController.abort();
  }
  currentView = name;
  if (currentView !== "functions") clearTimeout(searchTimer);
  if (currentView !== "globals") clearTimeout(globalsSearchTimer);
  if (currentView !== "history") clearTimeout(historySearchTimer);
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
    VIEWS.forEach((name) => (viewLoaded[name] = false));
    resetPaging();
    resetGlobalsPaging();
    resetHistoryPaging();
    updateFilterActions();
    clearTimeout(searchTimer);
    clearTimeout(globalsSearchTimer);
    clearTimeout(historySearchTimer);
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
    } else if (ev.key === "Escape" && $("q").value) {
      if (ev.preventDefault) ev.preventDefault();
      $("q").value = "";
      clearTimeout(searchTimer);
      resetPaging();
      loadFunctions();
      $("q").focus();
      updateFilterActions();
    }
  };
  // The gq/hq search bindings ride the lazy chunk (ensureLazyPanels binds
  // and enables them with the loaders they call); bindControls binds only
  // what the shell carries enabled.
  $("clear-filters").onclick = () => {
    if (currentView === "globals") {
      $("gq").value = "";
      clearTimeout(globalsSearchTimer);
      resetGlobalsPaging();
      loadGlobalsWhenReady();
      updateFilterActions();
      restoreFocus(["gq", "main"]);
      return;
    }
    if (currentView === "history") {
      $("hq").value = "";
      clearTimeout(historySearchTimer);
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
    $("retry-summary").disabled = true;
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
      $("retry-summary").disabled = false;
    }
    restoreFocus(["retry-summary", "main"]);
  };
  $("retry-functions").onclick = async () => {
    $("retry-functions").disabled = true;
    try {
      await loadFunctions({ append: retryAppend });
    } finally {
      $("retry-functions").disabled = false;
    }
    restoreFocus(["retry-functions", "results", "main"]);
  };
  $("retry-view").onclick = async () => {
    $("retry-view").disabled = true;
    try {
      if (currentView === "globals" && retryGlobalsAppend && loadedGlobalsCount > 0) {
        await loadGlobalsWhenReady({ append: true });
      } else if (currentView === "history" && retryHistoryAppend && loadedHistoryCount > 0) {
        await loadHistoryWhenReady({ append: true });
      } else {
        await loadCurrentView(true);
      }
    } finally {
      $("retry-view").disabled = false;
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
  // A Functions-only visit downloads nothing. loadCurrentView and the
  // WhenReady wrappers import on use either way, with a visible Retry when
  // the chunk fails; these handlers only move that fetch earlier.
  const warmOnIntent = (ev) => {
    const btn = ev.target.closest && ev.target.closest("button[data-view]");
    if (btn && btn.getAttribute("data-view") !== "functions") void ensureLazyViews();
  };
  $("views").onpointerenter = warmOnIntent;
  $("views").onfocusin = warmOnIntent;
  $("status-reference").ontoggle = (ev) => {
    if (ev.newState === "open" || $("status-reference").open) loadStatusReference();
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
    let next = -1;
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
  if (viewController) viewController.abort();
  clearTimeout(searchTimer);
  clearTimeout(globalsSearchTimer);
  clearTimeout(historySearchTimer);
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
  VIEWS.forEach((name) => (viewLoaded[name] = false));
  $("reload").hidden = false;
  targets = boot.targets || [];
  if (boot.failures) {
    // Same sibling-action Reload as the other empty states; the status line
    // itself stays plain text (no focusable control inside the live region),
    // and textContent keeps a target or error carrying markup as text.
    $("boot-status").textContent = Object.entries(boot.failures).map(([target, error]) => target + ": " + error).join("; ")
      + ". Fix the coverage inputs, then Reload.";
    $("boot-action").innerHTML = "<button type='button' id='empty-r-boot' class='link-button'>Reload</button>.";
    $("boot-status").hidden = false;
    $("boot-action").hidden = false;
  }
  bindControls();
  $("empty-targets").hidden = !!targets.length;
  if (!targets.length) {
    $("controls").hidden = true;
    $("views").hidden = true;
    $("summary").hidden = true;
    // Every view is hidden, but their hints and empty states sit outside the
    // panels: a Reload that lands here must not leave the old target's
    // "Showing N functions" (or an empty state) speaking beside "No readable
    // targets".  filter-actions is hidden with the controls it drives.
    VIEWS.forEach((name) => ($("view-" + name).hidden = true));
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
    // stale-link sentence appends after it rather than replacing it.
    if (boot.failures) $("boot-status").textContent += " " + stale;
    else $("boot-status").textContent = stale;
    $("boot-status").hidden = false;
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
  const lazyImport = currentView === "functions" ? null : ensureLazyViews();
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
  let functionsLoad = null;
  if (boot.functions && bootFits && unfiltered) {
    setLoadError("functions", "");
    $("results").hidden = false;
    renderFunctions(boot.functions, { stale: () => seq !== initSeq });
  } else {
    functionsLoad = loadFunctions();
  }
  viewLoad ??= currentView === "functions" ? null : loadCurrentView(false);
  await Promise.all([summaryLoad, functionsLoad, viewLoad]);
  // No idle warm: /views.js (4077 B zstd) is fetched on first intent only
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
      $("retry-summary").textContent = "Retry summary";
      $("boot-status").hidden = false;
      $("boot-status").textContent = "Loading coverage…";
      await start();
      restoreFocus(["target", "main"]);
    };
    // syncError reveals the shared Reload button for every load failure, but a
    // failed bootstrap runs before bindControls(). Give it the same recovery
    // action so the visible button is not inert on the first failure.
    $("reload").onclick = $("retry-summary").onclick;
    $("retry-summary").focus();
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
"""

#: Reports a client that never reached its top-level statement (transfer
#: aborted, 5xx from a proxy, a syntax error); without it the shell would sit
#: on "Loading coverage..." forever with no control that does anything.  The
#: shell is fully static, so the failed state can only be detected from script.
#: Inline in the shell (under a ``script-src`` hash, see ``BOOT_GUARD_HASH``).
#: It runs on ``DOMContentLoaded``, which a deferred client always precedes, so
#: a client that never reached its first statement is reported the same way an
#: aborted transfer or a parse error is.
BOOT_GUARD_JS = (
    'document.addEventListener("DOMContentLoaded", () => {\n'
    "  if (globalThis.__rebrewBooted) return;\n"
    '  const s = document.getElementById("boot-status");\n'
    '  if (s) s.textContent = "The dashboard client failed to load. Reload to retry.";\n'
    "  // The failed client is what normally reveals the Reload button.\n"
    '  const b = document.getElementById("reload");\n'
    "  if (b) {\n"
    "    b.hidden = false;\n"
    "    b.onclick = () => location.reload();\n"
    "  }\n"
    "});"
)

#: Mark the selected shell card and tab with a ``box-shadow`` ring. A thicker border shifts
#: subsequent cards and tabs, moving a pointer target on a wrapped strip. Font weight also
#: signals selection in forced colors (WCAG 1.4.1). Keep rule explanations here: the ``<style>``
#: block ships on the cold flight.
#:
#: ``[hidden] { display: none !important }`` overrides flex so hidden filters and tabs stay
#: outside layout and keyboard order until revealed. To fit this reset in the cold flight, share
#: ``overflow-wrap: anywhere`` on ``th, td``. It is inert on nowrap ``th``, making a separate
#: ``td`` rule redundant. Keep both ``.views button.active`` rules: merging them lets the
#: per-mark ``font-weight`` override inheritance, reducing the selected card's status mark from
#: 700 to 600.
#:
#: At phone width the status reference stacks to one column: two columns squeeze
#: the meaning beside a long token (SIZE_MISMATCH) into a narrow column.
INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="__THEME_COLOR__">
<meta name="description" content="0x Rebrew coverage dashboard: byte-matched function verdicts per target.">
<title>Rebrew coverage dashboard</title>
<link rel="preload" href="/api/bootstrap" as="fetch" crossorigin fetchpriority="high">
<link rel="preload" href="__APP_JS_URL__" as="script" fetchpriority="high">
<link rel="icon" href="__FAVICON__" type="image/svg+xml" sizes="16x16" fetchpriority="low">
<style>
  [hidden] { display: none !important; }
  :root { color-scheme: light; }
  html { scroll-padding-top: 5rem; scroll-padding-bottom: 5rem; }
  body { font-family: var(--rb-sans); line-height: var(--rb-leading-body); margin: 1.5rem;
    padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);
    background: var(--rb-sunken); color: var(--rb-ink); }
  ::selection { background: var(--rb-accent); color: var(--rb-surface); }
  .skip-link { position: absolute; left: -9999px; top: 0; z-index: 100;
    padding: .5rem 1rem; background: var(--rb-surface); color: var(--rb-accent);
    text-decoration: underline; }
  .skip-link:focus-visible { left: 1rem; top: 1rem; }
  .filters { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: end;
    margin-bottom: .5rem; }
  .filters > div { display: flex; flex-direction: column; gap: .25rem; font-size: var(--rb-size-note); }
  select, input { min-height: 2.75rem; padding: .3rem .5rem; min-width: 10rem;
    font: inherit; border: 1px solid var(--rb-line); border-radius: var(--rb-radius);
    background: var(--rb-surface); color: inherit; }
  input::placeholder { color: var(--rb-faint); opacity: 1; }
  :focus-visible { outline: 3px solid var(--rb-accent); outline-offset: 2px; }
  h1 { font-family: var(--rb-display); font-size: var(--rb-size-title); letter-spacing: var(--rb-track-display);
    margin: -1.5rem -1.5rem 1rem; padding: .75rem 1.5rem;
    background: var(--rb-ink); color: var(--rb-surface); }
  h1 .mark { font-size: var(--rb-size-heading); color: var(--rb-mark); }
  h2 { font-family: var(--rb-display); font-size: var(--rb-size-heading); letter-spacing: var(--rb-track-display); margin: 1.5rem 0 .5rem; }
  .cards { display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0;
    min-height: 4.3rem; }
  .card { border: 1px solid var(--rb-line); border-radius: var(--rb-radius);
    padding: .9rem 1.1rem; min-width: 110px; background: var(--rb-surface); }
  button.card { font: inherit; color: inherit; text-align: left; cursor: pointer; min-height: 2.75rem; }
  button.card:hover { border-color: var(--rb-line-hi); background: var(--rb-hover); }
  button.card:active { background: var(--rb-pressed); }
  button.card.active, .views button.active { border-color: var(--rb-accent);
    box-shadow: 0 0 0 2px var(--rb-ring); }
  button.card.active .label, .views button.active { font-weight: 700; }
  .card .value { font-size: var(--rb-size-value); font-weight: 700; display: block; }
  .card-hint { display: block; margin-top: .35rem; color: var(--rb-muted);
    font-size: var(--rb-size-note); line-height: var(--rb-leading-body); }
  .label { color: var(--rb-muted); font-size: var(--rb-size-caption); letter-spacing: var(--rb-track-label); }
  .legend { background: var(--rb-surface); border: 1px solid var(--rb-line);
    border-radius: var(--rb-radius); padding: .6rem 1.1rem; margin: 0 0 1rem; }
  .legend > summary { cursor: pointer; font-weight: 600; min-height: 2.75rem;
    padding: .35rem 0; display: flex; align-items: center; }
__STATUS_CSS__
  .table-scroll { overflow-x: auto; position: relative; min-height: 6rem; }
  .table-scroll[aria-busy="true"]::after {
    content: "Loading…"; position: fixed; inset: auto 1rem 1rem auto; padding: .5rem 1rem;
    border-radius: var(--rb-radius); background: var(--rb-veil);
    font-size: var(--rb-size-note); color: var(--rb-surface); font-weight: 600;
  }
  .visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); clip-path: inset(50%); white-space: nowrap; border: 0; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem;
    font-size: var(--rb-size-cell); background: var(--rb-surface); }
  th, td { border-bottom: 1px solid var(--rb-line); padding: .3rem .5rem; text-align: left;
    overflow-wrap: anywhere; }
  th { background: var(--rb-sunken); white-space: nowrap; font-weight: 600;
    position: sticky; top: 0; z-index: 1; }
  tbody tr:hover { background: var(--rb-hover); }
  td.va, code { font-family: var(--rb-mono); }
  td.va { white-space: nowrap; }
  #dashboard-error { color: var(--rb-note-ink); background: var(--rb-note-bg);
    border: 1px solid var(--rb-note-ink); border-radius: var(--rb-radius);
    padding: .6rem .8rem; margin: .75rem 0; }
  #empty-fn, #empty-targets, #boot-action { color: var(--rb-faint); margin: 1rem 0; }
  #results-hint {
    color: var(--rb-faint); font-size: var(--rb-size-note); margin: .25rem 0 .5rem; }
  #filter-actions, #show-more-wrap, #retry-bar { margin: .35rem 0 .75rem; }
  .btn { min-height: 2.75rem; padding: .3rem .75rem; border: 1px solid var(--rb-line);
    border-radius: var(--rb-radius); background: var(--rb-surface);
    color: inherit; font: inherit; cursor: pointer; }
  .btn:hover:not(:disabled) { border-color: var(--rb-line-hi); background: var(--rb-hover); }
  .btn:active:not(:disabled) { background: var(--rb-pressed); }
  button:disabled { background: var(--rb-pressed); color: var(--rb-faint); cursor: not-allowed; }
  select:disabled, input:disabled { color: var(--rb-faint); background: var(--rb-pressed); }
  .views { display: flex; flex-wrap: wrap; gap: .35rem; margin: .75rem 0 .25rem; }
  .views .btn { padding: .3rem .85rem; }
  .link-button { background: none; border: none; padding: .3rem 0; min-height: 2.75rem;
    color: var(--rb-accent); text-decoration: underline; font: inherit; cursor: pointer; }
  .link-button:hover { color: var(--rb-accent-hi); }
  @media (max-width: 40rem) {
    body { margin: 1rem; }
    h1 { margin: -1rem -1rem 1rem; padding: .75rem 1rem; }
    .table-scroll { max-height: 60vh; overflow-y: auto; }
    h1 { position: sticky; top: 0; z-index: 1; }
    /* The sticky title bar covers the top of whatever scrolls under it,
       including a keyboard-focused row inside .table-scroll. Keep focused
       content clear of it in both scrollers (WCAG 2.4.11 Focus Not Obscured). */
    html { scroll-padding-top: 6rem; }
    .table-scroll { scroll-padding-top: 6rem; }
    select, input { min-width: 0; width: 100%; }
    .filters > div { flex: 1 1 100%; }
    .card { min-width: 0; flex: 1 1 6rem; padding: .4rem .6rem; }
    .views .btn { flex: 1 1 auto; text-align: center; }
  }
  @media (forced-colors: active) {
    button.card.active, .views button.active {
      border: 2px solid Highlight;
      box-shadow: none;
    }
    :focus-visible { outline-color: Highlight; }
    #dashboard-error { border-color: CanvasText; color: CanvasText; background: Canvas; }
    .table-scroll[aria-busy="true"]::after {
      background: Canvas;
      color: CanvasText;
      border: 1px solid CanvasText;
    }
__STATUS_FORCED__
  }
  tbody tr { content-visibility: auto; contain-intrinsic-size: auto 2.2rem; }
</style>
<noscript><style>#boot-status{display:none}</style></noscript>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<main id="main" tabindex="-1">
<h1><span class="mark" aria-hidden="true">0x</span> Rebrew coverage</h1>
<p id="boot-status" role="status">Loading coverage…</p>
<p id="boot-action" hidden></p>
<noscript><p id="no-script">The dashboard needs JavaScript to load coverage data.
  Enable it for this page, then reload.</p></noscript>
<div id="empty-targets" hidden><span id="no-targets" role="status">No readable targets. Check project inputs or the selected snapshots, then Reload.</span> <span><button type="button" id="empty-r-targets" class="link-button">Reload</button>.</span></div>
<div id="views" class="views" hidden role="tablist" aria-label="Coverage views">
<button type="button" role="tab" id="tab-functions" data-view="functions"
  aria-controls="view-functions" class="btn active" aria-selected="true" tabindex="0">Functions</button>
<button type="button" class="btn" role="tab" id="tab-sections" data-view="sections"
  aria-controls="view-sections" aria-selected="false" tabindex="-1">Sections</button>
<button type="button" class="btn" role="tab" id="tab-globals" data-view="globals"
  aria-controls="view-globals" aria-selected="false" tabindex="-1">Globals</button>
<button type="button" class="btn" role="tab" id="tab-history" data-view="history"
  aria-controls="view-history" aria-selected="false" tabindex="-1">History</button>
</div>
<div id="controls" class="filters" hidden role="group" aria-label="Coverage filters">
<div>
<label for="target">Target</label>
<select id="target" disabled></select>
</div>
<div id="filter-status">
<label for="status">Status</label>
<select id="status" disabled><option value="">any</option></select>
</div>
<div id="filter-module">
<label for="module">Module</label>
<select id="module" disabled><option value="">any</option></select>
</div>
<div id="filter-q">
<label for="q">Search name, symbol, or address</label>
<input id="q" type="search" size="24" placeholder="e.g. WinMain or 0x401000" autocomplete="off">
</div>
<div id="filter-gq" hidden>
<label for="gq">Search name or address</label>
<input id="gq" type="search" size="24" disabled placeholder="e.g. g_flag or 0x401000" autocomplete="off">
</div>
<div id="filter-hq" hidden>
<label for="hq">Search name, address, or status</label>
<input id="hq" type="search" size="24" disabled placeholder="e.g. WinMain or 0x401000" autocomplete="off">
</div>
</div>
<div id="filter-actions" hidden>
<button type="button" class="btn" id="clear-filters">Clear filters</button>
</div>
<section id="summary" aria-labelledby="summary-heading" aria-busy="false" hidden>
<h2 id="summary-heading">Function coverage</h2>
<div class="cards" id="cards" role="group" aria-label="Function coverage metrics"></div>
<details id="status-reference" class="legend" hidden><summary>Status reference</summary><dl id="status-reference-list"></dl></details>
</section>
<p class="visually-hidden" id="results-status" role="status" aria-live="polite"></p>
<p id="dashboard-error" role="alert" hidden></p>
<div id="retry-bar" role="group" aria-label="Reload and retry">
<button type="button" class="btn" id="reload" hidden>Reload</button>
<button type="button" class="btn" id="retry-summary" hidden>Retry summary</button>
<button type="button" class="btn" id="retry-functions" hidden>Retry functions</button>
<button type="button" class="btn" id="retry-view" hidden>Retry</button>
</div>
<div id="view-functions" role="tabpanel" tabindex="-1" aria-labelledby="tab-functions">
<h2 class="visually-hidden">Functions</h2>
<p id="results-hint" hidden></p>
<div id="empty-fn" hidden><span id="empty-state" role="status"></span> <span id="empty-fn-action"></span></div>
<div id="results" class="table-scroll" tabindex="0" role="region"
  aria-label="Function results" aria-busy="false" hidden>
<table id="rows"><caption class="visually-hidden">Functions matching the selected filters</caption><thead><tr>
  <th scope="col">VA</th><th scope="col">Name</th><th scope="col">Symbol</th>
  <th scope="col">Size</th><th scope="col">Status</th>
  <th scope="col">Module</th><th scope="col">Files</th>
</tr></thead><tbody></tbody></table>
</div>
<div id="show-more-wrap" hidden>
<button type="button" class="btn" id="show-more">Show more functions</button>
</div>
</div>
<div id="view-sections" role="tabpanel" tabindex="-1" aria-labelledby="tab-sections" hidden></div>
<div id="view-globals" role="tabpanel" tabindex="-1" aria-labelledby="tab-globals" hidden></div>
<div id="view-history" role="tabpanel" tabindex="-1" aria-labelledby="tab-history" hidden></div>
</main>
<script src="__APP_JS_URL__" defer fetchpriority="high"></script>
<script>__BOOT_GUARD_JS__</script>
</body>
</html>
"""

APP_JS = APP_JS.replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)


def _squeeze_script_spaces(source: str) -> str:
    """Drop spaces a tokenizer never needs, outside strings and regex literals.

    Runs on the comment-stripped, dedented copy. A space goes only when a
    punctuation neighbor on either side separates the tokens already, so
    ``a = b`` shrinks but ``return x``, ``typeof x`` and ``a instanceof b``
    keep theirs. String contents pass through byte for byte. A ``/`` opens
    a regex literal only where an operand cannot precede it (after an
    operator or opener, never after an identifier, number, ``)`` or ``]``,
    which make it division); inside a character class a ``/`` is content.
    Newlines stay: they are what ASI needs where a statement has no ``;``.
    """
    out: list[str] = []
    prev = ""
    mode = ""
    index = 0
    while index < len(source):
        char = source[index]
        if mode:
            out.append(char)
            if char == "\\" and index + 1 < len(source):
                out.append(source[index + 1])
                index += 2
                continue
            if mode == "regex" and char == "[":
                mode = "class"
            elif mode == "class" and char == "]":
                mode = "regex"
            elif char == mode or (mode == "regex" and char == "/"):
                mode = ""
                prev = char
            index += 1
            continue
        if char in "'\"":
            # A quote right after ``return``/``typeof`` still opens a string;
            # only a quote after an operand is a string too, so every quote
            # outside a regex opens one here.
            mode = char
        elif char == "/" and not (prev.isalnum() or prev in "_$)]"):
            mode = "regex"
        elif char == " ":
            nxt = source[index + 1] if index + 1 < len(source) else ""
            if prev in "(,=:[!&|?{;+-*%<>^~" or nxt in "),;}]":
                index += 1
                continue
            if (prev.isalnum() or prev in "_$") and nxt in "+-*%=<>!&|?:.,":
                # Not ``/``: after a keyword (``return /re/``) it opens a
                # regex, and the space is the separation that says so.
                index += 1
                continue
            if prev in "+-*/%=<>!&|?:." and nxt and (nxt.isalnum() or nxt in "_$'\"/"):
                index += 1
                continue
        out.append(char)
        if not char.isspace():
            prev = char
        index += 1
    return "".join(out)


def script_for_wire(source: str) -> str:
    """Drop comments and leading whitespace from a script every cold load downloads.

    The comments document the client for the people editing it. A browser
    never reads them, and they still cost the compressed body that gates
    interactivity. A line that is only a comment is removed. For a comment
    after code, only the trailing ``// ...`` is cut, and only when it sits
    outside any string: the client contains no ``//`` inside a string
    literal, and a test pins the wire copy still parses under bun. Leading
    whitespace is indentation the browser ignores, so each kept line is
    dedented; that stays safe only while the client has no template
    literal (a backtick would make leading space part of a string), which
    is why a backtick refuses the transform instead of silently changing
    a string's bytes. Spaces next to punctuation go the same way (see
    ``_squeeze_script_spaces``), and so does the newline after a line
    ending in ``;``, ``{`` or ``,``: the statement or block already ended
    there, so ASI never needed it. Newlines elsewhere stay.
    """
    kept: list[str] = []
    for line in source.splitlines():
        if line.lstrip().startswith("//"):
            continue
        marker = line.find("//")
        dedented = (line[:marker].rstrip() if marker >= 0 else line).lstrip()
        # Blank separators between functions are source layout only; the
        # wire copy joins statements with newlines it already carries.
        if dedented:
            kept.append(_squeeze_script_spaces(dedented))
    if chr(96) in "\n".join(kept):
        raise ValueError("script_for_wire: template literal would make dedenting unsafe")
    if not kept:
        wire = ""
    else:
        parts: list[str] = [kept[0]]
        prev = kept[0]
        for line in kept[1:]:
            if not prev.endswith((";", "{", ",")):
                parts.append("\n")
            parts.append(line)
            prev = line
        wire = "".join(parts)
    if source.endswith("\n"):
        return wire + "\n"
    return wire


VIEWS_JS = """
// The status meanings ride this chunk: the closed Status reference is never
// first paint, so their bytes stay out of the cold entry flight. The core
// reads them off globalThis once the chunk lands (first intent or tab).
globalThis.STATUS_REFERENCE = __STATUS_REFERENCE__;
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
  if (viewController) viewController.abort();
  clearTimeout(historySearchTimer);
  updateFilterActions();
  historySearchTimer = setTimeout(() => {
    resetHistoryPaging();
    loadHistoryWhenReady();
  }, 200);
}
function scheduleGlobalsSearch() {
  viewLoaded.globals = false;
  if (viewController) viewController.abort();
  clearTimeout(globalsSearchTimer);
  updateFilterActions();
  globalsSearchTimer = setTimeout(() => {
    resetGlobalsPaging();
    loadGlobalsWhenReady();
  }, 200);
}
function bindLazySearches() {
  const gqInput = $("gq");
  gqInput.oninput = scheduleGlobalsSearch;
  gqInput.onkeydown = (ev) => {
    if (ev.key === "Enter") {
      clearTimeout(globalsSearchTimer);
      resetGlobalsPaging();
      loadGlobalsWhenReady();
    } else if (ev.key === "Escape" && gqInput.value) {
      if (ev.preventDefault) ev.preventDefault();
      gqInput.value = "";
      clearTimeout(globalsSearchTimer);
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
      clearTimeout(historySearchTimer);
      resetHistoryPaging();
      loadHistoryWhenReady();
    } else if (ev.key === "Escape" && hqInput.value) {
      if (ev.preventDefault) ev.preventDefault();
      hqInput.value = "";
      clearTimeout(historySearchTimer);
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
  "view-sections": "<h2 class='visually-hidden'>Sections</h2><p id='sections-hint' hidden></p><div id='empty-sections' hidden><span id='sections-empty' role='status'>No section stats for this target yet. Check the target binary, then Reload.</span> <span><button type='button' id='empty-r-sections' class='link-button'>Reload</button>.</span></div><div id='sections-results' class='table-scroll' tabindex='0' role='region' aria-label='Section results' aria-busy='false' hidden></div>",
  "view-globals": "<h2 class='visually-hidden'>Globals</h2><p id='globals-hint' hidden></p><div id='empty-gq' hidden><span id='globals-empty' role='status'></span> <span id='empty-gq-action'></span></div><div id='globals-results' class='table-scroll' tabindex='0' role='region' aria-label='Global results' aria-busy='false' hidden></div><div id='globals-show-more-wrap' hidden><button type='button' class='btn' id='show-more-globals'>Show more globals</button></div>",
  "view-history": "<h2 class='visually-hidden'>Status history</h2><p id='history-hint' hidden></p><div id='empty-hq' hidden><span id='history-empty' role='status'>No status changes recorded for this target yet. Comparisons record history, then Reload.</span> <span id='empty-hq-action'></span></div><div id='history-results' class='table-scroll' tabindex='0' role='region' aria-label='History results' aria-busy='false' hidden></div><div id='history-show-more-wrap' hidden><button type='button' class='btn' id='show-more-history'>Show more history</button></div>",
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
      + "#globals-hint,#history-hint,#sections-hint{color:__FAINT_COLOR__;font-size:0.9375rem;margin:.25rem 0 .5rem}"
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
  // in one synchronous join-and-layout task. Ride the same 50-row slices
  // (with the caller's stale probe) as the paged views instead.
  body.innerHTML = "";
  const done = await appendRows(body, rows, sectionRowHtml,
    options && options.stale, () => {});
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
    action.innerHTML = "<button type='button' id='empty-clear-hq' class='link-button'>Clear search</button> or try another query.";
    bindEmptyClear("empty-clear-hq", "hq");
  } else {
    el.textContent = "No status changes recorded for this target yet. Comparisons record history, then Reload.";
    action.innerHTML = "<button type='button' id='empty-r-history' class='link-button'>Reload</button>.";
  }
}
function setGlobalsEmptyMessage() {
  const el = $("globals-empty");
  const action = $("empty-gq-action");
  if (filtersActive("globals")) {
    el.textContent = "No globals match this search.";
    action.innerHTML = "<button type='button' id='empty-clear-gq' class='link-button'>Clear search</button> or try another query.";
    bindEmptyClear("empty-clear-gq", "gq");
  } else {
    el.textContent = "No globals recorded for this target yet. Register globals in data metadata, then Reload.";
    action.innerHTML = "<button type='button' id='empty-r-gq' class='link-button'>Reload</button>.";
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
  if (viewController) viewController.abort();
  viewController = new AbortController();
  const { signal } = viewController;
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
  clearTimeout(globalsSearchTimer);
  const t = $("target").value; if (!t) return;
  const seq = ++viewSeq;
  if (viewController) viewController.abort();
  viewController = new AbortController();
  const { signal } = viewController;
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
  clearTimeout(historySearchTimer);
  const t = $("target").value; if (!t) return;
  const seq = ++viewSeq;
  if (viewController) viewController.abort();
  viewController = new AbortController();
  const { signal } = viewController;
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
Object.assign(globalThis, { loadSections, loadGlobals, loadHistory, scheduleGlobalsSearch, scheduleHistorySearch });
"""


#: The Sections/Globals/History chunk ``/views.js`` sends: the loaders the
#: Functions first paint never calls, split out so their bytes stay out of
#: the initial congestion window. Imported on first use; its loaders assign
#: themselves onto ``globalThis`` for the classic core script to call.
VIEWS_JS = (
    VIEWS_JS.replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)
    .replace("__STATUS_REFERENCE__", STATUS_REFERENCE_JS)
    .replace("__FAINT_COLOR__", TOKENS["faint"])
    # Single-quoted family names: the stack's double quotes would end the
    # double-quoted JS string it rides in.
    .replace(
        "__MONO_STACK__",
        ",".join(
            "'" + name.strip('"') + "'" if name.startswith('"') else name
            for name in (part.strip() for part in TOKENS["mono"].split(","))
        ),
    )
)
VIEWS_JS_WIRE = script_for_wire(VIEWS_JS)
VIEWS_JS_BYTES = VIEWS_JS_WIRE.encode("utf-8")
VIEWS_JS_VERSION = hashlib.sha256(VIEWS_JS_BYTES).hexdigest()[:16]
VIEWS_JS_ETAG = f'"{VIEWS_JS_VERSION}"'
VIEWS_JS_URL = f"/views.js?v={VIEWS_JS_VERSION}"

#: What ``/app.js`` sends. ``APP_JS`` keeps the comments the tests and the
#: bun harness execute against; the wire copy is the same program without
#: the lines a browser cannot use.
APP_JS = APP_JS.replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
APP_JS_WIRE = script_for_wire(APP_JS)
APP_JS_BYTES = APP_JS_WIRE.encode("utf-8")
APP_JS_VERSION = hashlib.sha256(APP_JS_BYTES).hexdigest()[:16]
APP_JS_ETAG = f'"{APP_JS_VERSION}"'
BOOT_GUARD_JS_BYTES = script_for_wire(BOOT_GUARD_JS).encode("utf-8")
#: ``script-src`` source expression for the inline guard, so the shell keeps a
#: strict policy while carrying the guard instead of fetching it.
BOOT_GUARD_HASH = (
    "sha256-" + base64.b64encode(hashlib.sha256(BOOT_GUARD_JS_BYTES).digest()).decode()
)
#: Content-hashed so the shell can cache each client immutable.
APP_JS_URL = f"/app.js?v={APP_JS_VERSION}"
#: Every request a cold load makes for the document and its clients, in
#: document order.  Their wire bytes share one initial congestion window.
ENTRY_PATHS = ("/", APP_JS_URL)
#: The mark, served rather than inlined. A percent-encoded data URI is 443 B
#: of near-incompressible payload in the document that has to fit the initial
#: congestion window, and a tab icon is not first paint: linked, it costs the
#: cold flight nothing.
FAVICON_SVG_BYTES = FAVICON_SVG.encode("utf-8")
FAVICON_VERSION = hashlib.sha256(FAVICON_SVG_BYTES).hexdigest()[:16]
FAVICON_ETAG = f'"{FAVICON_VERSION}"'
#: Carries the same content hash the client does. The browser asks for the
#: icon on every load, and ``private, no-cache`` made that a revalidation
#: round trip per page; hashed, it is immutable and fetched once.
#: The shell marks it ``fetchpriority="low"`` because it is discovered in the
#: head beside the two entry assets and the preloaded bootstrap, all four on
#: the one cold connection: an unprioritized icon queues with the resources
#: that paint and spends its 324 raw bytes and ~600 B of header reserve on
#: the initial window ahead of them. Precompressed like the entry assets
#: (324 B raw -> 188 B br / 226 B zstd / 232 B gzip): the immutable URL is
#: fetched once, so the negotiated-encoding cache variants cost no repeat
#: transfer, and the first fetch rides the same cold connection smaller.
FAVICON_URL = f"{FAVICON_PATH}?v={FAVICON_VERSION}"
#: The share card rides the same content-hashed serving as the mark: a
#: crawler fetches it once, and a token retune is a new URL. Precompressed
#: like the mark: 644 B raw -> 252 B br / 306 B zstd / 307 B gzip.
SOCIAL_SVG_BYTES = SOCIAL_SVG.encode("utf-8")
SOCIAL_VERSION = hashlib.sha256(SOCIAL_SVG_BYTES).hexdigest()[:16]
SOCIAL_ETAG = f'"{SOCIAL_VERSION}"'
SOCIAL_URL = f"{SOCIAL_PATH}?v={SOCIAL_VERSION}"


# The heading carries the same ink title band the report pages open on, bled to
# the page edge by the negative margin that matches ``body``'s own inset, so the
# two HTML surfaces read as one tool.  Its padding matches the report header's.
# The shell links the content-hashed URL, so only that URL is cached immutable.
# One forced-colors rule suffices: every mark carries the shared ``st`` class.
INDEX_HTML = INDEX_HTML.replace("__STATUS_CSS__", status_text_css("  ")).replace(
    "__STATUS_FORCED__", "    .st { color: CanvasText; font-weight: 700; }"
)
# Token references resolve to their theme values, so the shell is one file.
INDEX_HTML = inline(INDEX_HTML)
INDEX_HTML = (
    INDEX_HTML.replace("__APP_JS_URL__", APP_JS_URL)
    .replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
    .replace("__BOOT_GUARD_JS__", script_for_wire(BOOT_GUARD_JS))
    .replace("__FAVICON__", FAVICON_URL)
    # Browser chrome rides the ink token like the report head and the
    # favicon chip: a retune of ``ink`` moves the tab with the title band
    # instead of leaving a stale literal behind.
    .replace("__THEME_COLOR__", TOKENS["ink"])
)
_style_start = INDEX_HTML.index("<style>") + len("<style>")
_style_end = INDEX_HTML.index("</style>")
# Served markup drops the source template's inter-tag line breaks: the shell
# is one of the two cold-flight entry assets, and every source newline is
# paid on the wire. Only whitespace between a ``>`` and the next ``<`` goes,
# never inside text (``0x</span> Rebrew``, the noscript note, control help
# text), so rendered text and layout are unchanged -- whitespace-only text
# between block or flex items collapses away either way. The template above
# keeps its line breaks for the reader; only INDEX_HTML is squeezed.
_BODY_WS_RE = re.compile(r">\s*\n\s*<")
_first_body_ws = _BODY_WS_RE.search(INDEX_HTML, _style_end)
assert _first_body_ws is not None  # the template breaks lines after the style
_body_start = _first_body_ws.start() + 1
# The head segment outside the style pays the same break tax: its inter-tag
# newlines sit before _style_start, outside the body squeeze's span, so
# squeeze them here too. The style segment itself is whitespace-significant
# (descendant combinators), so it keeps squeeze_css's joined copy.
INDEX_HTML = (
    _BODY_WS_RE.sub("><", INDEX_HTML[:_style_start])
    + squeeze_css(
        " ".join(
            line.strip()
            for line in INDEX_HTML[_style_start:_style_end].splitlines()
            if line.strip()
        )
    )
    + _BODY_WS_RE.sub("><", INDEX_HTML[_style_end:])
)
del _style_start, _style_end, _body_start, _first_body_ws
INDEX_HTML_BYTES = INDEX_HTML.encode("utf-8")
INDEX_ETAG = '"' + hashlib.sha256(INDEX_HTML_BYTES).hexdigest()[:16] + '"'
CACHE_REVALIDATE = "private, no-cache"
CACHE_IMMUTABLE = "private, max-age=31536000, immutable"


#: The entry assets compress at max effort (zstd 19 runs at MB/s), which cost
#: ~10 ms of import time on every `rebrew` invocation because CLI composition
#: imports this module for every command.  Build them on the first request that
#: serves an asset instead; the server is the only caller.
@lru_cache(maxsize=1)
def index_html_zstd() -> bytes:
    """Zstd-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "zstd") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def index_html_br() -> bytes:
    """Brotli-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "br") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def index_html_gzip() -> bytes:
    """Gzip-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "gzip") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def app_js_zstd() -> bytes:
    """Zstd-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "zstd") or APP_JS_BYTES


@lru_cache(maxsize=1)
def app_js_br() -> bytes:
    """Brotli-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "br") or APP_JS_BYTES


@lru_cache(maxsize=1)
def app_js_gzip() -> bytes:
    """Gzip-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "gzip") or APP_JS_BYTES


@lru_cache(maxsize=1)
def views_js_zstd() -> bytes:
    """Zstd-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "zstd") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def views_js_br() -> bytes:
    """Brotli-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "br") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def views_js_gzip() -> bytes:
    """Gzip-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "gzip") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def favicon_zstd() -> bytes:
    """Zstd-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "zstd") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def favicon_br() -> bytes:
    """Brotli-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "br") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def favicon_gzip() -> bytes:
    """Gzip-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "gzip") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def social_zstd() -> bytes:
    """Zstd-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "zstd") or SOCIAL_SVG_BYTES


@lru_cache(maxsize=1)
def social_br() -> bytes:
    """Brotli-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "br") or SOCIAL_SVG_BYTES


@lru_cache(maxsize=1)
def social_gzip() -> bytes:
    """Gzip-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "gzip") or SOCIAL_SVG_BYTES


__all__ = [
    "APP_JS",
    "APP_JS_BYTES",
    "APP_JS_ETAG",
    "APP_JS_URL",
    "APP_JS_VERSION",
    "APP_JS_WIRE",
    "BOOT_GUARD_HASH",
    "BOOT_GUARD_JS",
    "BOOT_GUARD_JS_BYTES",
    "CACHE_IMMUTABLE",
    "CACHE_REVALIDATE",
    "ENTRY_PATHS",
    "FAVICON_ETAG",
    "FAVICON_PATH",
    "FAVICON_SVG",
    "FAVICON_SVG_BYTES",
    "FAVICON_URL",
    "FAVICON_VERSION",
    "INDEX_ETAG",
    "INDEX_HTML",
    "INDEX_HTML_BYTES",
    "SOCIAL_ETAG",
    "SOCIAL_PATH",
    "SOCIAL_SVG",
    "SOCIAL_SVG_BYTES",
    "SOCIAL_URL",
    "SOCIAL_VERSION",
    "STATUS_REFERENCE_JS",
    "VIEWS_JS",
    "VIEWS_JS_BYTES",
    "VIEWS_JS_ETAG",
    "VIEWS_JS_URL",
    "VIEWS_JS_VERSION",
    "VIEWS_JS_WIRE",
    "ZONELESS_INSTANT_RE",
    "app_js_br",
    "app_js_gzip",
    "app_js_zstd",
    "favicon_br",
    "favicon_gzip",
    "favicon_zstd",
    "index_html_br",
    "index_html_gzip",
    "index_html_zstd",
    "script_for_wire",
    "social_br",
    "social_gzip",
    "social_zstd",
    "views_js_br",
    "views_js_gzip",
    "views_js_zstd",
]
