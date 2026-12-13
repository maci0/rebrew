import assert from "node:assert/strict";

import { installStubDom, loadApp } from "./dashboard_dom.mjs";

installStubDom({ hidden: false, title: "Rebrew coverage dashboard" });

const summary = {
	function_stats: {
		total: 1,
		by_status: { EXACT: 1 },
		by_module_counts: { game: 1 },
	},
	coverage_pct: 100,
	identified_pct: 100,
};
const functionPage = {
	count: 1,
	total: 2,
	functions: [
		["0x00401000", "WinMain", "_WinMain", 16, "EXACT", "game", "game/main.c"],
	],
};

const requested = [];
const requestedUrls = [];
const functionOffsets = [];
let functionsFail = false;
let sectionsFail = false;
globalThis.fetch = async (path) => {
	const url = new URL(path, "http://127.0.0.1:8000");
	requested.push(url.pathname);
	requestedUrls.push(path);
	if (url.pathname === "/api/functions") {
		functionOffsets.push(url.searchParams.get("offset"));
	}
	if (
		(url.pathname === "/api/functions" && functionsFail) ||
		(url.pathname === "/api/sections" && sectionsFail)
	) {
		return {
			ok: false,
			status: 500,
			json: async () => ({ error: "database error" }),
		};
	}
	const body =
		url.pathname === "/api/bootstrap"
			? { targets: ["a.exe"], summary, functions: functionPage }
			: url.pathname === "/api/summary"
				? summary
				: url.pathname === "/api/functions"
					? functionPage
					: url.pathname === "/api/history"
						? url.searchParams.get("q") === "nope"
							? { total: 0, history: [] }
							: {
									total: 1,
									history: [
										[
											"0x401000",
											"func_a",
											"STUB",
											"EXACT",
											"2026-01-01T00:00:00Z",
										],
									],
								}
						: {
								sections: [
									[".text", 64, 66, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
								],
							};
	return { ok: true, json: async () => body };
};

document.getElementById("target").value = "a.exe";

const { start, setView, loadSections, loadHistory } = await loadApp([
	"start",
	"setView",
	"loadSections",
	"loadHistory",
]);
await start();

const el = (id) => document.getElementById(id);
const countFunctions = () =>
	requested.filter((p) => p === "/api/functions").length;

// Enter must fetch once. A search event after keydown could issue a duplicate and cancel
// the first request.
assert.equal(
	typeof el("q").onsearch,
	"undefined",
	"the search box has no second `search` binding to double-fetch through",
);
const before = countFunctions();
el("q").value = "Win";
el("q").oninput();
el("q").onkeydown({ key: "Enter" });
await new Promise((resolve) => setTimeout(resolve, 400));
assert.equal(
	countFunctions(),
	before + 1,
	"Enter in the search box fetches the page once",
);

// Apply filter changes immediately. A pending search debounce must not repeat the request
// for identical filters.
const beforeStatus = countFunctions();
el("q").value = "WinMain";
el("q").oninput();
el("status").value = "EXACT";
el("status").onchange();
await new Promise((resolve) => setTimeout(resolve, 400));
assert.equal(
	countFunctions(),
	beforeStatus + 1,
	"an immediate filter change cancels the pending search",
);

el("q").value = "Other";
el("q").oninput();
await el("show-more").onclick();
assert.equal(
	functionOffsets.at(-1),
	"0",
	"Show more during a pending search starts the new query at its first page",
);

// A failed load clears the panel, Show more, and its paging hint. The banner gives the
// reason and retry.
functionsFail = true;
setView("globals");
await new Promise((resolve) => setImmediate(resolve));
setView("functions");
el("status").value = "EXACT";
el("status").onchange();
await new Promise((resolve) => setImmediate(resolve));
assert.equal(
	el("show-more-wrap").hidden,
	true,
	"Show more is gone after the failure",
);
assert.equal(
	el("results-hint").hidden,
	true,
	"the hint pointing at Show more is cleared with it",
);
assert.match(el("dashboard-error").textContent, /Retry functions/);
assert.equal(el("retry-functions").hidden, false, "the retry is offered");
// Clicking Retry functions names its wait on the button itself, like
// Reload and Show more, instead of only greying out: the shell carries
// the label text the stub starts without.
el("retry-functions").textContent = "Retry functions";
await el("retry-functions").onclick();
assert.equal(
	el("retry-functions").disabled,
	false,
	"Retry functions re-enables after the click",
);
assert.equal(
	el("retry-functions").textContent,
	"Retry functions",
	"a failed retry keeps its label for the next click",
);
assert.equal(
	el("retry-functions").hidden,
	false,
	"Retry functions is offered again after it fails",
);

// Unpaged Sections shares this message path. Clear its hint on failure to avoid reporting
// absent rows. Call the second load directly because loaded views are cached.
setView("sections");
await new Promise((resolve) => setImmediate(resolve));
assert.match(el("sections-hint").textContent, /Showing 1 section/);
sectionsFail = true;
await loadSections();
assert.equal(el("sections-results").hidden, true, "the section table is gone");
assert.equal(
	el("sections-hint").hidden,
	true,
	"its stale count hint is cleared",
);
assert.match(el("dashboard-error").textContent, /Retry sections/);
assert.equal(el("retry-view").hidden, false, "the retry is offered");

// History search: the box sends q, and a miss offers Clear search naming
// the history search rather than the unfiltered Reload copy.
el("hq").value = "func_a";
setView("history");
await new Promise((resolve) => setImmediate(resolve));
assert.ok(
	requestedUrls.some(
		(p) => p.startsWith("/api/history") && p.includes("q=func_a"),
	),
	"history load sends q",
);
el("hq").oninput();
await new Promise((resolve) => setTimeout(resolve, 250));
assert.ok(
	requestedUrls.some(
		(p) => p.startsWith("/api/history") && p.includes("q=func_a"),
	),
	"typing in the history box reloads with q",
);
// A filtered miss: the stub returns its one row, so clear through loadHistory
// with a query the stub still answers empty via its total — render the miss
// through the same empty-message path by loading with no matching stub row.
el("hq").value = "nope";
await loadHistory();
assert.match(
	el("history-empty").textContent,
	/No history entries match this search/,
);
assert.match(el("empty-hq-action").innerHTML, /Clear search/);
assert.doesNotMatch(el("empty-hq-action").innerHTML, /empty-r-history/);
