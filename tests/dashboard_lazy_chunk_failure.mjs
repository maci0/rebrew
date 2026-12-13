import assert from "node:assert/strict";

import { installStubDom, loadApp } from "./dashboard_dom.mjs";

// Core-only source (no /views.js chunk concatenated): the dynamic import
// of the chunk must fail visibly, with a Retry, and Functions must keep
// working. bun/node resolve import("/views.js?...") against the filesystem
// root and reject, which is exactly the download-failure path.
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
	total: 1,
	functions: [
		["0x00401000", "WinMain", "WinMain", 16, "EXACT", "game", "game/foo.c"],
	],
};

globalThis.fetch = async (path) => {
	const url = new URL(path, "http://127.0.0.1:8000");
	const body =
		url.pathname === "/api/bootstrap"
			? { targets: ["a.exe"], summary, functions: functionPage }
			: url.pathname === "/api/summary"
				? summary
				: url.pathname === "/api/functions"
					? functionPage
					: {};
	return { ok: true, json: async () => body };
};

document.getElementById("target").value = "a.exe";

const { start, setView, loadGlobalsWhenReady, loadHistoryWhenReady } =
	await loadApp([
		"start",
		"setView",
		"loadGlobalsWhenReady",
		"loadHistoryWhenReady",
	]);
await start();

// Functions painted from bootstrap without the chunk.
assert.match(document.getElementById("rows").innerHTML, /WinMain/);

// The status meanings ride the chunk too: core-only, the disclosure shows
// a loading row on the cold flight (no eager download), and opening it is
// the intent that fetches the chunk and surfaces the failure note instead
// of silently staying empty.
assert.match(
	document.getElementById("status-reference-list").innerHTML,
	/<dt>Status meanings<\/dt><dd>Loading…<\/dd>/,
	"status reference waits on intent, not the cold flight",
);
document.getElementById("status-reference").ontoggle({ newState: "open" });
await new Promise((resolve) => setTimeout(resolve, 50));
assert.match(
	document.getElementById("status-reference-list").innerHTML,
	/<dt>Status meanings<\/dt><dd>Failed to load\./,
	"status reference failure is visible",
);

// The note's Reload is a control, not prose: it rides the same empty-r-
// delegation as every sibling empty state, so clicking it reloads.
assert.match(
	document.getElementById("status-reference-list").innerHTML,
	/<button id='empty-r-ref' class='link-button'>Reload dashboard<\/button>/,
	"status reference failure offers a working Reload",
);

// Switching to Globals surfaces the chunk failure instead of a blank view.
setView("globals");
// The import is in flight: the empty shell panel names the wait instead of
// sitting blank (a quick tap never warmed the chunk on hover/focus).
assert.match(
	document.getElementById("view-globals").innerHTML,
	/Loading globals…/,
	"first switch paints a loading line while the chunk downloads",
);
await new Promise((resolve) => setTimeout(resolve, 50));
const error = document.getElementById("dashboard-error");
assert.equal(error.hidden, false, "chunk failure is announced");
assert.match(error.textContent, /Globals could not be loaded/);
assert.match(error.textContent, /script failed to download/);
// The painted wait clears on failure, so it cannot sit stale under the error.
assert.equal(
	document
		.getElementById("view-globals")
		.innerHTML.includes("Loading globals…"),
	false,
	"failed chunk clears the painted loading line",
);
assert.equal(
	document.getElementById("retry-view").hidden,
	false,
	"Retry globals is offered",
);

// The Globals/History search inputs ride the chunk too: the shell carries
// them disabled until ensureLazyPanels binds them (the stub DOM does not
// model the shell's disabled attribute, so core-only the observable facts
// are that no handler is bound and the load wrapper a search schedules
// through -- loadGlobalsWhenReady, reached from Clear filters / Retry --
// still re-surfaces the retryable error instead of silently swallowing it.
assert.equal(
	document.getElementById("gq").oninput,
	undefined,
	"no globals search handler ships on the cold flight",
);
assert.equal(
	document.getElementById("hq").oninput,
	undefined,
	"no history search handler ships on the cold flight",
);
document.getElementById("gq").value = "g_flag";
await loadGlobalsWhenReady();
await new Promise((resolve) => setTimeout(resolve, 400));
assert.equal(error.hidden, false, "globals search failure is announced");
assert.match(error.textContent, /Globals could not be loaded/);
assert.equal(
	document.getElementById("retry-view").hidden,
	false,
	"Retry globals is offered after search",
);

// Same for History search.
document.getElementById("hq").value = "func";
await loadHistoryWhenReady();
await new Promise((resolve) => setTimeout(resolve, 400));
assert.match(error.textContent, /History could not be loaded/);

// Back on Functions, the view error clears and the table still works.
setView("functions");
await new Promise((resolve) => setTimeout(resolve, 20));
assert.match(document.getElementById("rows").innerHTML, /WinMain/);
