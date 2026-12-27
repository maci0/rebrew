import assert from "node:assert/strict";

import { installStubDom, loadApp } from "./dashboard_dom.mjs";

// First-intent warm: hovering a lazy tab (pointerover per tab, not the
// tablist's pointerenter) or pressing it (pointerdown, the touch intent)
// starts the /views.js import before the click. Core-only source: the
// import fails, so success is observed as the handler being bound and
// the attempt being made -- never a silent missing view.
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
				: functionPage;
	return { ok: true, json: async () => body };
};
document.getElementById("target").value = "a.exe";

const { start } = await loadApp(["start"]);
await start();

const views = document.getElementById("views");
assert.equal(
	typeof views.onpointerover,
	"function",
	"per-tab hover warms the chunk",
);
assert.equal(
	typeof views.onpointerdown,
	"function",
	"touch press warms the chunk",
);
assert.equal(
	typeof views.onfocusin,
	"function",
	"keyboard focus warms the chunk",
);
assert.equal(
	views.onpointerenter,
	undefined,
	"no container pointerenter (never re-fires per tab)",
);

const lazyTab = {
	getAttribute: (name) => (name === "data-view" ? "globals" : null),
};
const functionsTab = {
	getAttribute: (name) => (name === "data-view" ? "functions" : null),
};
const ev = (tab) => ({ target: { closest: () => tab } });

// Warming must not throw when the chunk cannot load, and must not fetch
// anything for the Functions tab (a Functions-only visit downloads nothing).
views.onpointerover(ev(lazyTab));
views.onpointerdown(ev(lazyTab));
views.onpointerover(ev(functionsTab));
await new Promise((resolve) => setTimeout(resolve, 50));
assert.match(
	document.getElementById("rows").innerHTML,
	/Win<wbr>Main/,
	"Functions keeps working after warm attempts",
);
