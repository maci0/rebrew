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
	total: 1,
	functions: [
		["0x00401000", "WinMain", "_WinMain", 16, "EXACT", "game", "game/main.c"],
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

const el = (id) => document.getElementById(id);

// Escape with filters but an empty box still clears Status/Module (the
// same reset as Clear filters), so a keyboard user is not left filtering
// with no search text to clear (WCAG 2.1.1 keyboard parity).
el("status").value = "EXACT";
el("q").onkeydown({ key: "Escape", preventDefault() {} });
assert.equal(el("status").value, "", "Escape clears the Status filter too");
await new Promise((resolve) => setTimeout(resolve, 50));
assert.equal(
	el("clear-filters").disabled,
	true,
	"Clear filters disables once Escape has cleared every filter",
);

// Escape clears the box and reloads. It must not first announce a zero
// result ("No functions yet") into the polite live region: the reload's
// real count is the only true message, and announcing the interim zero
// speaks a false result on every clear (WCAG 4.1.3).
el("q").value = "Win";
el("q").onkeydown({ key: "Escape", preventDefault() {} });
assert.equal(el("q").value, "", "Escape clears the search box");
await new Promise((resolve) => setTimeout(resolve, 50));
assert.equal(
	el("results-status").textContent,
	"1 function shown",
	"the live region carries the reloaded count, never an interim zero",
);
