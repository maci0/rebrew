import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import vm from "node:vm";

import { installStubDom } from "./dashboard_dom.mjs";

// The status reference's meanings ride the lazy chunk. A summary that
// lands before the chunk paints a Loading… row; the chunk usually arrives
// through a tab switch or warm import, not the disclosure toggle (which
// repaints itself on open). The arrival must repaint the reference too,
// or an already-open one keeps spinning on Loading… beside loaded data.
installStubDom({ hidden: false, title: "Rebrew coverage dashboard" });
globalThis.fetch = async () => ({
	ok: true,
	json: async () => ({ targets: [] }),
});

const [, , viewsPath] = process.argv;
assert.ok(viewsPath, "pass the squeezed views chunk path as argv[2]");

const appSource = readFileSync(0, "utf8");
// Drop boot so the classic-like run only publishes shared state and decls.
const withoutBoot = appSource.replace(
	/globalThis\.__rebrewBooted=true;start\(\);\n?$/,
	"",
);
vm.runInThisContext(withoutBoot, { filename: "app.js" });

document.getElementById("target").value = "a.exe";
globalThis.renderSummary({
	function_stats: {
		total: 1,
		by_status: { EXACT: 1 },
		by_module_counts: { game: 1 },
	},
	coverage_pct: 100,
	identified_pct: 100,
});
const list = document.getElementById("status-reference-list");
assert.match(
	list.innerHTML,
	/<dt>Status meanings<\/dt><dd>Loading…<\/dd>/,
	"core paints the loading row before the chunk lands",
);
assert.equal(
	document.getElementById("status-reference").hidden,
	false,
	"the disclosure is offered while its meanings load",
);

await import(pathToFileURL(viewsPath).href);

assert.doesNotMatch(
	list.innerHTML,
	/Loading…/,
	"chunk arrival repaints the meanings without a toggle",
);
assert.match(list.innerHTML, /EXACT/);
assert.equal(document.getElementById("status-reference").hidden, false);
