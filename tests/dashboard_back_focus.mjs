import assert from "node:assert/strict";

import { installDom, loadApp, stubElement } from "./dashboard_dom.mjs";

// Start with focus on <body> to model the browser's fallback when a focused
// control is removed.
const body = { id: "body" };
const elements = installDom(
	(id) => stubElement(id, { hidden: id !== "main" }),
	{
		body,
		activeElement: body,
	},
);
globalThis.location = { hash: "" };
globalThis.history = { replaceState() {}, pushState() {} };

const summary = {
	function_stats: {
		total: 1,
		by_status: { EXACT: 1 },
		by_module_counts: { GAME: 1 },
	},
};
globalThis.fetch = async (path) => {
	let payload = {};
	if (path === "/api/bootstrap") {
		payload = {
			targets: ["a"],
			summary,
			functions: { functions: [], count: 0, total: 0 },
		};
	} else if (path.startsWith("/api/summary")) payload = summary;
	else if (path.startsWith("/api/functions"))
		payload = { functions: [], count: 0, total: 0 };
	return { ok: true, json: async () => payload };
};

await loadApp([]);
// The client boots itself at the end of the module; wait for that run.
for (let i = 0; i < 50 && elements.get("reload").hidden; i++) {
	await new Promise((resolve) => setTimeout(resolve, 0));
}
assert.equal(
	document.activeElement.id,
	"body",
	"boot leaves focus where the browser put it",
);

// Back restores the view from the hash. With focus on <body>, it should
// move focus to the main content.
globalThis.onpopstate();
for (let i = 0; i < 50 && document.activeElement === body; i++) {
	await new Promise((resolve) => setTimeout(resolve, 0));
}
assert.equal(
	document.activeElement.id,
	"main",
	"a navigation that drops focus leaves the reader on the content, not on <body>",
);
