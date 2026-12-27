import assert from "node:assert/strict";

import { installDom, loadApp, stubElement } from "./dashboard_dom.mjs";

// Clicking Clear re-renders the empty state and destroys its transient control. The fake
// ``innerHTML`` setter models browser focus moving to <body> when the focused control
// leaves the document.
const renderedChildren = {
	"empty-fn-action": ["empty-clear-fn"],
	"empty-gq-action": ["empty-clear-gq"],
};
installDom((id) => {
	const el = stubElement(id, { hidden: id !== "main" });
	el.click = () => {
		if (el.onclick) {
			return el.onclick();
		}
	};
	const kids = renderedChildren[id];
	if (kids) {
		let html = "";
		Object.defineProperty(el, "innerHTML", {
			get() {
				return html;
			},
			set(value) {
				html = value;
				if (
					document.activeElement &&
					kids.includes(document.activeElement.id)
				) {
					document.activeElement = document.body;
				}
			},
		});
	}
	return el;
});
// installDom starts with no active element (the stub focus model only sets
// one on el.focus()); a real document always has <body> focused.
document.activeElement = document.body;
globalThis.location = { hash: "#target=a" };
globalThis.history = { replaceState() {}, pushState() {} };
const summary = {
	function_stats: {
		total: 150,
		by_status: { EXACT: 150 },
		by_module_counts: {},
	},
};
const row = (i) => [`0x${i.toString(16)}`, `f${i}`, "", 1, "EXACT", "", ""];
globalThis.fetch = async (path) => {
	let payload = {};
	if (path === "/api/bootstrap") {
		payload = {
			targets: ["a"],
			summary,
			functions: {
				functions: Array.from({ length: 3 }, (_, i) => row(i)),
				count: 3,
				total: 3,
			},
		};
	} else if (path.startsWith("/api/summary")) {
		payload = summary;
	} else if (path.startsWith("/api/functions")) {
		payload = { functions: [], count: 0, total: 0 };
	}
	return { ok: true, json: async () => payload };
};

const { init, loadFunctions } = await loadApp(["init", "loadFunctions"]);
await init();
const el = (id) => document.getElementById(id);
assert.equal(
	el("rows").innerHTML !== "",
	true,
	"the first page rendered before the search",
);

el("q").value = "WinMain";
await loadFunctions();
await new Promise((resolve) => setTimeout(resolve, 0));
assert.match(el("empty-state").textContent, /No functions match these filters/);
assert.equal(
	el("empty-fn-action").innerHTML,
	"",
	"the filter row above has the one Clear control",
);
const clear = el("clear-filters");
assert.equal(clear.disabled, false);
// The click leaves the focus on a button that hides itself.
clear.focus();
// The Clear handler reloads asynchronously (the append render yields a
// frame per slice), so await its completion before checking focus.
await clear.onclick();
await new Promise((resolve) => setTimeout(resolve, 0));
assert.equal(el("q").value, "", "the click cleared the search");
assert.equal(
	document.activeElement,
	el("q"),
	"focus lands on the search box, not on <body>",
);
