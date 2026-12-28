import assert from "node:assert/strict";

import { loadApp, stubElement } from "./dashboard_dom.mjs";

const VIEWS = ["functions", "sections", "globals", "history"];
const body = { id: "body" };
const elements = new Map();

const tabButton = (view) => {
	const el = stubElement(`tab-${view}`);
	el.tabIndex = 0;
	el.attributes["data-view"] = view;
	el.getAttribute = (name) => el.attributes[name];
	el.closest = (selector) => (selector === "button[data-view]" ? el : null);
	return el;
};
const tabs = VIEWS.map(tabButton);
const views = stubElement("views");
views.hidden = false;
views.contains = (node) => tabs.includes(node);
views.querySelectorAll = () => tabs;

globalThis.document = {
	getElementById(id) {
		if (id === "views") {
			return views;
		}
		if (!elements.has(id)) {
			elements.set(id, stubElement(id, { hidden: false }));
		}
		return elements.get(id);
	},
	querySelectorAll(selector) {
		return selector === "#views button[data-view]" ? tabs : [];
	},
	body,
	activeElement: body,
};
globalThis.location = { hash: "" };
globalThis.history = { replaceState() {}, pushState() {} };

globalThis.fetch = async (path) => {
	const url = new URL(path, "http://127.0.0.1:8000");
	const body =
		url.pathname === "/api/bootstrap"
			? { targets: ["a.exe"], summary: summary(), functions: functionsPage() }
			: url.pathname === "/api/summary"
				? summary()
				: url.pathname === "/api/functions"
					? functionsPage()
					: {};
	return { ok: true, json: async () => body };
};
function summary() {
	return {
		function_stats: {
			total: 1,
			by_status: { EXACT: 1 },
			by_module_counts: { game: 1 },
		},
		coverage_pct: 100,
		identified_pct: 100,
	};
}
function functionsPage() {
	return {
		count: 1,
		total: 1,
		functions: [
			["0x00401000", "WinMain", "WinMain", 16, "EXACT", "game", "game/foo.c"],
		],
	};
}

const { start } = await loadApp(["start"]);
await start();
document.getElementById("target").value = "a.exe";

const press = (tab, key) => {
	let prevented = false;
	views.onkeydown({
		key,
		target: tab,
		preventDefault() {
			prevented = true;
		},
	});
	return prevented;
};
const active = () => document.activeElement.id.replace("tab-", "");

assert.equal(active(), "body", "focus starts outside the tablist");

// Manual activation (APG tabs): arrows move focus only; Enter and Space
// click the focused button (WCAG 2.1.1, 3.2.1).
let current = "functions";
for (const [key, expected] of [
	["ArrowRight", "sections"],
	["ArrowRight", "globals"],
	["ArrowRight", "history"],
	["ArrowRight", "functions"], // wraps to the first tab
	["ArrowLeft", "history"], // and back the other way
	["ArrowLeft", "globals"],
	["Home", "functions"],
	["End", "history"],
]) {
	assert.ok(press(tabs[VIEWS.indexOf(current)], key), `${key} is handled`);
	assert.equal(active(), expected, `${key} moves focus to ${expected}`);
	// Focus moved, selection did not: the view stays on "functions" until
	// the reader activates a tab.
	assert.equal(
		tabs[0].attributes["aria-selected"],
		"true",
		"arrow navigation does not auto-select",
	);
	assert.deepEqual(
		tabs.map((t) => t.attributes["aria-selected"]),
		["true", "false", "false", "false"],
		`${key} does not change selection`,
	);
	current = expected;
}

// Roving tabindex follows focus, not selection, under manual activation:
// after the arrow walk above focus sits on History (End), so History is the
// one tab stop even though Functions is still the selected tab. Tabbing
// away and back lands where the reader left it (WCAG 2.4.3).
assert.deepEqual(
	tabs.map((t) => t.tabIndex),
	[-1, -1, -1, 0],
	"the focused tab is the one tab stop, selected or not",
);

// Enter and Space stay with the browser, which clicks the focused button.
const click = (tab) => views.onclick({ target: tab });
assert.equal(press(tabs[3], "Enter"), false, "Enter reaches the button");
click(tabs[3]);
assert.equal(
	tabs[3].attributes["aria-selected"],
	"true",
	"the click selects the focused tab",
);
assert.deepEqual(
	tabs.map((t) => t.tabIndex),
	[-1, -1, -1, 0],
	"the selected tab is the one tab stop",
);

press(tabs[3], "ArrowLeft");
assert.equal(active(), "globals", "ArrowLeft moves focus to globals");
assert.deepEqual(
	tabs.map((t) => t.tabIndex),
	[-1, -1, 0, -1],
	"roving tabindex moved with that focus",
);
assert.equal(press(tabs[2], " "), false, "Space reaches the button");
click(tabs[2]);
assert.equal(
	tabs[2].attributes["aria-selected"],
	"true",
	"the click selects the focused tab",
);

// Let the browser handle unowned keys.
current = "globals";
assert.equal(
	press(tabs[VIEWS.indexOf(current)], "a"),
	false,
	"an unbound key is not swallowed",
);
assert.equal(active(), "globals", "an unbound key does not move focus");
