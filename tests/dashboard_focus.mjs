import assert from "node:assert/strict";

import { installDom, loadApp } from "./dashboard_dom.mjs";

const parents = { "show-more": "show-more-wrap" };
const body = { id: "body" };
const isWithin = (el, ancestor) => {
	for (let node = el; node; node = node.parent) {
		if (node === ancestor) {
			return true;
		}
	}
	return false;
};
installDom(
	(id) => {
		let hidden = id !== "main";
		const el = {
			id,
			value: "",
			innerHTML: "",
			textContent: "",
			disabled: false,
			attributes: {},
			classList: { toggle() {} },
			get parent() {
				return parents[id] ? document.getElementById(parents[id]) : null;
			},
			get hidden() {
				return hidden;
			},
			// Browser focus fixup: hiding the focused element or an ancestor
			// moves focus to <body>.
			set hidden(value) {
				hidden = value;
				if (value && isWithin(document.activeElement, el)) {
					document.activeElement = body;
				}
			},
			setAttribute(name, value) {
				this.attributes[name] = value;
			},
			querySelector() {
				return this;
			},
			querySelectorAll() {
				return [];
			},
			insertAdjacentHTML(_position, html) {
				this.innerHTML += html;
			},
			closest(selector) {
				assert.equal(selector, "[hidden]");
				for (let node = this; node; node = node.parent) {
					if (node.hidden) {
						return node;
					}
				}
				return null;
			},
			focus() {
				document.activeElement = this;
			},
		};
		return el;
	},
	{ body, activeElement: body },
);
globalThis.location = { hash: "#target=a" };
globalThis.history = { replaceState() {}, pushState() {} };
const row = (i) => [`0x${i.toString(16)}`, `f${i}`, "", 1, "EXACT", "", ""];
const page = (n) => Array.from({ length: n }, (_, i) => row(i));
const summary = {
	function_stats: {
		total: 127,
		by_status: { EXACT: 127 },
		by_module_counts: {},
	},
};
let releaseMore;
globalThis.fetch = async (path) => {
	let payload = {};
	if (path === "/api/bootstrap") {
		payload = {
			targets: ["a"],
			summary,
			functions: { functions: page(100), count: 100, total: 127 },
		};
	} else if (path.startsWith("/api/functions")) {
		await new Promise((resolve) => {
			releaseMore = resolve;
		});
		assert.equal(new URLSearchParams(path.split("?")[1]).get("limit"), "27");
		payload = { functions: page(27), count: 27, total: 127 };
	}
	return { ok: true, json: async () => payload };
};

const { init } = await loadApp(["init"]);
await init();
await new Promise((resolve) => setTimeout(resolve, 0));

const el = (id) => document.getElementById(id);
assert.equal(
	el("show-more-wrap").hidden,
	false,
	"Show more is offered for a partial page",
);
assert.equal(
	el("show-more").textContent,
	"Show 27 more functions",
	"a rest of less than two steps comes in one click, and the label counts it",
);
el("show-more").focus();
const click = el("show-more").onclick();
await new Promise((resolve) => setTimeout(resolve, 0));
assert.equal(
	el("show-more-wrap").hidden,
	false,
	"Show more stays mounted while the next page loads",
);
assert.equal(
	document.activeElement,
	el("show-more"),
	"focus stays on Show more during the load",
);
assert.equal(
	el("show-more").textContent,
	"Loading more functions…",
	"the click itself says so while the page loads, not only the corner veil",
);
assert.equal(el("show-more").disabled, true, "and cannot be double-clicked");
releaseMore();
await click;
assert.equal(
	el("show-more-wrap").hidden,
	true,
	"Show more is gone once every row is loaded",
);
assert.equal(
	document.activeElement,
	el("results"),
	"focus lands on the results table, not <body>",
);
