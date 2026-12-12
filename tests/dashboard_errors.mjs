import assert from "node:assert/strict";

import { installStubDom, loadApp } from "./dashboard_dom.mjs";

installStubDom();
let respond = async () => ({
	ok: false,
	status: 500,
	json: async () => ({ error: "database error" }),
});
globalThis.fetch = (path) => respond(path);

const { start, syncError } = await loadApp(["start", "syncError"]);
await start();
await start(); // the module already ran start() once on import; this awaits a fresh run

const el = (id) => document.getElementById(id);
assert.equal(el("dashboard-error").hidden, false, "boot failure is shown");
assert.match(
	el("dashboard-error").textContent,
	/Dashboard failed to load \(server returned 500, database error\)\. Use Reload dashboard/,
	"the server's error reason reaches the user",
);
// The alert above the tables must announce new failures without moving the reader on repeats.
assert.equal(
	el("dashboard-error").scrolled,
	1,
	"the first alert scrolls itself into view",
);

respond = async () => {
	throw new TypeError("Failed to fetch");
};
await el("retry-summary").onclick();
assert.match(
	el("dashboard-error").textContent,
	/\(the dashboard server did not respond; check that rebrew coverage serve is still running\)/,
	"a dead server is named instead of a raw fetch error",
);
assert.equal(
	el("dashboard-error").scrolled,
	2,
	"a different alert scrolls itself into view",
);

// Switching views re-enters syncError with the alert visible. Rewriting its
// unchanged text repeats the role=alert announcement.
const box = el("dashboard-error");
let writes = 0;
let shown = box.textContent;
Object.defineProperty(box, "textContent", {
	get() {
		return shown;
	},
	set(value) {
		writes += 1;
		shown = value;
	},
});
syncError();
assert.equal(writes, 0, "the same alert is not rewritten");
assert.equal(box.scrolled, 2, "the same alert does not scroll again");

// A failed bootstrap already names its own "Reload dashboard" button; the
// shared Reload must stay hidden beside it (one recovery action, one focus
// target), not duplicate it.
assert.equal(
	el("reload").hidden,
	true,
	"shared Reload stays hidden on boot failure",
);
assert.equal(
	el("retry-summary").hidden,
	false,
	"boot recovery stays on Retry summary",
);
assert.equal(
	el("retry-summary").textContent,
	"Reload dashboard",
	"the boot-failure button keeps the Reload dashboard label",
);
// Boot failure focuses the visible recovery control the alert names, not
// the hidden shared Reload beside it. stubElement.focus() records the
// active element the way a browser drops focus from a hidden target.
assert.equal(
	document.activeElement,
	el("retry-summary"),
	"boot failure leaves focus on the visible Reload dashboard button",
);
