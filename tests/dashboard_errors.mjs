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

// The same one-recovery rule after a successful boot: Reload is pressed
// while the server is down, the bootstrap fails, and `targets` still holds
// the loaded list. Keying the exception on an empty target list showed
// both Reload and Reload dashboard running the same recovery.
const bootSummary = {
	function_stats: {
		total: 1,
		by_status: { EXACT: 1 },
		by_module_counts: { game: 1 },
	},
	coverage_pct: 100,
	identified_pct: 100,
};
const bootPage = {
	count: 1,
	total: 1,
	functions: [
		["0x00401000", "WinMain", "_WinMain", 16, "EXACT", "game", "game/main.c"],
	],
};
let bootFails = false;
respond = async (path) => {
	const url = new URL(path, "http://127.0.0.1:8000");
	if (bootFails && url.pathname === "/api/bootstrap") {
		return {
			ok: false,
			status: 500,
			json: async () => ({ error: "database error" }),
		};
	}
	const body =
		url.pathname === "/api/bootstrap"
			? { targets: ["a.exe"], summary: bootSummary, functions: bootPage }
			: url.pathname === "/api/summary"
				? bootSummary
				: bootPage;
	return { ok: true, json: async () => body };
};
el("retry-summary").textContent = "Retry summary";
await start();
assert.equal(el("reload").hidden, false, "Reload is offered after a good boot");
bootFails = true;
await start();
assert.equal(
	el("dashboard-error").hidden,
	false,
	"a failed reload bootstrap is shown",
);
assert.equal(
	el("reload").hidden,
	true,
	"shared Reload stays hidden beside Reload dashboard after a good boot too",
);
assert.equal(el("retry-summary").hidden, false, "one recovery button stays");
assert.equal(
	el("retry-summary").textContent,
	"Reload dashboard",
	"the surviving button keeps the label the alert names",
);
assert.equal(
	document.activeElement,
	el("retry-summary"),
	"focus lands on the one visible recovery button",
);

// A retry click names its wait on the button itself, like Reload and
// Show more: while the reload is in flight the label reads Reloading and
// a button that is merely disabled reads as unresponsive on a slow server.
bootFails = false;
let releaseBoot;
respond = async (path) => {
	const url = new URL(path, "http://127.0.0.1:8000");
	if (url.pathname === "/api/bootstrap") {
		await new Promise((resolve) => {
			releaseBoot = resolve;
		});
	}
	const body =
		url.pathname === "/api/bootstrap"
			? { targets: ["a.exe"], summary: bootSummary, functions: bootPage }
			: url.pathname === "/api/summary"
				? bootSummary
				: bootPage;
	return { ok: true, json: async () => body };
};
const retrying = el("retry-summary").onclick();
await new Promise((resolve) => setTimeout(resolve, 20));
assert.equal(
	el("retry-summary").disabled,
	true,
	"the retry disables in flight",
);
assert.match(
	el("retry-summary").textContent,
	/Reloading/,
	"the retry names its wait while in flight (got: " +
		el("retry-summary").textContent +
		")",
);
releaseBoot();
await retrying;
assert.equal(el("retry-summary").disabled, false, "the retry re-enables after");
assert.equal(
	el("retry-summary").textContent,
	"Retry summary",
	"a landed boot leaves the plain retry label, not Reloading\u2026",
);
