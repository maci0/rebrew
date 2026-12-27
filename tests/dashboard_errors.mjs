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
assert.equal(el("error").hidden, false, "boot failure is shown");
assert.match(
	el("dashboard-error").textContent,
	/^Could not load the dashboard \(server returned 500, database error\)\.$/,
	"the server's error reason reaches the user",
);
// The alert above the tables must announce new failures without moving the reader on repeats.
assert.equal(
	el("error").scrolled,
	1,
	"the first alert scrolls itself into view",
);

respond = async () => {
	throw new TypeError("Failed to fetch");
};
await el("retry").onclick();
assert.match(
	el("dashboard-error").textContent,
	/\(the dashboard server did not respond; check that rebrew coverage serve is still running\)/,
	"a dead server is named instead of a raw fetch error",
);
assert.equal(
	el("error").scrolled,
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
assert.equal(el("error").scrolled, 2, "the same alert does not scroll again");

// The message carries Retry; Reload in the title band would be the same action twice.
assert.equal(
	el("reload").hidden,
	true,
	"shared Reload stays hidden on boot failure",
);
assert.equal(
	document.activeElement,
	el("retry"),
	"boot failure leaves focus on the visible Retry",
);

// The same one-recovery rule after a successful boot: Reload is pressed
// while the server is down, the bootstrap fails, and `targets` still holds
// the loaded list.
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
el("retry").textContent = "Retry";
await start();
assert.equal(el("reload").hidden, false, "Reload is offered after a good boot");
bootFails = true;
await start();
assert.equal(el("error").hidden, false, "a failed reload bootstrap is shown");
assert.equal(
	el("reload").hidden,
	true,
	"shared Reload stays hidden beside Retry after a good boot too",
);
assert.equal(
	document.activeElement,
	el("retry"),
	"focus lands on the one visible recovery button",
);

// A retry click names its wait on the button itself, like Reload and
// Show more: while the reload is in flight the label reads Retrying:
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
const retrying = el("retry").onclick();
await new Promise((resolve) => setTimeout(resolve, 20));
assert.equal(el("retry").disabled, true, "the retry disables in flight");
assert.match(
	el("retry").textContent,
	/Retrying/,
	"the retry names its wait while in flight (got: " +
		el("retry").textContent +
		")",
);
releaseBoot();
await retrying;
assert.equal(el("retry").disabled, false, "the retry re-enables after");
assert.equal(
	el("retry").textContent,
	"Retry",
	"a landed boot leaves the plain label, not Retrying\u2026",
);
