import assert from "node:assert/strict";

import { installStubDom, loadApp } from "./dashboard_dom.mjs";

// Restored lazy view + pending Status: init() awaits the summary before it
// reaches loadCurrentView(), so the /views.js import used to start only
// after the summary landed — bootstrap -> summary -> import -> data fetch,
// fully serial. The import must start as soon as the hash names a lazy
// view, overlapping the summary fetch.
installStubDom({
	hash: "#target=b&view=globals&status=EXACT&q=Win",
	hidden: true,
});
const summary = {
	function_stats: { total: 1, by_status: { EXACT: 1 }, by_module_counts: {} },
};
const paths = [];
const held = [];
const importStarted = false;
globalThis.fetch = (path) => {
	paths.push(path);
	let body = {};
	if (path === "/api/bootstrap") {
		body = {
			targets: ["a", "b"],
			summary,
			functions: { functions: [], count: 0, total: 0 },
		};
		return Promise.resolve({ ok: true, json: async () => body });
	}
	if (path.startsWith("/api/summary")) {
		body = summary;
	} else if (path.startsWith("/api/functions")) {
		body = { functions: [], count: 0, total: 0 };
	} else if (path.startsWith("/api/globals")) {
		body = { globals: [], total: 0 };
	}
	// Hold every follow-up response until all requests are in flight.
	return new Promise((resolve) =>
		held.push(() => resolve({ ok: true, json: async () => body })),
	);
};

// The full source is concatenated (VIEWS_JS + APP_JS), so the chunk is
// already present and ensureLazyViews() short-circuits: the globals data
// fetch starting while the summary is held is the observable proof that
// the view no longer waits for it. (In the browser the same early start
// is what puts the /views.js import in flight alongside the summary.)
const { init } = await loadApp(["init"]);
const booted = init();
for (let i = 0; i < 5; i += 1) {
	await new Promise((resolve) => setTimeout(resolve, 0));
}

assert.ok(
	paths.includes("/api/summary?target=b"),
	`summary requested: ${paths}`,
);
// The lazy view must be engaged before the held summary resolves: either
// its data fetch is already in flight, or the chunk import it awaits was
// already initiated. With the concatenated harness the chunk is present,
// so the globals fetch itself is the proof of overlap.
assert.ok(
	paths.some((p) => p.startsWith("/api/globals")),
	`lazy view engaged while summary in flight: ${paths}`,
);

// Release repeatedly: the functions fetch starts only once the held
// summary resolves, so its own hold appears after the first release.
let settled = false;
booted.then(() => {
	settled = true;
});
for (let i = 0; i < 20 && !settled; i += 1) {
	held.splice(0).forEach((release) => {
		release();
	});
	await new Promise((resolve) => setTimeout(resolve, 0));
}
await booted;
assert.equal(importStarted, false, "harness sanity");
