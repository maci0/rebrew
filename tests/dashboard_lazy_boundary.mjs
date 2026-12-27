import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import vm from "node:vm";

import { installStubDom } from "./dashboard_dom.mjs";

// Production loads /app.js as a classic deferred script and /views.js via
// import(). The bun harness usually concatenates them into one module, which
// hides classic const/let that never become global object properties. This
// script runs the core via vm.runInThisContext (classic-like global assigns),
// then imports the chunk as a real module against the same globalThis.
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

assert.deepEqual(
	globalThis.moreStep,
	{},
	"moreStep published for the module chunk",
);
assert.equal(
	globalThis.PAGE_LIMIT,
	100,
	"PAGE_LIMIT published for the module chunk",
);
assert.equal(
	typeof globalThis.$,
	"function",
	"$ published for the module chunk",
);
assert.equal(
	typeof globalThis.reason,
	"function",
	"reason published for the module chunk",
);
assert.equal(
	typeof globalThis.lz,
	"object",
	"lz holder published for the module chunk",
);
assert.equal(
	typeof globalThis.viewLoaded,
	"object",
	"viewLoaded published for the module chunk",
);
assert.equal(
	typeof globalThis.appendRows,
	"function",
	"function declarations are global on the classic core",
);

await import(pathToFileURL(viewsPath).href);

assert.equal(
	typeof globalThis.loadSections,
	"function",
	"chunk assigned loadSections",
);
assert.equal(
	typeof globalThis.loadGlobals,
	"function",
	"chunk assigned loadGlobals",
);
assert.equal(
	typeof globalThis.loadHistory,
	"function",
	"chunk assigned loadHistory",
);
assert.ok(
	Array.isArray(globalThis.STATUS_REFERENCE),
	"chunk assigned STATUS_REFERENCE",
);

// A loader body that closes over PAGE_LIMIT/$ must resolve them on globalThis.
document.getElementById("target").value = "t.exe";
const params = new URLSearchParams({
	target: "t.exe",
	limit: String(globalThis.PAGE_LIMIT),
	offset: "0",
});
assert.equal(params.get("limit"), "100");
assert.equal(globalThis.$("target").value, "t.exe");
