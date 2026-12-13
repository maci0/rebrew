import assert from "node:assert/strict";

import { installDom, loadApp } from "./dashboard_dom.mjs";

installDom(
	() => ({
		value: "",
		innerHTML: "",
		textContent: "",
		hidden: true,
		attributes: {},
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
	}),
	// Report focus held so restoreFocus is a no-op in this stub.
	{ activeElement: {} },
);
const pending = [];
globalThis.fetch = (path, options) => {
	if (path === "/api/bootstrap") {
		return Promise.resolve({ ok: true, json: async () => ({ targets: [] }) });
	}
	const signal = options?.signal;
	const entry = {
		path,
		get aborted() {
			return signal ? signal.aborted : false;
		},
	};
	pending.push(entry);
	return new Promise((resolve, reject) => {
		entry.resolve = resolve;
		entry.reject = reject;
	});
};
globalThis.AbortController = class {
	constructor() {
		this.signal = { aborted: false };
	}
	abort() {
		this.signal.aborted = true;
		this.aborted = true;
	}
};
const {
	rowHtml,
	loadSummary,
	bindControls,
	renderSections,
	renderGlobals,
	renderHistory,
	renderSummary,
	setView,
} = await loadApp([
	"rowHtml",
	"loadSummary",
	"bindControls",
	"renderSections",
	"renderGlobals",
	"renderHistory",
	"renderSummary",
	"setView",
]);
// A function row includes all seven columns, ending with its source file.
const row = rowHtml(["0x10", "start", "_start", 8, "EXACT", "game", "src/a.c"]);
assert.equal([...row.matchAll(/<td\b/g)].length, 7);
assert.match(row, /<td>src\/a\.c<\/td><\/tr>$/);
assert.ok([...row.matchAll(/<[a-z]+\b/g)].length <= 8);
assert.match(row, /<td class='st s-EXACT'>EXACT<\/td>/);
assert.match(
	rowHtml(["", "", "", 0, "<tag>", "", ""]),
	/<td>&lt;tag&gt;<\/td>/,
);
const element = (id) => document.getElementById(id);
const summary = (status) => ({
	function_stats: { total: 1, by_status: { [status]: 1 } },
	coverage_pct: 50,
	identified_pct: 100,
});

for (const staleFailure of [false, true]) {
	element("target").value = "old_target";
	const oldRequest = loadSummary();
	const oldResponse = pending.shift();
	assert.equal(oldResponse.aborted, false);
	element("target").value = "new_target";
	const newRequest = loadSummary();
	assert.equal(oldResponse.aborted, true, "superseded request must be aborted");
	const newResponse = pending.shift();
	assert.equal(element("status").disabled, true);
	assert.doesNotMatch(element("status").innerHTML, /EXACT|STUB/);
	assert.match(element("cards").innerHTML, /Loading coverage summary/);
	assert.doesNotMatch(element("cards").innerHTML, /data-status/);
	assert.equal(
		element("status-reference").hidden,
		true,
		"a stale legend hides while loading",
	);
	assert.match(oldResponse.path, /target=old_target$/);
	assert.match(newResponse.path, /target=new_target$/);
	assert.equal(newResponse.aborted, false);
	newResponse.resolve({ ok: true, json: async () => summary("EXACT") });
	await newRequest;
	assert.match(element("status").innerHTML, /EXACT/);
	assert.equal(element("status").disabled, false);
	assert.match(element("cards").innerHTML, /EXACT/);
	assert.match(
		element("cards").innerHTML,
		/<span class=label>Matched coverage<\/span>/,
	);
	assert.match(
		element("cards").innerHTML,
		/<span class=label>Identified coverage<\/span>/,
	);
	assert.equal(element("status-reference").hidden, false);
	assert.match(
		element("status-reference-list").innerHTML,
		/<dt class='st s-EXACT'>EXACT<\/dt><dd>Compiled bytes match the target exactly\.<\/dd>/,
	);
	// Button cards: aria-label carries the visible text so name-from-content
	// cannot fold the hidden hint into the name; the hint stays the description.
	assert.match(
		element("cards").innerHTML,
		/<button[^>]*aria-label='1 EXACT'[^>]*aria-describedby='card-desc-\d+'[^>]*><span class=value>1<\/span> <span class='label st s-EXACT'>EXACT<\/span><span class=visually-hidden id='card-desc-\d+'>Filter Functions by EXACT<\/span><\/button>/,
	);
	assert.match(
		element("cards").innerHTML,
		/<div class=card><span class=value>1<\/span> <span class=label>Functions<\/span><span class=card-hint>Functions — total for this target \(cards below filter the Functions view\)<\/span><\/div>/,
	);
	assert.match(
		element("cards").innerHTML,
		/<span class=card-hint>Matched coverage — share of \.text bytes/,
	);
	const options = element("status").innerHTML;
	const cards = element("cards").innerHTML;
	if (staleFailure) {
		oldResponse.reject(new Error("Old target failed"));
	} else {
		oldResponse.resolve({ ok: true, json: async () => summary("STUB") });
	}
	await oldRequest;
	assert.equal(element("status").innerHTML, options);
	assert.equal(element("cards").innerHTML, cards);
	assert.equal(element("dashboard-error").hidden, true);
}

const failedRequest = loadSummary();
pending.shift().reject(new Error("Connection lost"));
await failedRequest;
assert.equal(element("summary").hidden, true);
assert.equal(element("cards").innerHTML, "");
// A failed summary must not leave both selects disabled without options.
assert.equal(element("status").disabled, false);
assert.equal(element("module").disabled, false);
assert.equal(element("dashboard-error").hidden, false);
assert.match(element("dashboard-error").textContent, /Retry summary/);
assert.equal(element("retry-summary").hidden, false);

const recoveredRequest = loadSummary();
pending.shift().resolve({ ok: true, json: async () => summary("STUB") });
await recoveredRequest;
assert.equal(element("summary").hidden, false);
assert.equal(element("status").disabled, false);
assert.match(element("cards").innerHTML, /STUB/);
assert.equal(element("dashboard-error").hidden, true);

bindControls();
element("target").value = "tgt";
element("status").value = "STUB";
element("q").value = "  win ";
element("q").onkeydown({ key: "Enter" });
const failed = pending.shift();
assert.match(failed.path, /target=tgt/);
assert.match(failed.path, /status=STUB/);
assert.match(failed.path, /limit=100&offset=0/);
assert.match(failed.path, /q=win/);
failed.reject(new Error("Connection lost"));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(element("results").hidden, true);
assert.equal(element("empty-fn").hidden, true);
assert.equal(element("show-more-wrap").hidden, true);
// Hide the paging hint with Show more.
assert.equal(element("results-hint").hidden, true);
assert.equal(element("dashboard-error").hidden, false);
assert.match(element("dashboard-error").textContent, /Retry functions/);
assert.equal(element("retry-functions").hidden, false);

const retried = element("retry-functions").onclick();
const retryResponse = pending.shift();
assert.equal(retryResponse.path, failed.path);
assert.equal(element("retry-functions").hidden, true);
retryResponse.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 2,
		functions: [["0x1", "win", "", 0, "", "", ""]],
	}),
});
await retried;
assert.equal(element("dashboard-error").hidden, true);
assert.equal(element("results").hidden, false);
assert.match(element("rows").innerHTML, /0x1/);
assert.equal(element("retry-functions").hidden, true);
assert.equal(element("target").value, "tgt");
assert.equal(element("status").value, "STUB");
assert.equal(element("q").value, "  win ");

const rowsBeforeFailure = element("rows").innerHTML;
element("show-more").onclick();
const failedGrow = pending.shift();
assert.match(failedGrow.path, /limit=25&offset=1/);
failedGrow.reject(new Error("Connection lost"));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(element("rows").innerHTML, rowsBeforeFailure);
assert.equal(element("results").hidden, false);
assert.equal(element("empty-fn").hidden, true);
assert.equal(element("dashboard-error").hidden, false);
assert.match(element("dashboard-error").textContent, /next page/);
assert.equal(element("retry-functions").hidden, false);

const retriedGrow = element("retry-functions").onclick();
const retryGrowResponse = pending.shift();
assert.equal(retryGrowResponse.path, failedGrow.path);
retryGrowResponse.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 2,
		functions: [["0x2", "lose", "", 0, "", "", ""]],
	}),
});
await retriedGrow;
assert.equal(element("dashboard-error").hidden, true);
const grownRows = element("rows").innerHTML;
assert.match(grownRows, /0x1/);
assert.match(grownRows, /0x2/);
assert.match(grownRows, /win/);
assert.match(grownRows, /lose/);

element("show-more").onclick();
const failedAppend = pending.shift();
assert.match(failedAppend.path, /limit=25&offset=2/);
failedAppend.reject(new Error("Connection lost"));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(element("results").hidden, false);
assert.equal(element("retry-functions").hidden, false);
assert.equal(element("show-more-wrap").hidden, true);
assert.match(element("dashboard-error").textContent, /next page/);
assert.match(element("rows").innerHTML, /0x1/);
assert.match(element("rows").innerHTML, /0x2/);

const retriedAppend = element("retry-functions").onclick();
const retryDelta = pending.shift();
assert.equal(retryDelta.path, failedAppend.path);
retryDelta.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 3,
		functions: [["0x3", "draw", "", 0, "", "", ""]],
	}),
});
await retriedAppend;
assert.equal(element("retry-functions").hidden, true);
const grown = element("rows").innerHTML;
assert.match(grown, /0x1/);
assert.match(grown, /0x2/);
assert.match(grown, /0x3/);
assert.match(grown, /win/);
assert.match(grown, /lose/);
assert.match(grown, /draw/);

element("show-more").onclick();
const tail = pending.shift();
assert.match(tail.path, /limit=25&offset=3/);
tail.resolve({
	ok: true,
	json: async () => ({ count: 0, total: 3, functions: [] }),
});
await new Promise((resolve) => setImmediate(resolve));
const finalRows = element("rows").innerHTML;
assert.equal(element("results").hidden, false);
assert.equal(element("empty-fn").hidden, true);
assert.match(finalRows, /0x1/);
assert.match(finalRows, /0x2/);
assert.match(finalRows, /0x3/);
assert.equal(element("show-more-wrap").hidden, true);
assert.equal(element("retry-functions").hidden, true);
assert.equal(pending.length, 0);

// Every counted cell state gets a column, so a row's cells sum to its Cells total.
// Sections has no filters of its own, so the shared message reports a bare
// count: clear the function filters this harness left on the controls.
element("status").value = "";
element("q").value = "";
await renderSections({
	sections: [[".text", 64, 66, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]],
});
const cells = [
	...element("sections-rows").innerHTML.matchAll(/<td>(?<cell>[^<]*)<\/td>/g),
].map((m) => m.groups.cell);
assert.deepEqual(cells, [
	".text",
	"64",
	"66",
	"1",
	"2",
	"3",
	"4",
	"5",
	"6",
	"7",
	"8",
	"9",
	"10",
	"11",
]);
assert.equal(
	cells.slice(3).reduce((sum, n) => sum + Number(n), 0),
	66,
);
// Sections counts itself like every other view ("1 section shown", not "1
// sections"), and an empty list reads the same way the others do.
assert.equal(element("results-status").textContent, "1 section shown");
assert.equal(element("sections-hint").textContent, "Showing 1 section");
assert.equal(element("sections-hint").hidden, false);
await renderSections({ sections: [] });
assert.equal(element("results-status").textContent, "No sections yet");
assert.equal(element("sections-hint").hidden, true);
assert.equal(element("empty-sections").hidden, false);
// More than one APPEND_CHUNK slice lands every row (the chunked append path),
// not just the first frame's worth.
await renderSections({
	sections: Array.from({ length: 120 }, (_, i) => [
		`.s${i}`,
		1,
		1,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
	]),
});
assert.equal(element("sections-rows").innerHTML.match(/<tr>/g).length, 120);
assert.equal(element("results-status").textContent, "120 sections shown");

// One row reads "1 global shown", not "1 globals shown".
await renderGlobals({
	total: 1,
	globals: [["0x10", "g_one", "int g_one", 4, ""]],
});
assert.equal(element("results-status").textContent, "1 global shown");
await renderGlobals({
	total: 2,
	globals: [
		["0x10", "g_a", "", 4, ""],
		["0x14", "g_b", "", 4, ""],
	],
});
assert.equal(element("results-status").textContent, "2 globals shown");
await renderGlobals({
	total: 3,
	globals: [
		["0x10", "g_a", "", 4, ""],
		["0x14", "g_b", "", 4, ""],
	],
});

// Show more on a paged list keeps the rows it already counted, so the count
// hint above them stays on screen (and true) while the next page loads.
bindControls();
const hintBefore = element("globals-hint").textContent;
assert.match(hintBefore, /Showing 2 of 3 globals/);
const growing = element("show-more-globals").onclick();
const growResponse = pending.shift();
assert.match(growResponse.path, /limit=25&offset=2/);
assert.equal(
	element("globals-hint").hidden,
	false,
	"the count hint survives the grow",
);
assert.equal(element("globals-hint").textContent, hintBefore);
growResponse.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 3,
		globals: [["0x18", "g_c", "", 4, ""]],
	}),
});
await growing;
assert.equal(element("globals-hint").hidden, false);
assert.equal(element("globals-hint").textContent, "Showing 3 globals");
assert.equal(element("results-status").textContent, "3 globals shown");

// History timestamps: zone-less UTC instants go through the shared formatter
// (zone abbreviation included); unparseable values pass through.
const when = (iso) =>
	new Intl.DateTimeFormat(undefined, {
		year: "numeric",
		month: "short",
		day: "numeric",
		hour: "numeric",
		minute: "2-digit",
		timeZoneName: "short",
	}).format(new Date(iso));
await renderHistory({
	total: 3,
	history: [
		["0x10", "f", "STUB", "EXACT", "2026-01-02T03:04:05"],
		["0x14", "g", "STUB", "RELOC", "2026-03-04T05:06:00Z"],
		["0x18", "h", "STUB", "EXACT", "not a date"],
	],
});
// The class attribute is quoted: the marks carry a space ("st s-X"), and
// an unquoted value would truncate at it and drop the colour class.
assert.match(
	element("history-rows").innerHTML,
	/<td class='st s-STUB'>STUB<\/td>/,
);
assert.match(
	element("history-rows").innerHTML,
	/<td class='st s-EXACT'>EXACT<\/td>/,
);
assert.match(
	element("history-rows").innerHTML,
	/<td class='st s-RELOC'>RELOC<\/td>/,
);
const stamps = [
	...element("history-rows").innerHTML.matchAll(
		/<td>(?<stamp>[^<]*)<\/td><\/tr>/g,
	),
].map((m) => m.groups.stamp);
assert.deepEqual(stamps, [
	when("2026-01-02T03:04:05Z"),
	when("2026-03-04T05:06:00Z"),
	"not a date",
]);

// At the display cap the hint must name the reachable next step, as the
// Functions and Globals capped hints name their narrowing control: the
// History search.
await renderHistory({
	total: 10_000,
	history: Array.from({ length: 5000 }, (_, i) => [
		`0x${i.toString(16)}`,
		"",
		"STUB",
		"EXACT",
		"",
	]),
});
assert.match(
	element("history-hint").textContent,
	/Narrow the search: display stops at 5000 rows\./,
);
assert.equal(
	element("history-show-more-wrap").hidden,
	true,
	"no Show more past the cap",
);

// A VA's first recorded transition has no old status, and the server sends ""
// for it.  An empty status cell reads as a missing value, so the cell says
// what it means instead.
await renderHistory({
	total: 1,
	history: [["0x1c", "i", "", "EXACT", "2026-01-02T03:04:05"]],
});
assert.match(element("history-rows").innerHTML, /<td>\(first change\)<\/td>/);
assert.doesNotMatch(
	element("history-rows").innerHTML,
	/status-\(first change\)/,
);

// A superseded initial render stops between slices: the stale probe the
// loader captured reads true, so no slice lands in a table its replacement
// has already cleared.
let historyStale = false;
await renderHistory(
	{
		total: 120,
		history: Array.from({ length: 120 }, (_, i) => [
			`0x${i.toString(16)}`,
			"f",
			"STUB",
			"EXACT",
			"",
		]),
	},
	{
		stale: () => {
			historyStale = true;
			return true;
		},
	},
);
assert.equal(historyStale, true);
assert.doesNotMatch(element("history-rows").innerHTML, /<tr>/);

// Status cards filter only Functions. In Globals the Status select is hidden and rows are
// unfiltered. No card may appear pressed, even if a summary arrives while Globals is
// active.
setView("globals");
element("status").value = "EXACT";
renderSummary(summary("EXACT"));
assert.match(element("cards").innerHTML, /aria-pressed='false'/);
setView("functions");
renderSummary(summary("EXACT"));
assert.match(element("cards").innerHTML, /aria-pressed='true'/);

// "any" means unfiltered. UNKNOWN is a real filter: never highlight it for an empty Status
// select showing all statuses.
const withUnknown = {
	function_stats: { total: 2, by_status: { EXACT: 1, UNKNOWN: 1 } },
	coverage_pct: 50,
	identified_pct: 100,
};
element("status").value = "";
renderSummary(withUnknown);
assert.doesNotMatch(element("cards").innerHTML, /class='card active'/);
assert.doesNotMatch(element("cards").innerHTML, /aria-pressed='true'/);
element("status").value = "UNKNOWN";
renderSummary(withUnknown);
assert.match(
	element("cards").innerHTML,
	/class='card active'[^>]*data-status='UNKNOWN'/,
);
assert.match(
	element("cards").innerHTML,
	/data-status='UNKNOWN'[^>]*aria-pressed='true'/,
);

// A card is visibly unpressed outside Functions. Clicking the status that the
// hidden Functions view already had selected must apply it, not toggle it off.
element("status").value = "EXACT";
setView("globals");
renderSummary(withUnknown);
assert.doesNotMatch(element("cards").innerHTML, /aria-pressed='true'/);
const exactCard = {
	getAttribute(name) {
		assert.equal(name, "data-status");
		return "EXACT";
	},
};
element("cards").onclick({ target: { closest: () => exactCard } });
const applied = pending.shift();
assert.match(applied.path, /status=EXACT/);
assert.equal(element("status").value, "EXACT");
applied.resolve({
	ok: true,
	json: async () => ({ count: 0, total: 0, functions: [] }),
});
await new Promise((resolve) => setImmediate(resolve));

// On Functions itself the same card remains a toggle for the visible filter.
element("cards").onclick({ target: { closest: () => exactCard } });
const cleared = pending.shift();
assert.doesNotMatch(cleared.path, /status=/);
assert.equal(element("status").value, "");
cleared.resolve({
	ok: true,
	json: async () => ({ count: 0, total: 0, functions: [] }),
});
await new Promise((resolve) => setImmediate(resolve));

// A token with no shared one-line meaning stays in the table without opening
// an empty or misleading reference.
renderSummary({ function_stats: { total: 1, by_status: { NOPE: 1 } } });
assert.equal(element("status-reference").hidden, true);
assert.equal(element("status-reference-list").innerHTML, "");

// Coverage cards floor to 0.1 and clamp to [0, 100] like the server:
// 99.99% must not round to a false 100.0%, and a corrupt negative or
// over-100 payload must not print outside the percent domain.
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 99.99,
	identified_pct: -5,
});
assert.match(element("cards").innerHTML, /99\.9%/);
assert.doesNotMatch(element("cards").innerHTML, /100\.0%/);
assert.doesNotMatch(element("cards").innerHTML, /-5/);
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 250,
	identified_pct: 100,
});
assert.match(element("cards").innerHTML, /100\.0%/);
assert.doesNotMatch(element("cards").innerHTML, /250/);
// A computed-ratio double just below a tenth boundary (0.29 * 100) must
// not drop a whole tenth through Math.floor(n * 10) on the binary product.
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 0.29 * 100,
	identified_pct: 0.57 * 100,
});
assert.match(element("cards").innerHTML, /29\.0%/);
assert.match(element("cards").innerHTML, /57\.0%/);
// A value a hair below a tenth floors below it: toFixed(10) rounding
// read 28.99999999996 as 29.0% (and 99.99999999996 as a false 100.0%).
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 28.999_999_999_96,
	identified_pct: 99.999_999_999_96,
});
assert.match(element("cards").innerHTML, /28\.9%/);
assert.match(element("cards").innerHTML, /99\.9%/);
assert.doesNotMatch(element("cards").innerHTML, /100\.0%/);
