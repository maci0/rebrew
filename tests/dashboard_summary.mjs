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
	mapSvg,
	renderSections,
	renderGlobals,
	renderHistory,
	renderSummary,
	setView,
} = await loadApp([
	"rowHtml",
	"loadSummary",
	"bindControls",
	"mapSvg",
	"renderSections",
	"renderGlobals",
	"renderHistory",
	"renderSummary",
	"setView",
]);
// A function row has seven columns. A name breaks between its words only, and one
// past 44 characters says so to the stylesheet.
const row = rowHtml(["0x10", "start", "_start", 8, "EXACT", "game", "src/a.c"]);
assert.equal([...row.matchAll(/<td\b/g)].length, 7);
assert.match(
	row,
	/<td class=file>src\/<wbr>a\.c<\/td><td class='module'>game<\/td><\/tr>$/,
);
assert.ok([...row.matchAll(/<(?!wbr)[a-z]+\b/g)].length <= 8);
assert.match(row, /^<tr><td class='name'>start<\/td>/);
assert.match(
	rowHtml(["0x10", "a".repeat(45), "", 12_345, "EXACT", "", ""]),
	/<td class='name long'>a{45}<\/td>.*<td class='num size'>12,345<\/td>/,
);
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
	assert.equal(element("heading").textContent, "1 function");
	assert.equal(element("note").textContent, "1 cell per function, by status");
	assert.match(element("map").innerHTML, /<path class='st s-EXACT'/);
	assert.equal(
		element("shares").innerHTML,
		"<span>Matched <b>1 of 1 (100.0%)</b></span>" +
			"<span>Matched code <b>50.0%</b></span>" +
			"<span>Identified code <b>100.0%</b></span>",
	);
	assert.equal(element("status-reference").hidden, false);
	assert.match(
		element("status-reference-list").innerHTML,
		/<dt class='st s-EXACT'>EXACT<\/dt><dd>Compiled bytes match the target exactly\.<\/dd>/,
	);
	// A count button is named by its own text: the state, then the number.
	assert.equal(
		element("cards").innerHTML,
		"<button class='st s-EXACT' data-status='EXACT' aria-pressed='false'>" +
			"<u>EXACT</u> <b>1</b></button>",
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
	assert.equal(element("error").hidden, true);
}

const failedRequest = loadSummary();
pending.shift().reject(new Error("Connection lost"));
await failedRequest;
assert.equal(element("summary").hidden, true);
assert.equal(element("cards").innerHTML, "");
// A failed summary must not leave both selects disabled without options.
assert.equal(element("status").disabled, false);
assert.equal(element("module").disabled, false);
assert.equal(element("error").hidden, false);
assert.match(
	element("dashboard-error").textContent,
	/Could not load the coverage summary/,
);

const recoveredRequest = loadSummary();
pending.shift().resolve({ ok: true, json: async () => summary("STUB") });
await recoveredRequest;
assert.equal(element("summary").hidden, false);
assert.equal(element("status").disabled, false);
assert.match(element("cards").innerHTML, /STUB/);
assert.equal(element("error").hidden, true);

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
assert.equal(element("error").hidden, false);
assert.match(
	element("dashboard-error").textContent,
	/Could not load the functions/,
);

const retried = element("retry").onclick();
const retryResponse = pending.shift();
assert.equal(retryResponse.path, failed.path);
assert.equal(element("error").hidden, true);
retryResponse.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 2,
		functions: [["0x1", "win", "", 0, "", "", ""]],
	}),
});
await retried;
assert.equal(element("error").hidden, true);
assert.equal(element("results").hidden, false);
assert.match(element("rows").innerHTML, /0x1/);
assert.equal(element("target").value, "tgt");
assert.equal(element("status").value, "STUB");
assert.equal(element("q").value, "  win ");

const rowsBeforeFailure = element("rows").innerHTML;
element("show-more").onclick();
const failedGrow = pending.shift();
assert.match(failedGrow.path, /limit=1&offset=1/);
failedGrow.reject(new Error("Connection lost"));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(element("rows").innerHTML, rowsBeforeFailure);
assert.equal(element("results").hidden, false);
assert.equal(element("empty-fn").hidden, true);
assert.equal(element("error").hidden, false);
assert.match(element("dashboard-error").textContent, /next page/);

const retriedGrow = element("retry").onclick();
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
assert.equal(element("error").hidden, true);
const grownRows = element("rows").innerHTML;
assert.match(grownRows, /0x1/);
assert.match(grownRows, /0x2/);
assert.match(grownRows, /win/);
assert.match(grownRows, /lose/);

element("show-more").onclick();
const failedAppend = pending.shift();
assert.match(failedAppend.path, /limit=1&offset=2/);
failedAppend.reject(new Error("Connection lost"));
await new Promise((resolve) => setImmediate(resolve));
assert.equal(element("results").hidden, false);
assert.equal(element("error").hidden, false);
assert.equal(element("show-more-wrap").hidden, true);
assert.match(element("dashboard-error").textContent, /next page/);
assert.match(element("rows").innerHTML, /0x1/);
assert.match(element("rows").innerHTML, /0x2/);

const retriedAppend = element("retry").onclick();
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
assert.equal(element("error").hidden, true);
const grown = element("rows").innerHTML;
assert.match(grown, /0x1/);
assert.match(grown, /0x2/);
assert.match(grown, /0x3/);
assert.match(grown, /win/);
assert.match(grown, /lose/);
assert.match(grown, /draw/);

element("show-more").onclick();
const tail = pending.shift();
assert.match(tail.path, /limit=1&offset=3/);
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
assert.equal(element("error").hidden, true);
assert.equal(pending.length, 0);

// The map puts one cell per function in canonical order, wraps a run at the row's end and
// gives RELOC its hole from 8px. 20 functions in 16 columns take 2 rows.
const map = mapSvg(
	[
		["EXACT", 17],
		["RELOC", 3],
	],
	20,
	"narrow",
	358,
	[16],
);
assert.match(
	map,
	/^<svg class=narrow viewBox='0 0 15\.875 1\.875' aria-hidden=true>/,
);
assert.deepEqual(
	[...map.matchAll(/class='(?<mark>[^']*)'[^>]* d='(?<d>[^']*)'/g)].map((m) => [
		m.groups.mark,
		m.groups.d,
	]),
	[
		["st s-EXACT", "M0 0.4375h15.875M0 1.4375h0.875"],
		["st s-RELOC", "M1 1.4375h2.875"],
		["hole", "M1.21875 1.4375h2.4375"],
	],
);
// The gap between the two bars of PROVEN is one line across the run: a gap as wide as
// the cell would leave a hairline of the cell at each side.
assert.match(
	mapSvg([["PROVEN", 3]], 3, "narrow", 358, [16]),
	/class='hole' stroke-width='0\.21875' stroke-dasharray='1 0' d='M-0\.0625 0\.4375h3'/,
);
// Too many functions for a shape: whole cells only.
assert.doesNotMatch(
	mapSvg([["RELOC", 20_000]], 20_000, "narrow", 358, [120]),
	/hole/,
);

// Every counted cell state gets a column, in canonical order, so a row's cells sum to its
// Cells total.
// Sections has no filters of its own, so the shared message reports a bare
// count: clear the function filters this harness left on the controls.
element("status").value = "";
element("q").value = "";
await renderSections({
	sections: [[".text", 64, 66, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]],
});
const cells = [
	...element("sections-rows").innerHTML.matchAll(
		/<td class='(?:name|num)'[^>]*>(?<cell>[^<]*)<\/td>/g,
	),
].map((m) => m.groups.cell);
assert.deepEqual(cells, [
	".text",
	"64",
	"66",
	"1",
	"2",
	"5",
	"3",
	"4",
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
// On paper so many counts become a list, and two or three stay a table.
assert.equal(element("sections-rows").className, "wide");
// Sections counts itself like every other view ("1 section", not "1 sections"),
// in the heading, and an empty list reads the same way the others do.
setView("sections");
pending.shift().resolve({ ok: true, json: async () => ({ sections: [] }) });
await new Promise((resolve) => setImmediate(resolve));
await renderSections({
	sections: [[".text", 64, 66, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]],
});
assert.equal(element("results-status").textContent, "1 section");
assert.equal(element("heading").textContent, "1 section");
assert.equal(element("results-hint").hidden, true, "the heading has the count");
// A state no section has gets no column; a zero beside a count stays blank.
await renderSections({
	sections: [
		[".text", 26_058, 34, 6, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0],
		[".data", 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0],
	],
});
const sections = element("sections-rows").innerHTML;
assert.match(sections, /data-label='Bytes'>26,058</);
assert.match(sections, /data-label='Bytes'>0</);
assert.match(sections, /data-label='EXACT'><\/td>/);
assert.doesNotMatch(sections, /STUB|Thunk|PROVEN/);
assert.equal(element("sections-rows").className, "");
await renderSections({ sections: [] });
assert.equal(element("results-status").textContent, "No sections yet");
assert.equal(element("heading").textContent, "Sections");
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
assert.equal(
	element("sections-rows").innerHTML.match(/class='name'/g).length,
	120,
);
assert.equal(element("results-status").textContent, "120 sections");

// One row reads "1 global", not "1 globals". A global of unknown size has no size.
await renderGlobals({
	total: 1,
	globals: [["0x10", "g_one", "HWND g_one", 0, ""]],
});
assert.equal(element("results-status").textContent, "1 global");
assert.match(element("globals-rows").innerHTML, /<td class='num size'><\/td>/);
await renderGlobals({
	total: 2,
	globals: [
		["0x10", "g_a", "", 4, ""],
		["0x14", "g_b", "", 4, ""],
	],
});
assert.equal(element("results-status").textContent, "2 globals");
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
setView("globals");
assert.equal(element("results-hint").textContent, "2 of 3 globals");
const growing = element("show-more-globals").onclick();
const growResponse = pending.shift();
assert.match(growResponse.path, /limit=1&offset=2/);
assert.equal(
	element("results-hint").hidden,
	false,
	"the count hint survives the grow",
);
assert.equal(element("results-hint").textContent, "2 of 3 globals");
growResponse.resolve({
	ok: true,
	json: async () => ({
		count: 1,
		total: 3,
		globals: [["0x18", "g_c", "", 4, ""]],
	}),
});
await growing;
assert.equal(element("results-hint").hidden, true, "every row is on screen");
assert.equal(element("heading").textContent, "3 globals");
assert.equal(element("results-status").textContent, "3 globals");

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
	/<td class='old st s-STUB'>STUB<\/td>/,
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
		/<td class=when>(?<stamp>[^<]*)<\/td><\/tr>/g,
	),
].map((m) => m.groups.stamp);
assert.deepEqual(stamps, [
	when("2026-01-02T03:04:05Z"),
	when("2026-03-04T05:06:00Z"),
	"not a date",
]);

// At the display cap the hint must name the reachable next step.
setView("history");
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
assert.equal(
	element("results-hint").textContent,
	"5,000 of 10,000 status changes. The list ends here: narrow the filters to see the others.",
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
assert.match(
	element("history-rows").innerHTML,
	/<td class='old '>\(first change\)<\/td>/,
);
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

// The counts filter Functions, so they and the map stay off the other views, even if a
// summary arrives there. The count of the applied status reads as pressed.
element("status").value = "EXACT";
renderSummary(summary("EXACT"));
assert.equal(element("summary").hidden, true);
assert.equal(element("filter-status").hidden, true);
setView("functions");
assert.equal(element("summary").hidden, false);
assert.equal(element("filter-status").hidden, false);
assert.match(element("cards").innerHTML, /aria-pressed='true'/);
pending.length = 0;

// "any" means unfiltered. UNKNOWN is a real filter: never highlight it for an empty Status
// select showing all statuses.
const withUnknown = {
	function_stats: { total: 2, by_status: { EXACT: 1, UNKNOWN: 1 } },
	coverage_pct: 50,
	identified_pct: 100,
};
element("status").value = "";
renderSummary(withUnknown);
assert.doesNotMatch(element("cards").innerHTML, /active/);
assert.doesNotMatch(element("cards").innerHTML, /aria-pressed='true'/);
element("status").value = "UNKNOWN";
renderSummary(withUnknown);
assert.match(
	element("cards").innerHTML,
	/class='st s-UNKNOWN +active'[^>]*data-status='UNKNOWN'/,
);
assert.match(
	element("cards").innerHTML,
	/data-status='UNKNOWN'[^>]*aria-pressed='true'/,
);

// A count is a toggle for the Status filter.
element("status").value = "";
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

// The shares floor to 0.1 and clamp to [0, 100] like the server:
// 99.99% must not round to a false 100.0%, and a corrupt negative or
// over-100 payload must not print outside the percent domain.
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 99.99,
	identified_pct: -5,
});
assert.match(element("shares").innerHTML, /99\.9%/);
assert.doesNotMatch(element("shares").innerHTML, /100\.0%/);
assert.doesNotMatch(element("shares").innerHTML, /-5/);
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 250,
	identified_pct: 100,
});
assert.match(element("shares").innerHTML, /100\.0%/);
assert.doesNotMatch(element("shares").innerHTML, /250/);
// A computed-ratio double just below a tenth boundary (0.29 * 100) must
// not drop a whole tenth through Math.floor(n * 10) on the binary product.
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 0.29 * 100,
	identified_pct: 0.57 * 100,
});
assert.match(element("shares").innerHTML, /29\.0%/);
assert.match(element("shares").innerHTML, /57\.0%/);
// A value a hair below a tenth floors below it: toFixed(10) rounding
// read 28.99999999996 as 29.0% (and 99.99999999996 as a false 100.0%).
renderSummary({
	function_stats: { total: 1, by_status: {} },
	coverage_pct: 28.999_999_999_96,
	identified_pct: 99.999_999_999_96,
});
assert.match(element("shares").innerHTML, /28\.9%/);
assert.match(element("shares").innerHTML, /99\.9%/);
assert.doesNotMatch(element("shares").innerHTML, /100\.0%/);

// An empty list has nothing to filter: its search box goes, and with one target the row.
// A search that finds nothing keeps the box, so the reader can change it.
setView("globals");
element("gq").value = "";
await renderGlobals({ total: 0, globals: [] });
assert.equal(element("filter-gq").hidden, true);
assert.equal(element("controls").hidden, true);
assert.equal(element("heading").textContent, "Globals");
element("gq").value = "nope";
await renderGlobals({ total: 0, globals: [] });
assert.equal(element("filter-gq").hidden, false);
assert.equal(element("controls").hidden, false);
