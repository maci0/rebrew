"""Focused CPU-time workloads for source-scan optimization rounds.

Run with ``uv run --frozen --managed-python --python 3.15.3 python -m tools.bench_source_scans CASE``. Compare
the same runner against two source checkouts via PYTHONPATH; inputs, output
hashes, CPU/wall samples and call counts make the experiment reviewable.
"""

from __future__ import annotations

lazy import argparse
lazy import cProfile
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import platform
lazy import sys
lazy import tempfile
lazy from collections.abc import Callable
lazy from dataclasses import asdict, is_dataclass
lazy from pathlib import Path
lazy from typing import Any

# ``from tools.bench_hotpaths import ...`` below needs the repo root on
# sys.path when this file runs as ``python tools/<name>.py`` (the documented
# invocation); pytest and ``python -m`` already put it there.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
lazy from tools.bench_hotpaths import CLOCK as CLOCK
lazy from tools.bench_hotpaths import HASH_RANDOMIZATION as HASH_RANDOMIZATION
lazy from tools.bench_hotpaths import HASH_SEED as HASH_SEED
lazy from tools.bench_hotpaths import NATIVE_THREAD_BUDGET as NATIVE_THREAD_BUDGET
lazy from tools.bench_hotpaths import _child_cpu_counted as _child_cpu_counted
lazy from tools.bench_hotpaths import (
    fingerprint_guard,
    git_provenance,
    measure,
    provenance_guard,
    refuse_optimized_mode,
    refuse_random_hash_seed,
    refuse_uncounted_saving_run,
)

# One BLAS thread: ``process_time_ns`` sums every thread, so a spinning
# worker on a loaded host inflates the CPU figure. Forced here and printed
# beside every report (``native_threads``), as in bench_hotpaths: a report
# claiming another count timed a different thread budget.
for _var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "1"
BUILD_MODE = "optimized" if sys.flags.optimize else "standard"

# Absolute output pins (sha256 of the canonical first-run output):
# timed repeats used to compare only against the first run, so a
# workload canned on every run (first included) was its own
# reference and read as a speedup. Re-pin deliberately on a semantics
# change (see EXPECTED_DIGEST in bench_perf10_matcher).
EXPECTED_DIGEST = {
    "parse_cache": "42816293a11623c8a16b2a2ebe6ac764f3db8318005423467f03741135ab1346",
    "signature_walk": "2d68398c0b707dce7e868b8ff2e1976f9e7918a1091289cb868a5a319a913c95",
    "mask_conventions": "467245689c47bf0553a196a735703698682f2c49342c3a402296c5ec97781951",
    "variable_text": "316586bcaae69bd6e92ff8913b7c6e7f3effdd2867429ee0e4b33d78c41c82ff",
    "anchor_comments": "f06680f97650a9327791c18d14f315cfae13cd365c1a1bf23b0ee71bcb003b6d",
    "data_bindings": "57281b6b3e91b5cd1918866a6331d03298e8b2f4bb5801180f6b1b97a437f7dd",
    "prototype_lines": "90cabfb8a95a17d03a931f0f2c100e978efafc94522e61962ef794a9fc341cfd",
    "variable_lines": "ecc24e9b7ca4bd1154644ae32b357f108a8ec8202fff2738f0e26212ed464f26",
    "asm_tokens": "5c663b98f09de9861e5d89466e8c69e57e1f189b401336f28d415338bd6a4318",
    "pointer_names": "5c5126fcb51d5bf97b7aaca39b06f0dac420c7ff91b8d149ad21975d98c9d83d",
    "include_scan": "ea09914292f486dac557aa93acdefdb9bf2e54d05c9c8628f14caf185c7d31f1",
    "struct_scan": "18b568eef4bc38f54e17691e3ffd12c5342fdb679b86396de0331d42ced2ac8e",
    "named_string_reuse": "7d342fb5d5be70e800436519c0d971e91c5bdcc6f6a9cf901fc136ec49a24318",
}

CASES = (
    "parse_cache",
    "signature_walk",
    "mask_conventions",
    "variable_text",
    "anchor_comments",
    "data_bindings",
    "prototype_lines",
    "variable_lines",
    "asm_tokens",
    "pointer_names",
    "include_scan",
    "struct_scan",
    "named_string_reuse",
)


#: Divides the input sizes below. Tests raise it; pinned digests hold only at 1.
SHRINK = 1


def _sized(count: int) -> int:
    return count // SHRINK


def workload(case: str, root: Path) -> Callable[[], Any]:
    """Prepare deterministic inputs outside the timed region."""
    from rebrew.c_syntax import parser as c_parser

    functions = "".join(f"int f{i}(int x) {{ return x + {i}; }}\n" for i in range(_sized(500)))
    if case == "parse_cache":
        # Distinct source per iteration (index in a comment) so the
        # per-thread parse memo never hits within one run: this workload
        # measures parsing.  The original repeated one source 200x and
        # timed the memo, passing a parsing regression unseen.  Clear
        # before each run so a repeat (warm-up, timed sample, profile)
        # does not time the memo filled by the previous run; without it
        # the second run reads ~0.0001s against ~0.5s cold.  Output is a
        # sink list of child counts.
        sources = [(f"/* {i} */\n" + functions).encode() for i in range(_sized(200))]

        def run_parse() -> Any:
            c_parser.clear_parse_caches()
            return [c_parser.parse_c_source(src)[0].root_node.named_child_count for src in sources]

        return run_parse
    if case == "signature_walk":
        source = (
            "".join(f"int g{i}[4] = {{1, 2, 3, 4}};\n" for i in range(_sized(1000))) + functions
        )
        # Distinct source per call: function_signatures memoizes per source,
        # so repeating one source timed the memo after the first call.
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_signature() -> Any:
            # Cold claim travels with the workload: function_signatures
            # memoizes per source, so a direct repeat without main()'s
            # reset times memo hits, not the walk.
            c_parser.clear_parse_caches()
            return [c_parser.function_signatures(s) for s in variants]

        return run_signature
    if case == "mask_conventions":
        base = functions.replace("int f", "int __stdcall f")
        variants = [f"/* {i} */\n" + base for i in range(10)] + [
            f"/* {i} */\n" + functions for i in range(10)
        ]

        def run_mask() -> Any:
            # mask_msvc_syntax memoizes per source (see signature_walk).
            c_parser.clear_parse_caches()
            return [c_parser.mask_msvc_syntax(s) for s in variants]

        return run_mask
    if case == "variable_text":
        locals_ = "".join(f'int v{i} = {i}; const char *s{i} = "hello";\n' for i in range(20))
        source = "".join(f"int g{i}; void f{i}(void) {{ {locals_} }}\n" for i in range(_sized(100)))
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_variable_text() -> Any:
            # find_extern_variables memoizes per source (see signature_walk).
            c_parser.clear_parse_caches()
            return [c_parser.find_extern_variables(s, include_definitions=True) for s in variants]

        return run_variable_text
    if case == "anchor_comments":
        from rebrew.metadata.anchors import clear_anchor_cache, parse_address_anchors

        source = "".join(
            f"/* ADDRESS: S 0x{0x1000 + i * 16:x} */\n/* {'comment ' * 60}\n */\n"
            f'int f{i}(void) {{ const char *s = "/* not a comment */"; return {i}; }}\n'
            for i in range(_sized(200))
        )
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_anchor() -> Any:
            clear_anchor_cache()
            c_parser.clear_parse_caches()
            return [parse_address_anchors(s) for s in variants]

        return run_anchor
    if case == "data_bindings":
        from rebrew.metadata.anchors import clear_anchor_cache
        from rebrew.metadata.bindings import source_bindings
        from rebrew.metadata.data import save_data_metadata

        base = "".join(
            f"/* ADDRESS: S 0x{0x8000 + i * 4:x} */\nint g{i};\n" for i in range(_sized(1000))
        )
        save_data_metadata(
            root,
            {
                ("S", 0x8000 + i * 4): {"name": f"g{i}", "file": "many.c", "size": 4}
                for i in range(_sized(1000))
            },
            expected_hash=None,
        )
        # Distinct text per timed repeat: one repeated source is served by
        # the metadata-comment and anchor memos after the first call.
        variants = [f"/* {i} */\n" + base for i in range(5)]

        def run_data() -> Any:
            clear_anchor_cache()
            c_parser.clear_parse_caches()
            return [source_bindings(s, root / "many.c", "S", root, root) for s in variants]

        return run_data
    if case == "prototype_lines":
        from rebrew.metadata.anchors import clear_anchor_cache
        from rebrew.metadata.bindings import source_bindings
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            root,
            {
                ("S", 0x1000 + i * 16): {"name": f"f{i}", "file": "many.c", "size": 8}
                for i in range(_sized(500))
            },
        )
        variants = [f"/* {i} */\n" + functions for i in range(5)]

        def run_proto() -> Any:
            clear_anchor_cache()
            c_parser.clear_parse_caches()
            return [source_bindings(s, root / "many.c", "S", root, root) for s in variants]

        return run_proto
    if case == "variable_lines":
        source = "".join(
            f"/* {'padding ' * 10} */\nextern int g{i};\n" for i in range(_sized(3000))
        )
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_variable_lines() -> Any:
            c_parser.clear_parse_caches()
            return [c_parser.find_extern_variables(s) for s in variants]

        return run_variable_lines
    if case == "asm_tokens":
        source = "".join(
            f"int f{i}(void) {{ __asm {{ mov eax, g\n add eax, 1\n }} return 0; }}\n"
            for i in range(_sized(300))
        )
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_asm() -> Any:
            c_parser.clear_parse_caches()
            return [c_parser.mask_msvc_syntax(s) for s in variants]

        return run_asm
    if case == "pointer_names":
        params = ", ".join(f"int p{i}" for i in range(20))
        source = "".join(f"extern int (*callback{i})({params});\n" for i in range(_sized(300)))
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_pointer() -> Any:
            c_parser.clear_parse_caches()
            return [c_parser.find_extern_variables(s) for s in variants]

        return run_pointer
    if case == "include_scan":
        from rebrew.source.paths import rebase_includes

        (root / "local.h").write_text("int provider;\n", encoding="utf-8")
        source = (
            '#include "local.h"\nint table[] = {' + ",".join(map(str, range(_sized(5000)))) + "};\n"
        )
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_include() -> Any:
            # Cold claim travels with the workload, as in struct_scan:
            # rebase_includes parses via parse_c_source, which memoizes
            # per source text, so a direct repeat without main()'s reset
            # times memo hits, not the include scan.
            c_parser.clear_parse_caches()
            return [rebase_includes(s, root, root / "out") for s in variants]

        return run_include
    if case == "struct_scan":
        from rebrew.c_syntax.type_metadata import struct_definition_names

        source = "typedef struct ITEM { int value; } Item;\nint table[] = {"
        source += ",".join(map(str, range(_sized(5000)))) + "};\n"
        variants = [f"/* {i} */\n" + source for i in range(5)]

        def run_struct() -> Any:
            # Cold claim travels with the workload, as in anchor_comments:
            # parse_c_source memoizes per source text, so a repeat call
            # without this clear times memo hits, not the scan.
            c_parser.clear_parse_caches()
            return [sorted(struct_definition_names(s)) for s in variants]

        return run_struct
    if case == "named_string_reuse":
        from rebrew.source.inline_strings import inline_named_strings

        owner, other = root / "owner.c", root / "other.c"
        names = [f"s_value_{i}" for i in range(30)]
        owner.write_text(
            "".join(f'char {name}[] = "value";\n' for name in names)
            + "int f(void) { return "
            + "+".join(name + "[0]" for name in names)
            + "; }\n",
            encoding="utf-8",
        )
        other.write_text(
            "/* "
            + " ".join(names)
            + " */\n"
            + "".join(f"int f{i}(void) {{ return {i}; }}\n" for i in range(_sized(200))),
            encoding="utf-8",
        )

        def run() -> Any:
            c_parser.clear_parse_caches()
            return inline_named_strings(owner, "s_", [other], True)

        return run
    raise ValueError(case)


def _serialize(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    raise TypeError(type(value).__name__)


def _compare_fields(old: dict[str, Any], timing: dict[str, Any]) -> dict[str, Any]:
    """Spread verdict beside the ratio; a shift inside either span is inconclusive."""
    from tools.bench_hotpaths import compare_verdict

    verdict = compare_verdict(
        old["cpu_seconds"],
        old["cpu_samples"],
        timing["cpu_seconds"],
        timing["cpu_samples"],
        old_wall_median=old["wall_seconds"],
        old_wall_samples=old["wall_samples"],
        new_wall_median=timing["wall_seconds"],
        new_wall_samples=timing["wall_samples"],
        old_child_samples=old.get("child_cpu_samples"),
        new_child_samples=timing.get("child_cpu_samples"),
    )
    fields: dict[str, Any] = {"verdict": verdict}
    if verdict == "speedup":
        fields["speedup"] = old["cpu_seconds"] / timing["cpu_seconds"]
    return fields


def main() -> int:
    """Emit one report with medians, raw samples, output identity and profiled work."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--compare", type=Path, help="Compare CPU medians with a saved report")
    args = parser.parse_args()
    refuse_optimized_mode(parser, BUILD_MODE)
    # This runner's only output is a saveable JSON report (stdout is the
    # durable baseline form; there is no plain table mode). A report
    # timed under hash_seed='random' can never verdict, so refuse every
    # run under a random seed — not only ``--compare`` — before timing.
    refuse_random_hash_seed(parser, saving=True)
    # This runner's only output is the durable JSON report, so every run
    # saves a baseline: refuse on a self-only host before timing, not only
    # under ``--compare`` (see ``refuse_uncounted_saving_run``).
    refuse_uncounted_saving_run(parser, saving=True)
    # ``measure``/``compare_verdict`` come from bench_hotpaths: hashing only
    # this file would accept a baseline timed under a different timed
    # region or verdict rule as the same workload.
    _fp = hashlib.sha256()
    _fp.update(Path(__file__).read_bytes())
    _fp.update(Path(__file__).with_name("bench_hotpaths.py").read_bytes())
    fingerprint = _fp.hexdigest()
    saved: dict[str, Any] | None = None
    if args.compare:
        from tools.bench_hotpaths import validate_compare_baseline

        try:
            before = json.loads(args.compare.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            parser.error(f"cannot read comparison baseline {args.compare}: {exc}")
        if not isinstance(before, dict) or before.get("case") != args.case:
            parser.error(
                "--compare baseline names a different case "
                f"({before.get('case') if isinstance(before, dict) else None!r} != {args.case!r});"
                " re-measure the baseline for this case"
            )
        # This runner emits one flat case report, not a workloads map.
        # Adapt it to the shared validator's shape so the fingerprint,
        # build-mode, platform and median-recompute refusals match every
        # other runner's.
        before = {
            **before,
            "benchmark_sha256": before.get("runner_sha256"),
            "workloads": {args.case: before},
        }
        saved = before["workloads"]
        rows = {
            args.case: (
                saved[args.case].get("cpu_seconds"),
                saved[args.case].get("cpu_samples"),
                saved[args.case].get("wall_seconds"),
                saved[args.case].get("wall_samples"),
            )
        }
        try:
            validate_compare_baseline(
                before,
                fingerprint=fingerprint,
                workload_names=(args.case,),
                rows=rows,
                outputs={args.case: EXPECTED_DIGEST[args.case]},
            )
        except ValueError as exc:
            parser.error(str(exc))
    provenance = git_provenance()
    compare_fields: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as directory:
        run = workload(args.case, Path(directory))
        first = run()
        # Pin the first run itself, not only timed repeats against it: a
        # workload emptied on every run (first included) otherwise sinks
        # ``[]``/``""`` consistently, hashes it, and reads as a speedup
        # over a real baseline. Every case returns a non-empty result
        # (see tests/test_bench_source_scans.py exact-shape pins).
        assert first is not None and first not in ([], "", {}), (
            f"{args.case}: workload returned no result; refusing to time an empty path"
        )
        output = json.dumps(first, sort_keys=True, default=_serialize).encode()
        assert hashlib.sha256(output).hexdigest() == EXPECTED_DIGEST[args.case], (
            f"{args.case}: first-run output differs from the pinned digest; "
            "refusing to time different work (re-pin on a semantics change)"
        )
        # Sink every run so timed repeats themselves are verified: checking
        # one extra run after measure verified none of them, so a workload
        # emptied on exactly the timed repeats passed as a speedup.
        # Sink the raw result only: serializing it inside ``checked``
        # charged harness json work to every timed sample (measured up to
        # 200x the scan itself), so comparisons read harness speed.
        observed: list[Any] = []

        def checked() -> Any:
            result = run()
            observed.append(result)
            return result

        # Some workloads memoize per source text (parse, signature, extern,
        # mask). ``measure`` warms once untimed, which would fill those memos
        # and leave every timed sample a memo hit; clear them before each
        # timed repeat instead, so the timed work is the scan itself.

        def _reset_caches() -> None:
            from rebrew.c_syntax.parser import clear_parse_caches
            from rebrew.utils import clear_source_text_memo

            clear_parse_caches()
            clear_source_text_memo()

        timing = measure(checked, repeat=9, reset=_reset_caches)
        # Warm-up + 9 timed runs inside measure must all match the first output.
        assert len(observed) == 10, f"{args.case}: every timed run must produce output"
        assert all(seen == first for seen in observed), (
            f"{args.case}: timed repeat output differs from first run"
        )
        # Repeats also pin to the absolute digest, not only the first
        # run: the first-run check above already refuses a canned
        # everywhere workload, this refuses a repeat drifting to a
        # different (but self-consistent) shape."""
        assert all(
            hashlib.sha256(
                json.dumps(seen, sort_keys=True, default=_serialize).encode()
            ).hexdigest()
            == EXPECTED_DIGEST[args.case]
            for seen in observed
        ), f"{args.case}: timed repeat output differs from pinned digest"
        cpu_median = timing["cpu_seconds"]
        # A compare baseline from a different input edition measures a
        # different workload, not a speedup: refuse before printing one.
        if saved is not None and saved[args.case].get("output_sha256") != (
            hashlib.sha256(output).hexdigest()
        ):
            parser.error(
                "--compare baseline output_sha256 differs from this run "
                f"({saved[args.case].get('output_sha256')!r});"
                " the inputs or the measured output changed, so the figures"
                " do not describe the same work"
            )
        if not cpu_median or not math.isfinite(cpu_median):
            raise RuntimeError(
                f"{args.case}: non-positive CPU median ({cpu_median!r}); refusing to report a rate"
            )
        # The flat row is also a future baseline: a short, unpaired or
        # unrecomputable current row would verdict ``inconclusive`` (exit 0)
        # over a real regression here and be refused whole as a baseline
        # later. Refuse it now, mirroring validate_compare_baseline and the
        # perf10 runners' current-row checks.
        from tools.bench_hotpaths import validate_current_rows

        # ``timing`` itself carries no proof; the row is the flat report
        # below, whose ``output_sha256`` is this run's hash. Validate
        # that row so a proofless current row refuses here instead of
        # becoming a baseline a later ``--compare`` rejects.
        _row = {**timing, "output_sha256": hashlib.sha256(output).hexdigest()}
        try:
            validate_current_rows(
                {args.case: _row},
                rows={
                    args.case: (
                        timing["cpu_seconds"],
                        timing["cpu_samples"],
                        timing["wall_seconds"],
                        timing["wall_samples"],
                    )
                },
                outputs={args.case: EXPECTED_DIGEST[args.case]},
                require_timing=True,
            )
        except ValueError as exc:
            parser.error(str(exc))
        profile = cProfile.Profile()
        profiled = profile.runcall(run)
        # The profiled run shares this report's output hash: a workload
        # emptied only under the profiler passed as a speedup while its
        # call counts read as work. Refuse, as for the timed repeats.
        assert profiled == first, f"{args.case}: profiled run output differs from first run"
        calls: dict[str, int] = {}
        for entry in profile.getstats():
            code = entry.code
            name = (
                code if isinstance(code, str) else f"{Path(code.co_filename).name}:{code.co_name}"
            )
            calls[name] = calls.get(name, 0) + entry.callcount
        # Stamp the compare once: printing one verdict and exiting on a
        # second call could disagree if the helper ever grew state, and
        # forced every reader to trust the exit path over the report.
        fingerprint_guard(fingerprint, Path(__file__), took="timing", parser=parser)
        provenance_guard(provenance, took="timing", parser=parser)
        compare_fields = _compare_fields(saved[args.case], timing) if saved else {}
        print(
            json.dumps(
                {
                    "case": args.case,
                    "build_mode": BUILD_MODE,
                    "python": sys.version,
                    "platform": platform.platform(),
                    "clock": CLOCK,
                    "native_threads": NATIVE_THREAD_BUDGET,
                    "hash_randomization": HASH_RANDOMIZATION,
                    "hash_seed": HASH_SEED,
                    "child_cpu_counted": _child_cpu_counted(),
                    **provenance,
                    "output_sha256": hashlib.sha256(output).hexdigest(),
                    "runner_sha256": fingerprint,
                    **timing,
                    **compare_fields,
                    "calls": calls,
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
    if not saved:
        return 0
    from tools.bench_hotpaths import compare_exit_code

    return compare_exit_code([compare_fields["verdict"]])


if __name__ == "__main__":
    raise SystemExit(main())
