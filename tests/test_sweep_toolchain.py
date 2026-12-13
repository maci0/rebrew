"""Tests for the ``rebrew match toolchains`` compiler profile sweep."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from rebrew.matching.sweep import run_single_toolchain_sweep


class _FakeRes:
    def __init__(self, obj: bytes) -> None:
        self.ok = True
        self.obj_bytes = obj
        self.reloc_offsets = []
        self.typed_relocs = None


def _make_params() -> SimpleNamespace:
    return SimpleNamespace(
        cfg=SimpleNamespace(compiler_profile="msvc-6.0", compile_timeout=60),
        seed_c=Path("seed.c"),
        seed_src="int f(void){return 1;}",
        cl="wine cl",
        inc="/inc",
        cflags="/O1",
        symbol="_f",
        target_bytes=b"\x55\x8b\xec\x5d\xc3",
        va_int=0x401000,
        target_size=5,
        msvc_env={},
        cc=None,
    )


def test_vendored_enumeration_includes_msvc400() -> None:
    """The sweep's MSVC list covers the full image-backed registry line
    (every msvc profile with a cl image) — the detector can suggest any of
    these profiles, so the sweep must be able to try each."""
    from rebrew.matching.sweep import _vendored_msvc_toolchains

    toolchains = _vendored_msvc_toolchains(SimpleNamespace(compiler_profile="msvc-6.0"))
    profiles = [p for p, _cl, _inc in toolchains]
    assert "msvc-4.0" in profiles
    assert "msvc-4.2" in profiles
    assert "msvc-6.0" in profiles
    assert "msvc-6.0-sp6" in profiles
    assert "msvc-1.52" not in profiles  # 16-bit DOSBox, not a cl sweep target
    assert profiles[0] == "msvc-6.0"  # configured profile first
    # docker-only: the cl_cmd/inc_dir are inert for image-backed profiles
    assert all(cl == "" and inc == "" for _p, cl, inc in toolchains[1:])


def test_sweep_filter_matches() -> None:
    """Filter semantics: exact profile, profile prefix, version substring,
    arch substring."""
    from rebrew.matching.sweep import _sweep_filter_matches

    assert _sweep_filter_matches("msvc-6.0-sp6", "6.0-sp6-win32", ["msvc-6.0-sp6"])
    assert _sweep_filter_matches("msvc-2.0", "2.0-win32", ["msvc-2"])  # prefix
    assert _sweep_filter_matches("msvc-6.0-sp1", "6.0-sp1-win32", ["6.0"])
    assert _sweep_filter_matches("msvc-1.52", "1.52-win16", ["win16"])
    assert _sweep_filter_matches("msvc-6.0", "6.0-win32", ["6.0"])
    assert not _sweep_filter_matches("msvc-10.0", "10.0-win32", ["msvc-2"])
    assert not _sweep_filter_matches("msvc-4.0", "4.0-win32", ["5.0"])


def test_vendored_enumeration_respects_only_exclude() -> None:
    """--toolchains / --exclude-toolchains narrow the registry enumeration."""
    from rebrew.matching.sweep import _vendored_msvc_toolchains

    all_ = _vendored_msvc_toolchains(SimpleNamespace(compiler_profile="msvc-6.0"))
    profiles = [p for p, _cl, _inc in all_]
    assert "msvc-2.0" in profiles and "msvc-10.0" in profiles

    only = _vendored_msvc_toolchains(SimpleNamespace(compiler_profile="msvc-6.0"), only="6.0")
    only_p = [p for p, _cl, _inc in only]
    assert "msvc-6.0" in only_p and "msvc-6.0-sp6" in only_p
    assert "msvc-2.0" not in only_p and "msvc-10.0" not in only_p

    excl = _vendored_msvc_toolchains(
        SimpleNamespace(compiler_profile="msvc-6.0"), exclude="2.0,4.0"
    )
    excl_p = [p for p, _cl, _inc in excl]
    assert "msvc-2.0" not in excl_p and "msvc-4.0" not in excl_p
    assert "msvc-6.0" in excl_p

    # the configured profile is the baseline when it survives the filters,
    # and is never listed twice
    only_sp6 = _vendored_msvc_toolchains(
        SimpleNamespace(compiler_profile="msvc-6.0-sp6"), only="6.0-sp6"
    )
    assert only_sp6[0][0] == "msvc-6.0-sp6"

    # The 4.0 filter selects matching profiles and excludes the configured msvc-6.0 baseline.
    only_400 = _vendored_msvc_toolchains(SimpleNamespace(compiler_profile="msvc-6.0"), only="4.0")
    only_400_p = [p for p, _cl, _inc in only_400]
    assert only_400_p and all(p.startswith("msvc-4") for p in only_400_p), only_400_p

    # No duplicates: the unfiltered enumeration includes the configured
    # profile once, not once from the loop plus once as the baseline.
    assert len(profiles) == len(set(profiles))


def test_toolchain_sweep_orders_best_first(monkeypatch, capsys) -> None:
    # Two vendored toolchains: "good" compiles byte-identical, "bad" does not.
    good = b"\x55\x8b\xec\x5d\xc3"
    bad = b"\x90\x90\x90\x90\x90"
    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("good", "wine good", "/good"), ("bad", "wine bad", "/bad")],
    )
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {"_f": 0x1000})
    calls: dict[str, bytes] = {}

    def _fake_build(src, cl_cmd, inc_dir, cflags, symbol, **kw):
        calls[cl_cmd] = good if "good" in cl_cmd else bad
        return _FakeRes(calls[cl_cmd])

    monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
    monkeypatch.setattr(
        "rebrew.matching.sweep.score_candidate",
        lambda t, obj, rel, **kw: SimpleNamespace(total=0.0 if obj == good else 50.0),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep.smart_reloc_compare",
        lambda obj, tgt, rel, name_to_va=None, section_va=None, iat_region=None, **kw: (
            obj == tgt,
            len(obj),
            len(tgt),
            [],
            [],
        ),
    )

    run_single_toolchain_sweep(_make_params(), json_output=True)
    out = json.loads(capsys.readouterr().out)
    assert out["sweep"] == "toolchain"
    assert out["best"] == "good"
    assert out["results"][0]["toolchain"] == "good"
    assert out["results"][0]["matched"] is True
    assert out["results"][1]["toolchain"] == "bad"


def test_toolchain_sweep_replay_raises_compile_bound(monkeypatch, capsys) -> None:
    """An injected *clock* raises each profile compile's bound (replay).

    Without it, a slow replay machine times a profile compile out under
    ``cfg.compile_timeout`` and scores that profile inf where the original
    run scored it; production (no clock) keeps the configured bound.
    """
    from rebrew.config.constants import MAX_COMPILE_TIMEOUT

    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("good", "wine good", "/good")],
    )
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {"_f": 0x1000})
    seen: list[dict] = []

    def _fake_build(src, cl_cmd, inc_dir, cflags, symbol, **kw):
        seen.append(kw)
        return _FakeRes(b"\x55\x8b\xec\x5d\xc3")

    monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
    monkeypatch.setattr(
        "rebrew.matching.sweep.score_candidate",
        lambda t, obj, rel, **kw: SimpleNamespace(total=0.0),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep.smart_reloc_compare",
        lambda obj, tgt, rel, name_to_va=None, section_va=None, iat_region=None, **kw: (
            True,
            len(obj),
            len(tgt),
            [],
            [],
        ),
    )

    run_single_toolchain_sweep(_make_params(), json_output=True, clock=lambda: 1000.0)
    assert seen and seen[0]["timeout"] == MAX_COMPILE_TIMEOUT
    assert seen[0]["timeout_override"] == MAX_COMPILE_TIMEOUT
    assert "clock" not in seen[0]


def test_toolchain_flag_sweep_reports_per_toolchain(monkeypatch, capsys) -> None:
    """`match toolchains --flags` combines both dimensions: each
    toolchain gets its own flag sweep and the best flags are reported."""
    import json

    from rebrew.matching.sweep import run_single_toolchain_flag_sweep

    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("good", "wine good", "/good"), ("bad", "wine bad", "/bad")],
    )

    def _fake_flag_sweep(src, target, cl_cmd, inc_dir, cflags, symbol, jobs, tier=None, **kw):
        if "good" in cl_cmd:
            return [(0.0, "/O1")]
        return [(42.0, "")]

    monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_flag_sweep)

    run_single_toolchain_flag_sweep(_make_params(), tier="quick", jobs=2, json_output=True)
    out = json.loads(capsys.readouterr().out)
    assert out["sweep"] == "toolchain+flags"
    assert out["best"] == "good"
    by_name = {r["toolchain"]: r for r in out["results"]}
    assert by_name["good"]["exact"] is True
    assert by_name["good"]["flags"] == "/O1"
    assert by_name["bad"]["exact"] is False
    assert by_name["bad"]["best_score"] == 42.0


def test_toolchain_flag_sweep_threads_virtual_clock(monkeypatch, capsys) -> None:
    """`match toolchains --flags --timeout-min` bounds each profile sweep by
    the injected clock: the deadline is stamped off the same clock the sweep
    reads, so a replay sweeps the same virtual budget on any machine."""
    from rebrew.matching.sweep import run_single_toolchain_flag_sweep

    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("good", "wine good", "/good"), ("bad", "wine bad", "/bad")],
    )
    seen: list[dict[str, object]] = []

    def _fake_flag_sweep(src, target, cl_cmd, inc_dir, cflags, symbol, jobs, tier=None, **kw):
        seen.append(kw)
        return [(0.0, "/O1")] if "good" in cl_cmd else [(42.0, "")]

    monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_flag_sweep)
    ticks = iter([100.0, 200.0])

    def clock() -> float:
        return next(ticks)

    run_single_toolchain_flag_sweep(
        _make_params(), tier="quick", jobs=2, json_output=True, timeout_min=2, clock=clock
    )
    out = json.loads(capsys.readouterr().out)
    assert out["best"] == "good"
    assert [kw["deadline"] for kw in seen] == [220.0, 320.0]
    assert all(kw["clock"] is clock for kw in seen)


def test_toolchain_flag_sweep_ties_break_on_identity(monkeypatch, capsys) -> None:
    """Tied rows order by their own identity, not discovery order: a replay
    after a toolchain install must not reorder the report or its "best"."""
    from rebrew.matching.sweep import run_single_toolchain_flag_sweep

    outs = []
    for order in (("zeta", "alpha"), ("alpha", "zeta")):
        monkeypatch.setattr(
            "rebrew.matching.sweep._vendored_msvc_toolchains",
            lambda cfg, cl, inc, *a, _o=order, **k: [(n, n, "") for n in _o],
        )
        monkeypatch.setattr(
            "rebrew.matching.sweep.flag_sweep",
            lambda src, target, cl_cmd, inc_dir, cflags, symbol, jobs, tier=None, **kw: [
                (0.0, "/O1")
            ],
        )
        run_single_toolchain_flag_sweep(_make_params(), tier="quick", jobs=2, json_output=True)
        outs.append(json.loads(capsys.readouterr().out))
    assert outs[0] == outs[1]
    assert [r["toolchain"] for r in outs[0]["results"]] == ["alpha", "zeta"]
    assert outs[0]["best"] == "alpha"


def test_flag_combos_msvc_line_share_msvc_6_0_flags() -> None:
    """msvc-4.0/msvc-4.2/msvc-5.0/6.3/6.6 all fall back to the msvc-6.0 flag set in
    the sweep (they are MSVC-style compilers) — a future profile-specific
    flag set must not silently diverge the sweep for the expanded line."""
    from rebrew.matcher.compiler import generate_flag_combinations

    base = generate_flag_combinations(tier="quick", profile="msvc-6.0")
    for prof in ("msvc-4.0", "msvc-4.2", "msvc-5.0", "msvc-6.0-sp3", "msvc-6.0-sp6", "msvc-7.0"):
        combos = generate_flag_combinations(tier="quick", profile=prof)
        assert combos == base, prof
        nonempty = [c for c in combos if c]
        assert nonempty and all("/" in c for c in nonempty), prof  # MSVC-style


def test_toolchain_sweep_failed_compile_score_is_null_not_inf(monkeypatch, capsys) -> None:
    """A failed compile carries the inf sentinel score; JSON output must
    emit null for it, not crash on allow_nan=False."""
    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("broken", "wine broken", "/broken")],
    )
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda cfg: None)

    class _Failed:
        def __init__(self) -> None:
            self.ok = False
            self.obj_bytes = b""
            self.reloc_offsets: list = []
            self.typed_relocs = None

    monkeypatch.setattr(
        "rebrew.matcher.compiler.build_candidate_obj_only",
        lambda *a, **k: _Failed(),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep._installed_toolchains",
        lambda cfg, tcs: (tcs, []),
    )
    run_single_toolchain_sweep(_make_params(), json_output=True)
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["toolchain"] == "broken"
    assert out["results"][0]["score"] is None


def test_toolchain_sweep_text_score_floors_not_rounds(monkeypatch, capsys) -> None:
    """A just-inexact score (0.09997, inexact under the ``< 0.1`` exact gate)
    must print floored ``0.09`` in the text table, not nearest ``0.10`` —
    the exact-threshold string beside a mismatch exit. JSON floors; text
    must agree."""
    from rebrew.matching.sweep import run_single_toolchain_sweep

    monkeypatch.setattr(
        "rebrew.matching.sweep._vendored_msvc_toolchains",
        lambda cfg, cl, inc, *a, **k: [("only", "wine only", "/only")],
    )
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda cfg: None)
    monkeypatch.setattr(
        "rebrew.matcher.compiler.build_candidate_obj_only",
        lambda *a, **k: _FakeRes(b"\x90\x90\x90\x90\x90"),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep.score_candidate",
        lambda t, obj, rel, **kw: SimpleNamespace(total=0.09997),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep.smart_reloc_compare",
        lambda *a, **k: (False, 0, 5, [], []),
    )
    monkeypatch.setattr(
        "rebrew.matching.sweep._installed_toolchains",
        lambda cfg, tcs: (tcs, []),
    )
    run_single_toolchain_sweep(_make_params(), json_output=False)
    err = capsys.readouterr().err
    assert "0.09" in err
    assert "0.10" not in err
