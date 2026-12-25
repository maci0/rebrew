"""Tests for incremental verification logic in rebrew.verify.cli."""

import dataclasses
import hashlib
import json
import os
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any
lazy from collections.abc import Generator

import pytest
from cache_util import cache_text
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.compare.coff_reloc import build_name_to_va
from rebrew.compiler.compile import CompareResult
from rebrew.config import ProjectConfig
from rebrew.metadata.bindings import SourceBinding
from rebrew.verify.cache import (
    binary_id,
    catalog_hash,
    load_verify_cache,
    load_verify_cache_raw,
    save_verify_cache,
)
from rebrew.verify.cli import app
from rebrew.verify.hash import (
    DEFAULT_TOOLCHAIN,
    cflags_equivalent,
    compiler_config_hash,
    entry_fingerprint,
    entry_headers_fp,
    fresh_entry_fingerprint,
    headers_hash,
    source_hash,
)

runner = CliRunner()


def _make_cfg(tmp_path: Path) -> ProjectConfig:
    reversed_dir = tmp_path / "src"
    reversed_dir.mkdir(parents=True, exist_ok=True)
    target_binary = tmp_path / "target.dll"
    target_binary.write_bytes(b"MZ")
    return ProjectConfig(
        root=tmp_path,
        target_name="SERVER",
        target_binary=target_binary,
        reversed_dir=reversed_dir,
        compiler_command="wine CL.EXE",
        base_cflags="/nologo /c /MT",
        compiler_includes=tmp_path / "include",
        compiler_libs=tmp_path / "lib",
    )


def _write_cache(cfg: ProjectConfig, **overrides: Any) -> Path:
    cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {
        "version": 2,
        "compiler_hash": compiler_config_hash(cfg),
        "headers_hash": headers_hash(cfg),
        "target": cfg.target_name,
        "entries": {},
    }
    data.update(overrides)
    cache_path.write_text(cache_text(data), encoding="utf-8")
    return cache_path


_IMAGE_ID = "sha256:" + "a" * 64


@pytest.fixture
def compiler_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rebrew.verify.hash.current_compiler_image", lambda *_: _IMAGE_ID)


def _measure_for_cache(cfg: ProjectConfig, entry: SourceBinding) -> None:
    fp = fresh_entry_fingerprint(cfg, entry)
    assert fp is not None
    entry.verify_snapshot = {
        "source_hash": fp.source_hash,
        "headers_hash": fp.headers_fp,
        "cflags": fp.cflags,
        "defines": fp.defines,
        "toolchain": fp.toolchain,
        "size": fp.size,
        "module": entry.module,
        "binary_id": binary_id(cfg),
        "image_id": _IMAGE_ID,
        "catalog_hash": catalog_hash(build_name_to_va(cfg)),
    }


def _patch_verify(
    monkeypatch: pytest.MonkeyPatch,
    cfg: ProjectConfig,
    entries: list[SourceBinding],
    calls: list[int] | None = None,
) -> None:
    """Stub the five verify seams so the CLI runs the real cache and report path.

    Every entry verifies as an EXACT byte match.  When *calls* is given, each
    verified VA is appended to it in order.
    """

    def fake_require_config(*args: object, **kwargs: object) -> ProjectConfig:
        return cfg

    def fake_scan_reversed_dir(*args: object, **kwargs: object) -> list[dict[str, object]]:
        return entries

    def fake_cached_function_list(*args: object, **kwargs: object) -> list[dict[str, object]]:
        return []

    def fake_build_registry(*args: object, **kwargs: object) -> dict[int, dict[str, object]]:
        return {}

    def fake_verify_entry(
        entry: SourceBinding,
        _cfg: ProjectConfig,
        cache: object = None,
        **_kwargs: object,
    ) -> CompareResult:
        _measure_for_cache(cfg, entry)
        if calls is not None:
            calls.append(int(entry.va))
        return CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90",
            reloc_offsets=[],
            message="EXACT MATCH",
        )

    monkeypatch.setattr("rebrew.verify.hash.current_compiler_image", lambda *_: _IMAGE_ID)
    monkeypatch.setattr("rebrew.verify.cli.require_config", fake_require_config)
    monkeypatch.setattr("rebrew.verify.cli.scan_reversed_dir", fake_scan_reversed_dir)
    monkeypatch.setattr("rebrew.verify.cli.cached_function_list", fake_cached_function_list)
    monkeypatch.setattr("rebrew.verify.cli.build_function_registry", fake_build_registry)
    monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify_entry)


def _func_b_row(cfg: ProjectConfig) -> tuple[list[Any], list[dict[str, Any]]]:
    """Write ``func_b.c`` and return the (entries, results) pair for it."""
    (cfg.reversed_dir / "func_b.c").write_text("int func_b(void) { return 2; }\n", encoding="utf-8")
    entries = [
        SimpleNamespace(
            va=0x2000,
            name="func_b",
            filepath="func_b.c",
            size=8,
            origin="GAME",
            cflags="",
            symbol="",
        )
    ]
    results = [
        {
            "va": "0x00002000",
            "name": "func_b",
            "filepath": "func_b.c",
            "size": 8,
            "status": "EXACT",
            "passed": True,
            "match_percent": 100.0,
            "delta": 0,
        }
    ]
    return entries, results


def _row(name: str, va: int) -> tuple[list[Any], list[dict[str, Any]]]:
    """Return the (entries, results) pair for an EXACT match on *name* at *va*."""
    filepath = f"{name}.c"
    entries = [
        SimpleNamespace(
            va=va,
            name=name,
            filepath=filepath,
            size=16,
            origin="GAME",
            cflags="",
            symbol="",
        )
    ]
    results = [
        {
            "va": f"0x{va:08X}",
            "name": name,
            "filepath": filepath,
            "size": 16,
            "status": "EXACT",
            "message": "EXACT MATCH",
            "passed": True,
            "match_percent": 100.0,
            "delta": 0,
        }
    ]
    return entries, results


class TestCompilerConfigHash:
    def test_pe_runner_switch_invalidates_verdict_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        identities = set()
        for runner in ("wine", "wibo", "zine"):
            monkeypatch.setenv("REBREW_RUNNER", runner)
            identities.add(compiler_config_hash(cfg))
        assert len(identities) == 3

    def test_comparison_policy_changes_verification_identity(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        before = compiler_config_hash(cfg)
        cfg.check_known_bindings = True
        assert compiler_config_hash(cfg) != before

    def test_changes_when_compiler_settings_change(self, tmp_path: Path) -> None:
        cfg_a = _make_cfg(tmp_path)
        cfg_b = _make_cfg(tmp_path)
        cfg_b.base_cflags = "/O1"

        assert compiler_config_hash(cfg_a) != compiler_config_hash(cfg_b)

    def test_includes_compare_logic_hash(self, tmp_path: Path, monkeypatch: Any) -> None:
        """The hash must embed a content hash of the comparison/extraction
        modules, not just the (static during development) package version —
        a code fix that changes results must invalidate cached results."""
        import rebrew.verify.hash as verify_hash

        cfg = _make_cfg(tmp_path)
        # Deterministic + includes the logic modules (stable across calls).
        h1 = verify_hash._compare_logic_hash()
        h2 = verify_hash._compare_logic_hash()
        assert h1 == h2
        assert len(h1) == 64
        # The compiler hash embeds it: only the logic hash differs between the
        # two calls, so the digests can differ only if it is hashed in.
        before = compiler_config_hash(cfg)
        monkeypatch.setattr(verify_hash, "_compare_logic_hash", lambda: "0" * 64)
        assert compiler_config_hash(cfg) != before

    def test_logic_hash_cache_path_ignores_relative_xdg(self, monkeypatch: Any) -> None:
        """A relative XDG_CACHE_HOME must not anchor the cache in the cwd.

        The shared ``utils.xdg_cache_home`` ignores relative values (XDG
        requires absolute paths); a private reimplementation accepted one,
        so the same checkout cached under different trees per cwd.
        """
        from rebrew.utils import xdg_cache_home
        from rebrew.verify.hash import _logic_hash_cache_path

        monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache")
        assert _logic_hash_cache_path() == xdg_cache_home() / "rebrew" / "logic_hash_v1.json"
        monkeypatch.setenv("XDG_CACHE_HOME", "/abs/cache")
        assert _logic_hash_cache_path() == Path("/abs/cache/rebrew/logic_hash_v1.json")


class TestResolvedOverridesMemo:
    """The override-resolution memo must key every input the resolution reads."""

    def test_per_target_flags_do_not_leak_across_targets(self, tmp_path: Path) -> None:
        from rebrew.compiler.overrides import resolve_compile_overrides_cached

        source_dir = _make_cfg(tmp_path).reversed_dir
        cfg_a = _make_cfg(tmp_path)
        cfg_a.target_name = "SERVER"
        cfg_a.cflags = "/O1"
        cfg_b = _make_cfg(tmp_path)
        cfg_b.target_name = "CLIENT"
        cfg_b.cflags = "/O2"

        assert resolve_compile_overrides_cached(cfg_a, source_dir, "", "", "") == (None, "/O1")
        assert resolve_compile_overrides_cached(cfg_b, source_dir, "", "", "") == (None, "/O2")

    def test_library_override_write_is_seen(self, tmp_path: Path) -> None:
        from rebrew.compiler.overrides import resolve_compile_overrides_cached

        cfg = _make_cfg(tmp_path)
        library = tmp_path / "rebrew-libraries.toml"
        library.write_text('cflags = "/DOLD"\n', encoding="utf-8")
        assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "") == (
            None,
            "/DOLD",
        )

        library.write_text('cflags = "/DNEW"\n', encoding="utf-8")
        assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "") == (
            None,
            "/DNEW",
        )

    def test_a_replaced_resolver_selects_no_other_resolution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One path: the memo resolves from the library file whatever the module holds."""
        import rebrew.compiler.overrides as overrides_mod

        def _unused(*_args: object) -> tuple[str | None, str]:
            raise AssertionError("resolve_compile_overrides_cached called the replaced resolver")

        monkeypatch.setattr(overrides_mod, "resolve_compile_overrides", _unused)
        cfg = _make_cfg(tmp_path)
        (tmp_path / "rebrew-libraries.toml").write_text('cflags = "/DLIB"\n', encoding="utf-8")
        resolved = overrides_mod.resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "")
        assert resolved == (None, "/DLIB")

    def test_module_preset_is_part_of_the_key(self, tmp_path: Path) -> None:
        from rebrew.compiler.overrides import resolve_compile_overrides_cached

        cfg = _make_cfg(tmp_path)
        cfg.cflags_presets = {"GAME": "/DGAME"}
        assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "GAME") == (
            None,
            "/DGAME",
        )
        assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "SDL") != (
            None,
            "/DGAME",
        )

    def test_preset_refresh_is_seen(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A library file that only names a library is filled by the preset table."""
        import rebrew.metadata.functions as metadata_mod
        from rebrew.compiler.overrides import resolve_compile_overrides_cached

        cfg = _make_cfg(tmp_path)
        (tmp_path / "rebrew-libraries.toml").write_text('library = "REB_TEST_LIB"\n', "utf-8")
        monkeypatch.setattr(metadata_mod, "_merged_library_presets", dict)
        try:
            metadata_mod.refresh_library_presets()
            from rebrew.compiler.overrides import resolve_compile_overrides

            baseline = resolve_compile_overrides(cfg, cfg.reversed_dir, "", "", "")
            assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "") == baseline

            # A preset plugin installed after startup: the table is rebound
            # without the library file changing at all.
            monkeypatch.setattr(
                metadata_mod,
                "_merged_library_presets",
                lambda: {"REB_TEST_LIB": {"cflags": "/DPLUGIN"}},
            )
            metadata_mod.refresh_library_presets()
            assert resolve_compile_overrides_cached(cfg, cfg.reversed_dir, "", "", "") == (
                None,
                "/DPLUGIN",
            )
        finally:
            monkeypatch.undo()
            metadata_mod.refresh_library_presets()


class TestSourceHash:
    def test_hash_changes_with_file_content(self, tmp_path: Path) -> None:
        path = tmp_path / "func.c"
        path.write_text("int foo(void) { return 1; }\n", encoding="utf-8")
        hash_a = source_hash(path)

        path.write_text("int foo(void) { return 2; }\n", encoding="utf-8")
        hash_b = source_hash(path)

        assert hash_a != hash_b

    def test_aged_same_size_rewrite_reloads_cache(self, tmp_path: Path) -> None:
        """An aged file's stat cannot tell a same-size rewrite apart.

        ``load_verify_cache_raw`` validated by content hash only inside the
        2s racy window; an aged cache (or one whose mtime was restored)
        served the pre-rewrite JSON memo and sidecar indefinitely.
        """
        import rebrew.verify.cache as vc

        cfg = _make_cfg(tmp_path)
        path = vc.cache_path_for(cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("version = 1\nentries = {}\n", encoding="utf-8")
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns - 10_000_000_000))
        assert load_verify_cache_raw(cfg, isolate=False)["version"] == 1
        st = path.stat()
        path.write_text("version = 9\nentries = {}\n", encoding="utf-8")
        os.utime(path, ns=(path.stat().st_atime_ns, st.st_mtime_ns))
        assert load_verify_cache_raw(cfg, isolate=False)["version"] == 9
        # Cold memo, warm sidecar: the sidecar must not serve the stale bytes.
        with vc._VERIFY_CACHE_MEMO_LOCK:
            vc._VERIFY_CACHE_MEMO.clear()
            vc._VERIFY_CACHE_MEMO_HASH.clear()
        assert load_verify_cache_raw(cfg, isolate=False)["version"] == 9

    def test_raw_cache_clones_outside_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Hit-path ``clone_plain`` must not run under ``_VERIFY_CACHE_MEMO_LOCK``.

        The memo used to clone under that lock. Workers sharing it must still
        isolate copies with cloning outside it.
        """
        import rebrew.utils as utils
        import rebrew.verify.cache as vc

        cfg = _make_cfg(tmp_path)
        path = vc.cache_path_for(cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("version = 1\nentries = {}\n", encoding="utf-8")
        assert load_verify_cache_raw(cfg, isolate=True)["version"] == 1
        held_during_clone: list[bool] = []
        real_clone = utils.clone_plain

        def _clone(value: object) -> object:
            held_during_clone.append(vc._VERIFY_CACHE_MEMO_LOCK.locked())
            return real_clone(value)

        monkeypatch.setattr(utils, "clone_plain", _clone)
        monkeypatch.setattr(vc, "clone_plain", _clone)
        assert load_verify_cache_raw(cfg, isolate=True)["version"] == 1
        assert held_during_clone
        assert not any(held_during_clone)

    def test_source_body_busts_on_same_stat_same_tick_rewrite(self, tmp_path: Path) -> None:
        """``_source_body`` must not serve the old bytes inside the racy window.

        ``source_hash`` already drops and re-reads there; the body memo it
        shares with :func:`entry_fingerprint` kept serving the previous
        body for a same-size, same-stat rewrite, so the fingerprint's
        ``mtime_ns`` (the new stat) paired with the old ``source_hash``.
        """
        import rebrew.verify.hash as vh

        path = tmp_path / "func.c"
        path.write_text("int foo(void) { return 1; }\n", encoding="utf-8")
        st = path.stat()
        key = (str(path.resolve()), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
        _, digest_a = vh._source_body(*key)
        path.write_text("int foo(void) { return 2; }\n", encoding="utf-8")
        _, digest_b = vh._source_body(*key)
        assert digest_b != digest_a
        assert digest_b == source_hash(path)

    def test_hash_busts_when_size_changes_at_same_mtime(self, tmp_path: Path) -> None:
        """Same-ns / restored-mtime rewrite must not keep hashing old bytes.

        ``_source_bytes`` is an LRU keyed for multi-function TUs; without
        size in the key, a rewrite that preserves mtime (``cp -p``, coarse
        FS) would keep serving the previous content into verify-cache
        identity and miss invalidating stale EXACT/RELOC rows.
        """
        import os

        path = tmp_path / "func.c"
        path.write_text("int a;\n", encoding="utf-8")
        hash_a = source_hash(path)
        st = path.stat()
        path.write_text("int abcdefgh;\n", encoding="utf-8")
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        hash_b = source_hash(path)
        assert hash_a != hash_b
        assert path.stat().st_mtime_ns == st.st_mtime_ns

    def test_hash_busts_on_same_size_rename_over_at_same_mtime(self, tmp_path: Path) -> None:
        """A same-size rename-over (editor save, atomic_write_text) in one mtime
        tick changes only the inode; the memo must not serve the old bytes."""
        import os

        from rebrew.utils import read_source_text

        path = tmp_path / "func.c"
        path.write_text("int foo(void) { return 1; }\n", encoding="utf-8")
        hash_a = source_hash(path)
        text_a, _ = read_source_text(path)
        st = path.stat()
        tmp = tmp_path / "func.c.tmp"
        tmp.write_text("int foo(void) { return 2; }\n", encoding="utf-8")
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, path)
        st_b = path.stat()
        assert (st_b.st_mtime_ns, st_b.st_size) == (st.st_mtime_ns, st.st_size)
        assert source_hash(path) != hash_a
        text_b, _ = read_source_text(path)
        assert text_b != text_a

    def test_retained_bodies_stay_within_the_byte_budget(self, tmp_path: Path) -> None:
        """The source memo is bounded in bytes, not in entries.

        An edit re-keys the memo, so a ``verify --watch`` session adds one
        body per save; without a byte bound the retained total would grow
        with the length of the session.
        """
        from rebrew.verify import hash as verify_hash

        verify_hash.clear_source_memo()
        monkey_max = 4096
        original_max = verify_hash._SOURCE_MEMO_MAX_BYTES
        verify_hash._SOURCE_MEMO_MAX_BYTES = monkey_max
        try:
            for i in range(40):
                path = tmp_path / f"f{i}.c"
                path.write_text("x" * 512, encoding="utf-8")
                source_hash(path)
            retained_bytes = verify_hash._SOURCE_MEMO_BYTES
            retained_entries = len(verify_hash._SOURCE_MEMO)
            assert retained_bytes <= monkey_max
            assert retained_entries < 40
        finally:
            verify_hash._SOURCE_MEMO_MAX_BYTES = original_max
            verify_hash.clear_source_memo()

    def test_oversized_source_is_still_hashed_and_stays_readable(self, tmp_path: Path) -> None:
        """A body larger than the budget is evicted, not refused or half-held."""
        from rebrew.verify import hash as verify_hash

        verify_hash.clear_source_memo()
        original_max = verify_hash._SOURCE_MEMO_MAX_BYTES
        verify_hash._SOURCE_MEMO_MAX_BYTES = 16
        try:
            path = tmp_path / "big.c"
            path.write_text("y" * 4096, encoding="utf-8")
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            assert source_hash(path) == expected
            assert source_hash(path) == expected
            assert len(verify_hash._SOURCE_MEMO) == 1
        finally:
            verify_hash._SOURCE_MEMO_MAX_BYTES = original_max
            verify_hash.clear_source_memo()


class TestBinaryId:
    def test_same_size_rename_over_same_mtime_changes_id(self, tmp_path: Path) -> None:
        """Verify-cache identity must miss a same-size rename-over in one mtime tick.

        mtime+size alone keeps serving verdicts earned against the previous
        image after ``atomic_write_bytes`` or ``cp -p`` + ``mv``.
        """
        from rebrew.verify.cache import binary_id

        cfg = _make_cfg(tmp_path)
        path = Path(cfg.target_binary)
        path.write_bytes(b"MZAA")
        id_a = binary_id(cfg)
        st = path.stat()
        swapped = tmp_path / "target.new"
        swapped.write_bytes(b"MZBB")
        os.utime(swapped, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(swapped, path)
        assert path.stat().st_mtime_ns == st.st_mtime_ns
        assert path.stat().st_size == st.st_size
        assert path.stat().st_ino != st.st_ino
        assert binary_id(cfg) != id_a
        assert binary_id(cfg) != ""

    def test_in_place_rewrite_with_restored_mtime_changes_id(self, tmp_path: Path) -> None:
        """A same-size rewrite that restores mtime keeps the inode but not the bytes."""
        from rebrew.verify.cache import binary_id

        cfg = _make_cfg(tmp_path)
        path = Path(cfg.target_binary)
        path.write_bytes(b"MZAA")
        id_a = binary_id(cfg)
        old = path.stat()
        path.write_bytes(b"MZBB")
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = path.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )
        assert binary_id(cfg) != id_a


class TestLoadVerifyCache:
    def test_load_valid_cache(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = _write_cache(cfg)

        loaded = load_verify_cache(cache_path, cfg)
        # Version alone also passes a loader that rewrote target/hash or
        # invented entries while still advertising schema 2.
        assert loaded is not None
        assert loaded.version == 2
        assert loaded.target == cfg.target_name
        assert loaded.compiler_hash == compiler_config_hash(cfg)
        assert loaded.entries == {}

    def test_reject_invalid_json(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text("{", encoding="utf-8")

        assert load_verify_cache(cache_path, cfg) is None

    @pytest.mark.parametrize(
        "overrides",
        [
            {"target": "OTHER"},
            {"compiler_hash": "deadbeef"},
            {"binary_id": "outdated_binary_digest"},
            {"version": 99},
        ],
        ids=["target", "compiler_hash", "binary_id", "version"],
    )
    def test_reject_foreign_identity(self, tmp_path: Path, overrides: dict[str, Any]) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = _write_cache(cfg, **overrides)

        assert load_verify_cache(cache_path, cfg) is None

    def test_ignore_sidecar_from_older_parser(self, tmp_path: Path) -> None:
        """A sidecar without a parser version must not bypass the TOML parse."""
        cfg = _make_cfg(tmp_path)
        cache_path = _write_cache(cfg)
        st = cache_path.stat()
        sidecar = cache_path.with_suffix(".json")
        sidecar.write_text(
            json.dumps(
                {
                    "fingerprint": [st.st_mtime_ns, st.st_size, st.st_ino],
                    "document": {
                        "version": 2,
                        "entries": {"0xdead": {"status": "EXACT"}},
                    },
                }
            ),
            encoding="utf-8",
        )

        raw = load_verify_cache_raw(cfg)

        assert raw is not None
        assert raw["entries"] == {}
        from rebrew.verify import cache as verify_cache

        assert sidecar.read_bytes().startswith(verify_cache._VERIFY_JSON_MAGIC)

    def test_in_place_rewrite_with_restored_mtime_reloads(self, tmp_path: Path) -> None:
        """A same-size in-place rewrite that restores mtime is still a new file."""
        import os

        cfg = _make_cfg(tmp_path)
        cache_path = _write_cache(
            cfg,
            entries={"0x1000": {"status": "EXACT", "va": "0x1000", "name": "f"}},
        )
        first = load_verify_cache_raw(cfg)
        assert first is not None
        assert first["entries"]["0x1000"]["status"] == "EXACT"

        old = cache_path.stat()
        text = cache_path.read_text(encoding="utf-8")
        assert "EXACT" in text
        cache_path.write_text(text.replace("EXACT", "STALE"), encoding="utf-8")
        os.utime(cache_path, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = cache_path.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )

        second = load_verify_cache_raw(cfg)

        assert second is not None
        assert second["entries"]["0x1000"]["status"] == "STALE"


class TestCacheIdentityAgreesAcrossReaders:
    """Every reader of ``.rebrew/verify_cache.toml`` asks the same question.

    ``rebrew verify`` refuses a cache earned under a superseded compiler
    config and recompiles; a reader that re-derives a narrower identity
    predicate keeps reporting those verdicts as current, so status, todo, and
    verify disagree about the same file until the next full verify.
    """

    @staticmethod
    def _write(cfg: ProjectConfig, **overrides: Any) -> Path:
        return _write_cache(
            cfg,
            binary_id=binary_id(cfg),
            entries={
                "0x00002000": {
                    "status": "EXACT",
                    "va": "0x00002000",
                    "size": 8,
                    "filepath": "func_b.c",
                    "name": "func_b",
                    "passed": True,
                    "delta": 0,
                    "match_percent": 100.0,
                }
            },
            **overrides,
        )

    def test_own_cache_accepted_by_every_reader(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_cache_raw
        from rebrew.todo import load_verify_entries

        cfg = _make_cfg(tmp_path)
        self._write(cfg)

        # Acceptance alone is not enough: a reader that drops the EXACT row
        # (or rewrites passed/status) would still return a non-None document
        # and a one-entry map of the wrong verdict, so status/todo/verify
        # would disagree while this test stayed green.
        raw = load_cache_raw(cfg)
        assert raw is not None
        assert raw["entries"]["0x00002000"]["status"] == "EXACT"
        assert raw["entries"]["0x00002000"]["passed"] is True
        assert raw["entries"]["0x00002000"]["name"] == "func_b"

        todo = load_verify_entries(cfg)
        assert list(todo) == ["0x00002000"]
        assert todo["0x00002000"].status == "EXACT"
        assert todo["0x00002000"].passed is True
        assert todo["0x00002000"].name == "func_b"

        loaded = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        assert loaded is not None
        assert list(loaded.entries) == ["0x00002000"]
        assert loaded.entries["0x00002000"].status == "EXACT"
        assert loaded.entries["0x00002000"].passed is True
        assert loaded.entries["0x00002000"].name == "func_b"

    def test_foreign_compiler_hash_rejected_by_every_reader(self, tmp_path: Path) -> None:
        from rebrew.buildsys.residue import _nonmatching_from_cache
        from rebrew.status.collect import load_cache_raw
        from rebrew.todo import load_verify_entries

        cfg = _make_cfg(tmp_path)
        self._write(cfg, compiler_hash="deadbeef")

        assert load_cache_raw(cfg) is None
        assert load_verify_entries(cfg) == {}
        assert _nonmatching_from_cache(cfg, 0x400000, 0x1000) == []
        assert load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg) is None

    def test_rebuilt_binary_rejected_by_every_reader(self, tmp_path: Path) -> None:
        from rebrew.status.collect import load_cache_raw
        from rebrew.todo import load_verify_entries

        cfg = _make_cfg(tmp_path)
        _write_cache(cfg, binary_id="stale-binary-id")

        assert load_cache_raw(cfg) is None
        assert load_verify_entries(cfg) == {}
        assert load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg) is None


class TestLoadVerifyCacheIdentity:
    """The identity guard patchers (rebrew test) rely on before writing into
    the verify cache — a multi-target project must not let `test -t CLIENT`
    patch entries a `verify -t SERVER` wrote."""

    def test_matching_identity(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = _write_cache(
            cfg,
            entries={
                "0x00002000": {
                    "status": "EXACT",
                    "va": "0x00002000",
                    "size": 8,
                    "filepath": "func_b.c",
                    "name": "func_b",
                    "passed": True,
                    "delta": 0,
                    "match_percent": 100.0,
                }
            },
        )
        loaded = load_verify_cache(cache_path, cfg)
        # Not merely non-None: the loaded document must carry this project's
        # identity and round-trip its entry, or a loader that accepts any
        # well-formed TOML (ignoring target/compiler) passes here.
        assert loaded is not None
        assert loaded.version == 2
        assert loaded.target == cfg.target_name
        assert loaded.compiler_hash == compiler_config_hash(cfg)
        assert loaded.headers_hash == headers_hash(cfg)
        entry = loaded.entries["0x00002000"]
        assert entry.status == "EXACT"
        assert entry.passed is True
        assert entry.filepath == "func_b.c"
        assert entry.match_percent == 100.0

    def test_missing_cache_rejected(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        assert load_verify_cache(cache_path, cfg) is None


class TestPatchVerifyCacheEntries:
    """The shared STATUS-sync helper behind test/match promotions: after a
    match run promotes metadata, status/todo must read the fresh status from
    the verify cache."""

    def _make_cache(self, tmp_path: Path, cfg: ProjectConfig, status: str) -> Path:
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 2,
            "compiler_hash": compiler_config_hash(cfg),
            "headers_hash": headers_hash(cfg),
            "target": cfg.target_name,
            "entries": {
                "0x00001000": {
                    "source_hash": "abc",
                    "mtime_ns": 1,
                    "status": status,
                    "va": "0x00001000",
                    "filepath": "func_a.c",
                    "name": "func_a",
                    "symbol": "_func_a",
                    "delta": 3,
                    "match_percent": 50.0,
                    "passed": False,
                    "message": "",
                    "cflags": "",
                    "size": 8,
                }
            },
        }
        cache_path.write_text(cache_text(data), encoding="utf-8")
        source = cfg.reversed_dir / "func_a.c"
        if not source.exists():
            source.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        return cache_path

    @staticmethod
    def _inputs(cfg: ProjectConfig, va: int = 0x1000) -> dict[str, str]:
        from rebrew.verify.hash import comparison_inputs

        source = cfg.reversed_dir / "func_a.c"
        if not source.exists():
            source.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        inputs = comparison_inputs(
            cfg,
            cfg.reversed_dir / "func_a.c",
            b"",
            toolchain=DEFAULT_TOOLCHAIN,
            cflags="/O2 /Gd",
            module=cfg.target_name,
            va=va,
            context_hash="",
        )
        assert inputs is not None
        return inputs

    def _patch(self, cfg: ProjectConfig, patches: list[dict[str, Any]]) -> None:
        from rebrew.verify.cache import patch_verify_cache_entries

        for patch in patches:
            if patch["status"] != "PROVEN" and "inputs" not in patch:
                patch["inputs"] = self._inputs(cfg, int(patch["va"]))
        patch_verify_cache_entries(cfg, patches)

    def test_patches_status(self, tmp_path: Path) -> None:

        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                }
            ],
        )
        raw = tomllib.loads((tmp_path / ".rebrew" / "verify_cache.toml").read_text())
        entry = raw["entries"]["0x00001000"]
        assert entry["status"] == "RELOC"
        assert entry["passed"] is True
        assert entry["match_percent"] == 100.0
        assert entry["delta"] == 0

    @pytest.mark.parametrize(
        "percent",
        [
            pytest.param(10**400, id="positive"),
            pytest.param(-(10**400), id="negative"),
            pytest.param("bad", id="text"),
        ],
    )
    @pytest.mark.parametrize("measured", [False, True])
    @pytest.mark.parametrize("already_current", [False, True])
    def test_patch_discards_unusable_cached_percent(
        self, tmp_path: Path, percent: Any, measured: bool, already_current: bool
    ) -> None:

        cfg = _make_cfg(tmp_path)
        status = "RELOC" if measured else "PROVEN"
        cache_path = self._make_cache(tmp_path, cfg, status=status if already_current else "STUB")
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        data["entries"]["0x00001000"]["match_percent"] = percent
        cache_path.write_text(cache_text(data), encoding="utf-8")
        patch: dict[str, Any] = {"va": 0x1000, "status": status}
        if measured:
            patch.update(match_count=8, total=8, delta=0)
        self._patch(cfg, [patch])
        raw = load_verify_cache_raw(cfg)
        assert raw is not None
        entry = raw["entries"]["0x00001000"]
        assert entry["status"] == patch["status"]
        if measured:
            assert entry["match_percent"] == 100.0
        else:
            assert "match_percent" not in entry
        assert entry["delta"] == (0 if measured else 3)

    def test_patch_keeps_cached_percent_when_none_supplied(self, tmp_path: Path) -> None:
        """A promotion with no byte counts must not zero the earned percent.

        ``delta`` already falls back to the cached value when the caller
        reports no byte counts; ``match_percent`` used to fall back to 0.0 and
        overwrite the last real measurement, so todo's ROI ranking read a
        perfect match as a 0% one until the next full verify.
        """

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="NEAR_MATCHING")
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        data["entries"]["0x00001000"]["match_percent"] = 92.0
        data["entries"]["0x00001000"]["delta"] = 8
        cache_path.write_text(cache_text(data), encoding="utf-8")

        self._patch(cfg, [{"va": 0x1000, "status": "PROVEN"}])

        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert entry["status"] == "PROVEN"
        assert entry["match_percent"] == 92.0
        assert entry["delta"] == 8

    def test_patch_recomputed_percent_clamped(self, tmp_path: Path) -> None:
        """match_count above total recomputes past 100% without the clamp.

        A truncated/SIZE_MISMATCH compare can report match_count > total;
        the recomputed branch stored 200.0 while an explicit percent was
        clamped, poisoning todo's byte-diff gate. A huge-int count must
        degrade to the cached percent, not raise OverflowError mid-write.
        """
        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        self._patch(cfg, [{"va": 0x1000, "status": "RELOC", "match_count": 16, "total": 8}])
        entry = tomllib.loads((tmp_path / ".rebrew" / "verify_cache.toml").read_text())["entries"][
            "0x00001000"
        ]
        assert entry["match_percent"] == 100.0
        assert entry["delta"] == 0

        self._patch(cfg, [{"va": 0x1000, "status": "RELOC", "match_count": 10**400, "total": 8}])
        entry = tomllib.loads((tmp_path / ".rebrew" / "verify_cache.toml").read_text())["entries"][
            "0x00001000"
        ]
        assert entry["match_percent"] == 100.0

    @pytest.mark.parametrize("payload", [b"\xff\xfe not utf-8", b"[1, 2]"])
    def test_patch_ignores_unreadable_cache(self, tmp_path: Path, payload: bytes) -> None:
        """A non-UTF-8 or non-object cache degrades to "nothing to patch"."""
        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="STUB")
        cache_path.write_bytes(payload)
        self._patch(cfg, [{"va": 0x1000, "status": "RELOC", "match_count": 8, "total": 8}])
        assert cache_path.read_bytes() == payload
        assert load_verify_cache(cache_path, cfg) is None

    def test_patch_refreshes_metrics_without_status_change(self, tmp_path: Path) -> None:
        """A same-status patch still refreshes percent/delta.

        A GA run can improve NEAR_MATCHING 60% -> 92% without changing the
        status; the old status-equality guard skipped the write, so todo's
        prover queue kept reading the stale 60% and filtered the candidate out.
        """

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="NEAR_MATCHING")
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        data["entries"]["0x00001000"]["match_percent"] = 60.0
        data["entries"]["0x00001000"]["delta"] = 40
        cache_path.write_text(cache_text(data), encoding="utf-8")

        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "NEAR_MATCHING",
                    "match_count": 92,
                    "total": 100,
                    "delta": 8,
                }
            ],
        )
        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert entry["status"] == "NEAR_MATCHING"
        assert entry["match_percent"] == 92.0
        assert entry["delta"] == 8

    def test_patch_refreshes_context_hash(self, tmp_path: Path) -> None:
        """A patch carries the digest its metrics were earned under.

        ``context_hash`` is part of the row's cache identity: a patch that
        refreshed percent/delta but left the previous run's digest would let a
        later bare ``rebrew verify`` serve a verdict compiled under
        declarations.
        """

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="NEAR_MATCHING")
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        data["entries"]["0x00001000"]["context_hash"] = "stale-digest"
        cache_path.write_text(cache_text(data), encoding="utf-8")

        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "NEAR_MATCHING",
                    "match_count": 92,
                    "total": 100,
                    "delta": 8,
                    "context_hash": None,
                }
            ],
        )
        # TOML has no null: the reported bare source is stored as the empty
        # string and the store's reader maps it back to None, so the cache and
        # a JSON-era `null` mean the same thing to every consumer.
        on_disk = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert on_disk["context_hash"] == ""
        from rebrew.verify.cache import load_verify_cache_raw

        raw = load_verify_cache_raw(cfg)
        assert raw is not None
        assert raw["entries"]["0x00001000"]["context_hash"] is None

    def test_patch_absent_context_hash_leaves_entry_alone(self, tmp_path: Path) -> None:
        """A patch with no context key is not allowed to clear a stored one.

        ``None`` is a reported value (bare source); an absent key means the
        caller had no context to report, which must not be read as "bare".
        """

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="NEAR_MATCHING")
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        data["entries"]["0x00001000"]["context_hash"] = "kept-digest"
        cache_path.write_text(cache_text(data), encoding="utf-8")

        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "NEAR_MATCHING",
                    "match_count": 92,
                    "total": 100,
                    "delta": 8,
                }
            ],
        )
        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert entry["context_hash"] == "kept-digest"

    def test_patch_honors_explicit_match_percent(self, tmp_path: Path) -> None:
        """CompareResult percent wins over match_count/total recomputation.

        On SIZE_MISMATCH the patch may carry match_count against max(target,obj)
        while classify used target length — recomputing would drift the cache
        percent that status/todo read for ROI ranking.
        """

        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="SIZE_MISMATCH")
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "SIZE_MISMATCH",
                    "match_count": 5,
                    "total": 13,
                    "delta": 8,
                    "match_percent": 50.0,
                }
            ],
        )
        entry = tomllib.loads(
            (tmp_path / ".rebrew" / "verify_cache.toml").read_text(encoding="utf-8")
        )["entries"]["0x00001000"]
        assert entry["match_percent"] == 50.0
        assert entry["delta"] == 8

    def test_patch_huge_int_percent_clamps_not_raises(self, tmp_path: Path) -> None:
        """A percent past float range clamps instead of aborting the patch.

        ``float(10**400)`` raises OverflowError before _clamp_percent can
        compare; the patch path must clamp (positive to 100.0) and still
        write the row, like the match_count/total branch.
        """
        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        self._patch(
            cfg,
            [{"va": 0x1000, "status": "STUB", "match_percent": 10**400, "delta": 1}],
        )
        entry = tomllib.loads(
            (tmp_path / ".rebrew" / "verify_cache.toml").read_text(encoding="utf-8")
        )["entries"]["0x00001000"]
        assert entry["match_percent"] == 100.0

    def test_patch_keeps_percent_below_near_threshold(self, tmp_path: Path) -> None:
        """A STUB at 59.96% must not be cached as 60.0 (the NEAR_MATCHING line)."""
        from rebrew.compiler.compile import NEAR_MATCH_THRESHOLD

        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        for patch in (
            {"va": 0x1000, "status": "STUB", "match_percent": 59.96, "delta": 1},
            {"va": 0x1000, "status": "STUB", "match_count": 1499, "total": 2500},
        ):
            self._patch(cfg, [patch])
            entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
            assert entry["match_percent"] < NEAR_MATCH_THRESHOLD * 100

    def test_patch_rejects_non_int_counts_keeps_cached_percent(self, tmp_path: Path) -> None:
        """Bool/float/str byte counts must not recompute the percent.

        ``100.0 * True / 3`` read a bool as one matching byte and a float
        total truncated through the division; both now keep the cached
        50.0 instead of inventing a measured percent.
        """
        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        for patch in (
            {"va": 0x1000, "status": "STUB", "match_count": True, "total": 3},
            {"va": 0x1000, "status": "STUB", "match_count": 30, "total": 3.9},
            {"va": 0x1000, "status": "STUB", "match_count": "3", "total": 3},
            {"va": 0x1000, "status": "STUB", "match_count": -1, "total": 3},
        ):
            self._patch(cfg, [patch])
            entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
            assert entry["match_percent"] == 50.0

    def test_patch_huge_int_counts_clamp_not_raise(self, tmp_path: Path) -> None:
        """Huge int counts clamp by comparison, never float-overflow."""
        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "STUB",
                    "match_count": 10**400,
                    "total": 3,
                    "delta": 0,
                }
            ],
        )
        entry = tomllib.loads(
            (tmp_path / ".rebrew" / "verify_cache.toml").read_text(encoding="utf-8")
        )["entries"]["0x00001000"]
        assert entry["match_percent"] == 100.0

    def test_wrong_target_not_patched(self, tmp_path: Path) -> None:
        """A cache written for a different target must not be touched."""

        cfg = _make_cfg(tmp_path)
        self._make_cache(tmp_path, cfg, status="STUB")
        other = SimpleNamespace(
            root=tmp_path,
            target_name="CLIENT",
            target_binary=cfg.target_binary,
            reversed_dir=cfg.reversed_dir,
            compiler_command=cfg.compiler_command,
            base_cflags=cfg.base_cflags,
            compiler_includes=cfg.compiler_includes,
            compiler_libs=cfg.compiler_libs,
        )
        self._patch(
            other,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                }
            ],
        )
        raw = tomllib.loads((tmp_path / ".rebrew" / "verify_cache.toml").read_text())
        assert raw["entries"]["0x00001000"]["status"] == "STUB"

    def test_no_patch_when_absent(self, tmp_path: Path) -> None:
        """No cache file → no crash, no file created."""

        cfg = _make_cfg(tmp_path)
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                }
            ],
        )
        assert not (tmp_path / ".rebrew" / "verify_cache.toml").exists()

    @pytest.mark.parametrize("changed", ["source", "header"])
    def test_patch_rejects_inputs_changed_after_measurement(
        self, tmp_path: Path, changed: str
    ) -> None:
        """A verdict measured before an edit must not adopt the edited identity."""
        from rebrew.verify.hash import comparison_inputs

        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src" / "func_a.c"
        header = tmp_path / "src" / "func_a.h"
        src.write_text('#include "func_a.h"\nint f(void) { return VALUE; }\n', encoding="utf-8")
        header.write_text("#define VALUE 1\n", encoding="utf-8")
        cache_path = self._make_cache(tmp_path, cfg, status="STUB")
        inputs = comparison_inputs(
            cfg,
            src,
            b"",
            toolchain=DEFAULT_TOOLCHAIN,
            cflags="/O2 /Gd",
            module=cfg.target_name,
            va=0x1000,
            context_hash="",
        )
        assert inputs is not None
        (src if changed == "source" else header).write_text(
            "int f(void) { return 2; }\n" if changed == "source" else "#define VALUE 2\n",
            encoding="utf-8",
        )

        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                    "inputs": inputs,
                }
            ],
        )

        entries = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]
        assert "0x00001000" not in entries

    def test_patch_refreshes_freshness_guards(self, tmp_path: Path) -> None:
        """A patch records the mtime_ns + source_hash it actually measured."""
        import hashlib

        cfg = _make_cfg(tmp_path)
        src = tmp_path / "src" / "func_a.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        cache_path = self._make_cache(tmp_path, cfg, status="STUB")
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                }
            ],
        )
        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert entry["mtime_ns"] == src.stat().st_mtime_ns
        assert entry["source_hash"] == hashlib.sha256(src.read_bytes()).hexdigest()

    def test_unchanged_metrics_still_refresh_measured_identity(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="RELOC")
        self._patch(
            cfg,
            [{"va": 0x1000, "status": "RELOC", "match_count": 8, "total": 8, "delta": 0}],
        )
        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert entry["source_hash"] == self._inputs(cfg)["source_hash"]

    def test_identity_swapped_under_lock_not_patched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The identity guard must evaluate the document read INSIDE the lock.

        A concurrent process (e.g. ``verify -t OTHER`` saving a full cache)
        can swap verify_cache.toml between a pre-lock identity check and the
        locked read-modify-write; the patch must then be rejected instead of
        writing this target's status into the other target's entry at the
        same VA (the pre-fix code checked identity before acquiring the
        lock and patched whatever it found inside).
        """
        from contextlib import contextmanager

        import rebrew.verify.cache as verify_cache_mod

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="STUB")
        real_lock = verify_cache_mod._verify_cache_write_lock

        @contextmanager
        def swapping_lock(path):  # type: ignore[no-untyped-def]
            with real_lock(path):
                # Concurrent writer holds the same lock first: by the time
                # the patcher reads the file, it belongs to another target.
                data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
                data["target"] = "OTHER"
                cache_path.write_text(cache_text(data), encoding="utf-8")
                yield

        monkeypatch.setattr(verify_cache_mod, "_verify_cache_write_lock", swapping_lock)
        self._patch(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 8,
                    "total": 8,
                    "delta": 0,
                }
            ],
        )
        raw = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        assert raw["target"] == "OTHER"  # the concurrent save is intact...
        assert raw["entries"]["0x00001000"]["status"] == "STUB"  # ...and unpatched

    def test_filtered_save_preserves_concurrent_patch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import contextmanager
        from threading import Event, current_thread, main_thread

        import rebrew.verify.cache as cache_mod

        cfg = _make_cfg(tmp_path)
        cache_path = self._make_cache(tmp_path, cfg, status="STUB")
        entries, results = _func_b_row(cfg)
        waiting = Event()
        resume = Event()
        real_lock = cache_mod._verify_cache_write_lock

        @contextmanager
        def gated_lock(path: Path) -> Generator[None]:
            if current_thread() is not main_thread():
                waiting.set()
                assert resume.wait(5)
            with real_lock(path):
                yield

        monkeypatch.setattr(cache_mod, "_verify_cache_write_lock", gated_lock)
        with ThreadPoolExecutor(max_workers=1) as pool:
            saved = pool.submit(
                save_verify_cache,
                cache_path,
                cfg,
                results,
                entries,
                preserve_keys={"0x00001000"},
            )
            try:
                assert waiting.wait(5)
                cache_mod.patch_verify_cache_entries(
                    cfg,
                    [
                        {
                            "va": 0x1000,
                            "status": "RELOC",
                            "match_count": 8,
                            "total": 8,
                            "inputs": self._inputs(cfg),
                        }
                    ],
                )
            finally:
                resume.set()
            saved.result(timeout=5)

        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        preserved = loaded.entries["0x00001000"]
        assert preserved.status == "RELOC"
        assert preserved.match_percent == 100.0
        assert preserved.passed is True
        assert preserved.delta == 0
        assert loaded.entries["0x00002000"].status == "EXACT"

    def test_filtered_save_refuses_overwrite_when_prior_unreadable(self, tmp_path: Path) -> None:
        """A --skip-libraries save must not wipe preserved VAs when the prior cache is corrupt."""
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        prior = '{"version":2,"entries":{"0x00001000":{"status":"EXACT"}},'
        cache_path.write_text(prior, encoding="utf-8")

        entries, results = _func_b_row(cfg)
        save_verify_cache(
            cache_path,
            cfg,
            results,
            entries,
            preserve_keys={"0x00001000"},
        )
        # Prior bytes must survive: writing a truncated cache would erase the
        # library VA that preserve_keys was meant to keep.
        assert cache_path.read_text(encoding="utf-8") == prior

    def test_filtered_save_refuses_overwrite_when_entries_missing(self, tmp_path: Path) -> None:
        """Wrong-shape prior cache must not be replaced under preserve_keys."""
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        prior = cache_text(
            {
                "version": 2,
                "compiler_hash": compiler_config_hash(cfg),
                "target": cfg.target_name,
                "entries": None,
            }
        )
        cache_path.write_text(prior, encoding="utf-8")

        entries, results = _func_b_row(cfg)
        save_verify_cache(
            cache_path,
            cfg,
            results,
            entries,
            preserve_keys={"0x00001000"},
        )
        assert cache_path.read_text(encoding="utf-8") == prior

    def test_filtered_save_keeps_no_rows_from_another_target(self, tmp_path: Path) -> None:
        """A root-scoped cache written for a sibling target keeps none of its rows."""
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        prior = cache_text(
            {
                "version": 2,
                "compiler_hash": compiler_config_hash(cfg),
                "headers_hash": headers_hash(cfg),
                "target": "CLIENT",
                "binary_id": binary_id(cfg),
                "entries": {
                    "0x00001000": {
                        "source_hash": "abc",
                        "mtime_ns": 1,
                        "status": "EXACT",
                        "va": "0x00001000",
                        "filepath": "lib.c",
                        "name": "lib",
                        "symbol": "_lib",
                        "delta": 0,
                        "match_percent": 100.0,
                        "passed": True,
                        "message": "",
                        "size": 8,
                    }
                },
            }
        )
        cache_path.write_text(prior, encoding="utf-8")

        entries, results = _func_b_row(cfg)
        save_verify_cache(
            cache_path,
            cfg,
            results,
            entries,
            preserve_keys={"0x00001000"},
        )
        raw = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        assert raw["target"] == "SERVER"
        # The other target's verdict must not be re-stamped as this target's.
        assert "0x00001000" not in raw["entries"]
        assert raw["entries"]["0x00002000"]["status"] == "EXACT"

    def test_save_and_round_trip(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        source_path = cfg.reversed_dir / "func_a.c"
        source_path.write_text("int func_a(void) { return 1; }\n", encoding="utf-8")

        entries, results = _row("func_a", 0x10001000)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"

        save_verify_cache(cache_path, cfg, results, entries)
        loaded = load_verify_cache(cache_path, cfg)

        assert loaded is not None
        cache_entries = loaded.entries
        assert "0x10001000" in cache_entries
        assert cache_entries["0x10001000"].filepath == "func_a.c"
        assert cache_entries["0x10001000"].status == "EXACT"

    def test_save_persists_reg_delta_and_effective_match(self, tmp_path: Path) -> None:
        """The prove queue reads effective_match back from the cache.

        ``save_verify_cache`` enumerated the result fields by hand and dropped
        reg_delta/effective_match, so ``rebrew status`` always reported 0
        effective matches and never queued a provable candidate.
        """
        from rebrew.status import load_verify_details

        cfg = _make_cfg(tmp_path)
        source_path = cfg.reversed_dir / "func_a.c"
        source_path.write_text("int func_a(void) { return 1; }\n", encoding="utf-8")

        results = [
            {
                "va": "0x10001000",
                "name": "func_a",
                "filepath": "func_a.c",
                "size": 16,
                "status": "NEAR_MATCHING",
                "message": "",
                "passed": False,
                "match_percent": 96.0,
                "delta": 4,
                "reg_delta": 4,
                "effective_match": True,
            }
        ]
        entries = [
            SimpleNamespace(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                origin="GAME",
                cflags="",
                symbol="",
            )
        ]
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"

        save_verify_cache(cache_path, cfg, results, entries)
        loaded = load_verify_cache(cache_path, cfg)

        assert loaded is not None
        entry = loaded.entries["0x10001000"]
        assert entry.reg_delta == 4
        assert entry.effective_match is True
        assert load_verify_details(cfg)[0x10001000] == ("NEAR_MATCHING", True)


class TestIncrementalVerify:
    def test_scoped_save_status_describes_the_whole_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from io import StringIO

        from rich.console import Console

        import rebrew.status.render as status_render
        from rebrew.status import StatusReport, render_terminal
        from rebrew.status.collect import load_verify_info

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "func_a.c").write_text("int func_a(void) { return 1; }\n")
        entries_a, results_a = _row("func_a", 0x1000)
        entries_b, results_b = _func_b_row(cfg)
        results_b[0].update(status="COMPILE_ERROR", passed=False)
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results_a + results_b, entries_a + entries_b)
        save_verify_cache(cache_path, cfg, results_a, entries_a, preserve_keys={"0x00002000"})

        info = load_verify_info(cfg)
        assert info is not None
        assert (info.passed, info.failed, info.total) == (1, 1, 2)
        buf = StringIO()
        monkeypatch.setattr(status_render, "console", Console(file=buf, width=120))
        render_terminal(StatusReport(total_functions=2, verify_info=info))
        out = buf.getvalue()
        assert "Verify cache  1/2 byte-matched, 1 failed" in out
        assert "this run" not in out

    def test_changing_native_symbol_invalidates_cached_body(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "vendor.c").write_text(
            "int first(void) { return 1; }\nint second(void) { return 2; }\n"
        )
        entry = SourceBinding(
            va=0x10001000,
            name="vendor",
            filepath="vendor.c",
            size=16,
            symbol="_first",
            kind="LIBRARY",
            status="STUB",
        )
        calls: list[int] = []
        _patch_verify(monkeypatch, cfg, [entry], calls)
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        calls.clear()
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        assert calls == []
        entry.symbol = "_second"
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        assert calls == [entry.va]

    def test_catalog_change_invalidates_cached_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Relocation checks read the symbol catalog, so a `data set` that
        adds or moves a global remeasures rows the old catalog earned."""
        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        entry = SourceBinding(
            va=0x10001000, name="f", filepath="f.c", size=16, kind="FUNCTION", status="RELOC"
        )
        calls: list[int] = []
        _patch_verify(monkeypatch, cfg, [entry], calls)
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        calls.clear()
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        assert calls == []
        set_data_field(cfg.metadata_dir, 0x500010, "name", "data_y", "SERVER")
        set_data_field(cfg.metadata_dir, 0x500000, "name", "data_x", "SERVER")
        assert runner.invoke(app, ["--json", "--no-promote"]).exit_code == 0
        assert calls == [entry.va]

    @pytest.mark.parametrize("preserve_keys", [None, {"0x00001000"}])
    def test_identical_full_save_refreshes_verify_time(
        self, tmp_path: Path, preserve_keys: set[str] | None
    ) -> None:
        """A completed full verify must clear stale time even with identical rows."""
        from rebrew.status.collect import load_verify_info

        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        original = cache_path.read_bytes()
        support = cfg.reversed_dir / "support.c"
        support.write_text("int g_support;\n", encoding="utf-8")
        older = support.stat().st_mtime_ns - 1_000_000_000
        os.utime(cache_path, ns=(older, older))
        info = load_verify_info(cfg, sources=[support])
        assert info is not None and info.stale

        save_verify_cache(cache_path, cfg, results, entries, preserve_keys=preserve_keys)
        assert cache_path.read_bytes() == original
        info = load_verify_info(cfg, sources=[support])
        assert info is not None and info.stale == bool(preserve_keys)

    def test_unchanged_save_over_a_loaded_cache_keeps_bytes_and_advances_time(
        self, tmp_path: Path
    ) -> None:
        """The memoized document lets an identical save skip the rewrite only."""
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        original = cache_path.read_bytes()
        older = cache_path.stat().st_mtime_ns - 10_000_000_000
        os.utime(cache_path, ns=(older, older))
        loaded = load_verify_cache_raw(cfg, isolate=False)
        assert loaded is not None

        save_verify_cache(cache_path, cfg, results, entries)
        assert cache_path.read_bytes() == original
        assert cache_path.stat().st_mtime_ns > older
        assert load_verify_cache_raw(cfg, isolate=False) == loaded

        changed = [{**results[0], "status": "RELOC", "match_percent": 99.0}]
        os.utime(cache_path, ns=(older, older))
        load_verify_cache_raw(cfg, isolate=False)
        save_verify_cache(cache_path, cfg, changed, entries)
        assert cache_path.read_bytes() != original
        reread = load_verify_cache_raw(cfg, isolate=False)
        assert reread is not None
        assert reread["entries"]["0x00002000"]["status"] == "RELOC"

    def test_unchanged_save_rekeys_sidecar_in_place(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Touching unchanged bytes rewrites only the sidecar's first line."""
        import rebrew.verify.cache as cache_mod

        monkeypatch.setattr(cache_mod, "is_racy_stat", lambda _ns: False)
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        older = cache_path.stat().st_mtime_ns - 10_000_000_000
        os.utime(cache_path, ns=(older, older))
        loaded = load_verify_cache_raw(cfg, isolate=False)
        sidecar = cache_path.with_suffix(".json")
        header_len = cache_mod._VERIFY_JSON_HEADER_LEN
        inode, body = sidecar.stat().st_ino, sidecar.read_bytes()[header_len:]

        monkeypatch.setattr(cache_mod, "sha256_file_or_none", lambda _path: pytest.fail("hashed"))
        save_verify_cache(cache_path, cfg, results, entries)
        st = cache_path.stat()
        assert st.st_mtime_ns > older
        assert sidecar.stat().st_ino == inode
        raw = sidecar.read_bytes()
        assert raw[header_len:] == body
        parsed = cache_mod._parse_verify_json_header(raw[:header_len])
        assert parsed is not None
        assert parsed[0] == [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]

        monkeypatch.undo()
        monkeypatch.setattr(cache_mod, "_VERIFY_CACHE_MEMO", {})
        monkeypatch.setattr(cache_mod, "_read_cache_document", lambda _p: pytest.fail("parsed"))
        assert load_verify_cache_raw(cfg, isolate=False) == loaded

    def test_unchanged_nested_rows_skip_sanitizing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Nested values equal to the stored row are reused; changed ones still drop None."""
        import rebrew.verify.cache as cache_mod

        monkeypatch.setattr(cache_mod, "is_racy_stat", lambda _ns: False)
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        binding = {"offset": 1, "symbol": "_g", "status": "VALIDATED"}
        results = [{**results[0], "relocation_bindings": [binding]}]
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        original = cache_path.read_bytes()
        load_verify_cache_raw(cfg, isolate=False)

        calls: list[object] = []
        real = cache_mod.toml_document

        def counting(payload: object) -> object:
            calls.append(payload)
            return real(payload)

        monkeypatch.setattr(cache_mod, "toml_document", counting)
        save_verify_cache(cache_path, cfg, results, entries)
        assert calls == []
        assert cache_path.read_bytes() == original

        changed = [{**results[0], "relocation_bindings": [{**binding, "bound_va": None}]}]
        save_verify_cache(cache_path, cfg, changed, entries)
        assert calls
        reread = load_verify_cache_raw(cfg, isolate=False)
        assert reread is not None
        assert reread["entries"]["0x00002000"]["relocation_bindings"] == [binding]

    def test_only_changed_files_are_recompiled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        file_a = cfg.reversed_dir / "func_a.c"
        file_b = cfg.reversed_dir / "func_b.c"
        file_a.write_text("int func_a(void) { return 1; }\n", encoding="utf-8")
        file_b.write_text("int func_b(void) { return 2; }\n", encoding="utf-8")

        entries = [
            SourceBinding(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                cflags="",
                symbol="",
                kind="FUNCTION",
                status="EXACT",
            ),
            SourceBinding(
                va=0x10002000,
                name="func_b",
                filepath="func_b.c",
                size=16,
                cflags="",
                symbol="",
                kind="FUNCTION",
                status="EXACT",
            ),
        ]

        calls: list[int] = []
        _patch_verify(monkeypatch, cfg, entries, calls)
        # This unit test counts mocked verification, not native batch work.
        monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", lambda *a, **kw: {})

        first = runner.invoke(app, ["--json"])
        assert first.exit_code == 0, first.output
        assert len(calls) == 2

        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        assert cache_path.exists()

        calls.clear()
        second = runner.invoke(app, ["--json"])
        assert second.exit_code == 0, second.output
        assert calls == []

        same_content = file_a.read_text(encoding="utf-8")
        file_a.write_text(same_content, encoding="utf-8")
        timestamp = time.time() + 3.0
        os.utime(file_a, (timestamp, timestamp))

        calls.clear()
        third = runner.invoke(app, ["--json"])
        assert third.exit_code == 0, third.output
        assert calls == []

        file_a.write_text("int func_a(void) { return 7; }\n", encoding="utf-8")
        calls.clear()
        fourth = runner.invoke(app, ["--json"])
        assert fourth.exit_code == 0, fourth.output
        assert calls == [0x10001000]

        calls.clear()
        full_run = runner.invoke(app, ["--json", "--no-cache"])
        assert full_run.exit_code == 0, full_run.output
        assert sorted(calls) == [0x10001000, 0x10002000]

    @pytest.mark.parametrize("jobs", [1, 3])
    def test_batch_mismatch_is_compiled_alone_once(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        jobs: int,
    ) -> None:
        """CL can emit other code for a file in a batch; the single compile decides."""
        from bin_util import make_coff_obj, make_pe

        from rebrew.compiler.cache import get_project_cache
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.overrides import resolve_compile_overrides
        from rebrew.verify.cli import run_verification

        right = bytes.fromhex("b8010000004048c3")
        wrong = bytes.fromhex("33c04040484048c3")

        def built(code: bytes, name: str) -> bytes:
            return make_coff_obj(
                code + code, func_symbol=f"_{name}", extra_funcs=[(f"_{name}2", len(code))]
            )

        cfg = dataclasses.replace(
            _make_cfg(tmp_path), compiler_profile="msvc-6.0-sp5-pp", module="SERVER"
        )
        cfg.target_binary.write_bytes(make_pe(right * 6))
        names = ("odd", "good", "edited")
        for name in names:
            (cfg.reversed_dir / f"{name}.c").write_text(f"int {name}(void);\n", encoding="utf-8")
        batches: list[list[str]] = []
        alone: list[str] = []

        def batch(_spec: Any, sources: list[str], _flags: Any, workdir: Path, *_a: Any, **_k: Any):
            batches.append(sources)
            out = {}
            for source in sources:
                name = Path(source).stem
                path = workdir / f"{name}.obj"
                path.write_bytes(built(right if name == "good" else wrong, name))
                out[source] = str(path)
            return out, ""

        def single(_spec: Any, args: list[str], *, workdir: Path, **_k: Any) -> SimpleNamespace:
            name = next(Path(arg).stem for arg in args if arg.endswith(".c"))
            alone.append(name)
            code = wrong if name == "edited" else right
            (workdir / f"{name}.obj").write_bytes(built(code, name))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", batch)
        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", single)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: _IMAGE_ID
        )
        monkeypatch.setattr("rebrew.verify.hash.current_compiler_image", lambda *_: _IMAGE_ID)

        def verdicts() -> dict[str, bool]:
            entries = [
                SourceBinding(
                    va=0x401000 + 8 * i,
                    name=name,
                    symbol=f"_{name}",
                    filepath=f"{name.removesuffix('2')}.c",
                    size=8,
                    cflags="",
                    module="SERVER",
                    kind="FUNCTION",
                    status="RELOC",
                )
                for i, name in enumerate(n + suffix for n in names for suffix in ("", "2"))
            ]
            rows = run_verification(entries, cfg, jobs, 6, 0, json_output=True, name_to_va={})[3]
            return {row["name"]: row["passed"] for row in rows}

        expected = {n + suffix: n != "edited" for n in names for suffix in ("", "2")}
        assert verdicts() == expected
        assert [sorted(sources) for sources in batches] == [["edited.c", "good.c", "odd.c"]]
        assert sorted(alone) == ["edited", "odd"]
        warned = sorted(r.message.split(":")[0] for r in caplog.records if "batch" in r.message)
        assert warned == ["_odd in odd.c", "_odd2 in odd.c"]
        # Cached objects say where they come from, so nothing is compiled again.
        assert get_project_cache(cfg).count == 5
        assert verdicts() == expected
        assert (len(batches), len(alone)) == (1, 2)
        # Without a verdict nothing vouches for a batch object.
        _, flags = resolve_compile_overrides(cfg, cfg.reversed_dir, "", "", "SERVER")
        for name, compiled in (("odd", 2), ("good", 3), ("good", 3)):
            obj, error = compile_to_obj(cfg, cfg.reversed_dir / f"{name}.c", flags, tmp_path)
            assert obj is not None, error
            assert Path(obj).read_bytes() == built(right, name)
            assert len(alone) == compiled

    def test_banded_run_verifies_every_entry_once(self, tmp_path: Path, monkeypatch) -> None:
        """Banded ``run_verification`` must verify each entry exactly once.

        The drain loop seeds ``effective_jobs`` futures and refills one per
        completion; a refill that skipped or repeated an entry would report
        a plausible summary over entries never verified (or twice). Seven
        entries at jobs=3 span two refills and a partial final wave; the
        banded run must really use worker threads (else it compares the
        serial path with itself), and its result rows must match the
        jobs=1 run as a set.
        """
        import threading

        from rebrew.verify.cli import run_verification

        cfg = _make_cfg(tmp_path)
        for i in range(7):
            (cfg.reversed_dir / f"func_{i}.c").write_text(
                f"int func_{i}(void) {{ return {i}; }}\n", encoding="utf-8"
            )

        def _entries() -> list[SourceBinding]:
            return [
                SourceBinding(
                    va=0x10001000 + i * 0x10,
                    name=f"func_{i}",
                    filepath=f"func_{i}.c",
                    size=16,
                    cflags="",
                    symbol="",
                    kind="FUNCTION",
                    status="EXACT",
                )
                for i in range(7)
            ]

        calls: list[int] = []
        calls_lock = threading.Lock()
        worker_threads: set[int] = set()
        main_thread = threading.get_ident()

        def fake_verify_entry(
            entry: SourceBinding, _cfg: ProjectConfig, cache: object = None, **_kw: object
        ) -> CompareResult:
            with calls_lock:
                calls.append(int(entry.va))
                worker_threads.add(threading.get_ident())
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\x90",
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify_entry)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda _cfg: {})
        monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", lambda *a, **kw: {})

        outcomes: dict[int, tuple[list[int], list[dict[str, Any]]]] = {}
        for jobs in (1, 3):
            calls.clear()
            worker_threads.clear()
            passed, failed, fail_details, results, _fixes = run_verification(
                _entries(), cfg, jobs, total=7, cached_count=0, json_output=True
            )
            assert (passed, failed, fail_details) == (7, 0, []), jobs
            expected_vas = sorted(0x10001000 + i * 0x10 for i in range(7))
            assert sorted(calls) == expected_vas, jobs
            assert len(calls) == len(set(calls)) == 7, jobs
            if jobs > 1:
                assert worker_threads - {main_thread}, "banded run used no worker threads"
            outcomes[jobs] = (list(calls), results)
        # Planted fault: dropping the first serial call must fail the compare.
        assert sorted(outcomes[3][0]) != sorted(outcomes[1][0][1:])
        serial_rows = sorted((row["va"], row["name"], row["passed"]) for row in outcomes[1][1])
        banded_rows = sorted((row["va"], row["name"], row["passed"]) for row in outcomes[3][1])
        assert banded_rows == serial_rows

    def test_banded_run_preserves_each_entry_result_exactly(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Banded results must carry each entry's own verdict bits, not a neighbour's.

        The drain loop above proves every entry runs once, but with identical
        EXACT rows a band that started one entry late (or copied the prior
        completion's row) would still pass the set compare.  Here each VA
        yields a distinct status/delta/percent/object, and the banded rows
        must equal the jobs=1 rows lane-for-lane (exact output contract).
        The banded run must really use worker threads, else it compares the
        serial path with itself.
        """
        import threading

        from rebrew.verify.cli import run_verification

        cfg = _make_cfg(tmp_path)
        count = 7
        for i in range(count):
            (cfg.reversed_dir / f"lane_{i}.c").write_text(
                f"int lane_{i}(void) {{ return {i}; }}\n", encoding="utf-8"
            )

        def _entries() -> list[SourceBinding]:
            return [
                SourceBinding(
                    va=0x10002000 + i * 0x10,
                    name=f"lane_{i}",
                    filepath=f"lane_{i}.c",
                    size=16,
                    cflags="",
                    symbol="",
                    kind="FUNCTION",
                    status="EXACT",
                )
                for i in range(count)
            ]

        def _verdict(va: int) -> CompareResult:
            idx = (va - 0x10002000) // 0x10
            if idx % 3 == 0:
                return CompareResult(
                    matched=True,
                    status="EXACT",
                    match_percent=100.0,
                    delta=0,
                    obj_bytes=bytes([idx]) * 4,
                    reloc_offsets=[],
                    message=f"lane-{idx}-exact",
                )
            return CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=90.0 + idx,
                delta=idx,
                obj_bytes=bytes([0xFF - idx]) * 4,
                reloc_offsets=[idx],
                message=f"lane-{idx}-mismatch",
            )

        worker_threads: set[int] = set()
        main_thread = threading.get_ident()
        lock = threading.Lock()

        def fake_verify_entry(
            entry: SourceBinding, _cfg: ProjectConfig, cache: object = None, **_kw: object
        ) -> CompareResult:
            with lock:
                worker_threads.add(threading.get_ident())
            return _verdict(int(entry.va))

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify_entry)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda _cfg: {})
        monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", lambda *a, **kw: {})

        serial_passed, serial_failed, _sd, serial_results, _sf = run_verification(
            _entries(), cfg, 1, total=count, cached_count=0, json_output=True
        )
        worker_threads.clear()
        banded_passed, banded_failed, _bd, banded_results, _bf = run_verification(
            _entries(), cfg, 3, total=count, cached_count=0, json_output=True
        )
        assert worker_threads - {main_thread}, "banded run used no worker threads"
        assert (banded_passed, banded_failed) == (serial_passed, serial_failed)

        def _rows(rows: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
            return sorted(
                (
                    row["va"],
                    row["name"],
                    row["passed"],
                    row.get("status"),
                    row.get("delta"),
                    row.get("match_percent"),
                )
                for row in rows
            )

        assert _rows(banded_results) == _rows(serial_results)
        banded_by_va = {int(str(row["va"]), 16): row for row in banded_results}
        for i in range(count):
            va = 0x10002000 + i * 0x10
            expected = _verdict(va)
            row = banded_by_va[va]
            assert row["passed"] is expected.matched
            assert row["status"] == expected.status
            assert row["delta"] == expected.delta
            assert row["match_percent"] == expected.match_percent

    def test_status_always_promoted_fresh_not_cached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Verify that status promotion runs on fresh results but not on cached ones."""
        cfg = _make_cfg(tmp_path)
        file_a = cfg.reversed_dir / "func_a.c"
        file_a.write_text("int func_a(void) { return 1; }\n", encoding="utf-8")

        entries = [
            SourceBinding(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                cflags="",
                symbol="",
                status="NEAR_MATCHING",
                kind="FUNCTION",
            )
        ]

        _patch_verify(monkeypatch, cfg, entries)

        # First run: promotes status (always-on now, no --fix-status needed)
        first = runner.invoke(app, ["--json"])
        assert first.exit_code == 0, first.output
        assert "EXACT" in first.output

        # Second run: cached, status promotion not re-applied for cached results
        second = runner.invoke(app, ["--json"])
        assert second.exit_code == 0, second.output

    def test_rows_carry_the_comparison_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A row carries its comparison's byte counts and source, fresh and from the cache.

        A whole-target verification is judged by the counts a ``rebrew test --json``
        row carries (the hosted coverage records): without them a RELOC row says
        nothing about how many relocations it masked. ``source`` is the
        project-relative path a coverage record names.
        """
        cfg = _make_cfg(tmp_path)
        entries = []
        for va, name in ((0x10001000, "func_a"), (0x10002000, "func_b")):
            (cfg.reversed_dir / f"{name}.c").write_text(
                f"int {name}(void) {{ return 1; }}\n", encoding="utf-8"
            )
            entries.append(
                SourceBinding(
                    va=va, name=name, filepath=f"{name}.c", size=16, symbol="", kind="FUNCTION"
                )
            )
        compared = {
            0x10001000: CompareResult(
                matched=True,
                status="RELOC",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\x90" * 16,
                reloc_offsets=[4, 9],
                match_count=16,
                message="RELOC-NORM MATCH (2 relocs)",
            ),
            0x10002000: CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=75.0,
                delta=4,
                obj_bytes=b"\x90" * 16,
                reloc_offsets=[],
                match_count=12,
                message="NEAR_MATCHING: 4 byte diffs",
            ),
        }
        calls: list[int] = []
        _patch_verify(monkeypatch, cfg, entries)

        def run_entry(entry: SourceBinding, *_args: Any, **_kwargs: Any) -> CompareResult:
            _measure_for_cache(cfg, entry)
            calls.append(entry.va)
            return compared[entry.va]

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", run_entry)
        expected = {
            "0x10001000": {
                "source": "src/func_a.c",
                "match_count": 16,
                "total": 16,
                "obj_size": 16,
                "reloc_count": 2,
            },
            "0x10002000": {
                "source": "src/func_b.c",
                "match_count": 12,
                "total": 16,
                "obj_size": 16,
                "reloc_count": 0,
            },
        }
        for run in ("fresh", "cached"):
            outcome = runner.invoke(app, ["--json", "--no-promote"])
            rows = {row["va"]: row for row in cli_payload(outcome)["results"]}
            counts = {va: {key: rows[va].get(key) for key in expected[va]} for va in rows}
            assert counts == expected, (run, outcome.output)
        # Both compiled once, by the fresh run: the second run's rows are the cache's.
        assert sorted(calls) == [0x10001000, 0x10002000]

    def test_remote_rows_without_an_actual_image_are_remeasured(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A freshly compiled row carries its remote compile's record, as ``rebrew test --json`` does.

        The record (flags, the service's execution provenance) belongs to this
        run's compile: a row served from the cache ran no compile and carries null.
        """
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "func_a.c").write_text("int func_a(void) { return 1; }\n")
        entries = [
            SourceBinding(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                symbol="",
                kind="FUNCTION",
            )
        ]
        record = {
            "flags": ["/O2", "/c"],
            "execution": {
                "status": "admitted",
                "kind": "registry",
                "digest": "sha256:" + "ab" * 32,
            },
        }
        compared = CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90" * 16,
            reloc_offsets=[],
            match_count=16,
            message="EXACT MATCH",
            remote_compile=record,
        )
        _patch_verify(monkeypatch, cfg, entries)
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", lambda *_a, **_k: compared)
        compiles = []
        for _run in ("first", "second"):
            outcome = runner.invoke(app, ["--json", "--no-promote"])
            compiles.append(cli_payload(outcome)["results"][0]["compile"])
        assert compiles == [record, record]

    def test_cache_hit_reports_the_same_row_bytes_as_a_fresh_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second run must not rewrite the report for an unchanged verdict.

        The fresh path built its row in verify's own literal order while the
        cache hit rebuilt it from the entry field order, so the same verdict
        serialized to different bytes once the cache started serving it, and
        ``.rebrew/verify_baseline.toml`` churned on every re-run.
        """
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "func_a.c").write_text(
            "int func_a(void) { return 1; }\n", encoding="utf-8"
        )
        entries = [
            SourceBinding(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                cflags="",
                symbol="",
                status="EXACT",
                kind="FUNCTION",
            )
        ]

        _patch_verify(monkeypatch, cfg, entries)

        baseline_path = cfg.root / ".rebrew" / "verify_baseline.toml"
        first = runner.invoke(app, ["--json"])
        assert first.exit_code == 0, first.output
        fresh = baseline_path.read_text(encoding="utf-8")
        second = runner.invoke(app, ["--json"])
        assert second.exit_code == 0, second.output
        cached = baseline_path.read_text(encoding="utf-8")

        # Everything but the by-design wall-clock stamp must match byte for byte.
        # Compared as text, not as dicts: dict equality ignores key order, which
        # is the whole property under test here.
        def without_timestamp(doc: str) -> str:
            return cache_text({k: v for k, v in tomllib.loads(doc).items() if k != "timestamp"})

        assert without_timestamp(fresh) == without_timestamp(cached)

    def test_reannotated_module_is_reverified(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A marker moved to a new module at the same VA and source is a
        different function identity.  The stored row carries the module name
        in the report, so serving the old row re-reports the function under
        the previous module and the writer persists that name."""
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "func_a.c").write_text(
            "int func_a(void) { return 1; }\n", encoding="utf-8"
        )
        entries = [
            SourceBinding(
                va=0x10001000,
                name="func_a",
                filepath="func_a.c",
                size=16,
                cflags="",
                symbol="",
                module="OLD",
                status="EXACT",
                kind="FUNCTION",
            )
        ]

        calls: list[int] = []
        _patch_verify(monkeypatch, cfg, entries, calls)

        first = runner.invoke(app, ["--json"])
        assert first.exit_code == 0, first.output
        assert calls == [0x10001000]

        calls.clear()
        second = runner.invoke(app, ["--json"])
        assert second.exit_code == 0, second.output
        assert calls == []

        entries[0].module = "NEW"
        calls.clear()
        third = runner.invoke(app, ["--json"])
        assert third.exit_code == 0, third.output
        assert calls == [0x10001000]


class TestHeadersHash:
    def test_empty_when_no_headers(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        # reversed_dir exists but has no .h files; the hash is still a
        # stable digest (it also covers the external -I include dirs).
        result = headers_hash(cfg)
        assert isinstance(result, str)
        assert len(result) == 64
        assert headers_hash(cfg) == result  # deterministic

    def test_headers_hash_memo_is_thread_safe(self, tmp_path: Path) -> None:
        """Concurrent fills must not race the clear-then-store eviction."""
        import threading

        from thread_util import join_all

        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.h").write_text("typedef int A;\n", encoding="utf-8")
        vh._HEADERS_HASH_CACHE.clear()
        errors: list[BaseException] = []
        digests: list[str] = []
        digests_lock = threading.Lock()

        def _worker() -> None:
            try:
                local = [headers_hash(cfg) for _ in range(32)]
                with digests_lock:
                    digests.extend(local)
            except BaseException as exc:
                with digests_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(16)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []
        assert digests
        assert all(d == digests[0] for d in digests)
        assert len(vh._HEADERS_HASH_CACHE) <= vh._HEADERS_HASH_CACHE_MAX

    def test_changes_when_external_include_header_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An edit to a header OUTSIDE reversed_dir (-I dir) must change the
        hash — the verify cache covers external include dirs too.  The
        include fingerprint is memoized per process (compile-cache design);
        clearing the memo simulates the next CLI invocation."""
        from rebrew.compiler.cache import include_fingerprint

        cfg = _make_cfg(tmp_path)
        # Point compiler_includes at a real directory with a header.
        inc = tmp_path / "include"
        inc.mkdir()
        (inc / "zlib.h").write_text("typedef int uInt;\n", encoding="utf-8")
        cfg.compiler_includes = inc
        include_fingerprint.cache_clear()
        hash_v1 = headers_hash(cfg)
        (inc / "zlib.h").write_text("typedef long uInt;\n", encoding="utf-8")
        include_fingerprint.cache_clear()
        hash_v2 = headers_hash(cfg)
        assert hash_v1 != hash_v2

    def test_parallel_misses_hash_once_per_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Concurrent ``headers_hash`` misses on one tree share one hash.

        The clear-then-store eviction runs under the lock, but the hashing
        itself ran unlocked, so N threads expiring onto the same tree paid
        N full header walks at once.  One leader hashes; peers recheck.
        """
        import threading

        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef int BOOL;\n", encoding="utf-8")
        # Age the header out of the racy window so the stat key is stable.
        header = cfg.reversed_dir / "types.h"
        st = header.stat()
        os.utime(header, ns=(st.st_atime_ns, time.time_ns() - 10 * 10**9))

        reads: list[Path] = []
        reads_lock = threading.Lock()
        real_digest = vh._headers_digest

        def counted_reads(entries: Any, ext: Any) -> str:
            paths = [path for path, *_rest in entries]
            with reads_lock:
                reads.extend(paths)
            return real_digest(entries, ext)

        monkeypatch.setattr(vh, "_headers_digest", counted_reads)
        from thread_util import join_all

        results: list[str] = []
        errors: list[BaseException] = []
        results_lock = threading.Lock()

        def _hash_once() -> None:
            try:
                digest = headers_hash(cfg)
                with results_lock:
                    results.append(digest)
            except BaseException as exc:
                with results_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_hash_once) for _ in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads, timeout=10)
        assert errors == []
        assert len(set(results)) == 1
        assert reads.count(header) == 1

    def test_changes_when_header_added(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        hash_before = headers_hash(cfg)

        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")
        hash_after = headers_hash(cfg)

        assert hash_before != hash_after

    def test_changes_when_header_modified(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")
        hash_v1 = headers_hash(cfg)

        header.write_text("typedef int BOOL;\ntypedef unsigned int UINT;\n", encoding="utf-8")
        hash_v2 = headers_hash(cfg)

        assert hash_v1 != hash_v2

    def test_changes_when_header_rewrite_restores_mtime(self, tmp_path: Path) -> None:
        """A same-size in-place rewrite that restores mtime still moves the hash."""
        cfg = _make_cfg(tmp_path)
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")
        hash_v1 = headers_hash(cfg)

        old = header.stat()
        header.write_text("typedef int BLOB;\n", encoding="utf-8")
        os.utime(header, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = header.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )

        assert headers_hash(cfg) != hash_v1

    def test_stable_across_calls(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef int BOOL;\n", encoding="utf-8")
        h1 = headers_hash(cfg)
        h2 = headers_hash(cfg)
        assert h1 == h2
        assert isinstance(h1, str) and len(h1) == 64

    def test_includes_nested_headers(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        sub = cfg.reversed_dir / "include"
        sub.mkdir()
        (sub / "structs.h").write_text("struct Foo { int x; };\n", encoding="utf-8")
        hash_with = headers_hash(cfg)

        (sub / "structs.h").write_text("struct Foo { int x; int y; };\n", encoding="utf-8")
        hash_changed = headers_hash(cfg)

        assert hash_with != hash_changed

    def test_unreadable_header_is_not_dropped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A header whose read fails must still move the digest.

        Skipping it made the tree hash the same as one that never contained
        the header, so a cached PASS survived an edit the failed read hid.
        """
        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")
        vh._HEADERS_HASH_CACHE.clear()
        with_reads = headers_hash(cfg)

        real_open = Path.open

        def _fail_on_types(self: Path, *args: object, **kwargs: object) -> object:
            if self.name == "types.h":
                raise OSError("simulated read failure")
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", _fail_on_types)
        vh._HEADERS_HASH_CACHE.clear()
        unreadable = headers_hash(cfg)
        monkeypatch.undo()

        assert unreadable != with_reads
        # And restoring readability returns to the original digest, so the
        # unreadable marker is a distinct state rather than a ratchet.
        vh._HEADERS_HASH_CACHE.clear()
        assert headers_hash(cfg) == with_reads

    def test_unreadable_header_changes_the_stat_fingerprint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The memo key must not alias a run that could not stat the header."""
        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef int BOOL;\n", encoding="utf-8")
        assert len(vh._header_entries(cfg.reversed_dir)) == 1

        monkeypatch.setattr(Path, "stat", lambda self: (_ for _ in ()).throw(OSError("boom")))
        during = vh._header_entries(cfg.reversed_dir)
        assert tuple((name, *stat) for _path, _rel, name, stat in during) == (
            (str(cfg.reversed_dir / "types.h"), -1, -1, -1, -1),
        )


class TestHeadersHashCacheInvalidation:
    def test_load_ignores_headers_hash(self, tmp_path: Path) -> None:
        """The global headers_hash is informational now — per-entry
        ``headers_fp`` is the authoritative header invalidation, so a stale
        global hash must NOT reject the whole cache."""
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)

        # Write a cache with an intentionally wrong headers_hash
        data = {
            "version": 2,
            "compiler_hash": compiler_config_hash(cfg),
            "headers_hash": "deadbeef",
            "target": cfg.target_name,
            "entries": {},
        }
        cache_path.write_text(cache_text(data), encoding="utf-8")

        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        assert loaded.target == cfg.target_name
        assert loaded.entries == {}
        assert loaded.headers_hash == "deadbeef"

    def test_cache_hit_when_headers_hash_matches(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)

        # Write a cache with the correct headers_hash (no headers present)
        data = {
            "version": 2,
            "compiler_hash": compiler_config_hash(cfg),
            "headers_hash": headers_hash(cfg),
            "target": cfg.target_name,
            "entries": {},
        }
        cache_path.write_text(cache_text(data), encoding="utf-8")

        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        assert loaded.target == cfg.target_name
        assert loaded.entries == {}
        assert loaded.headers_hash == headers_hash(cfg)

    def test_save_persists_headers_hash(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        (cfg.reversed_dir / "types.h").write_text("typedef int BOOL;\n", encoding="utf-8")

        source_path = cfg.reversed_dir / "func.c"
        source_path.write_text("int func(void) { return 0; }\n", encoding="utf-8")
        entries, results = _row("func", 0x10001000)
        save_verify_cache(cache_path, cfg, results, entries)

        raw = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        assert raw["headers_hash"] == headers_hash(cfg)
        assert raw["headers_hash"] != ""


class TestVerifyCacheDump:
    """The cache rewrite round-trips through ``rtoml`` and ``tomllib``."""

    def test_scalar_rows_round_trip(self) -> None:
        from rebrew.verify.cache import _dump

        document = {
            "version": 2,
            "compiler_hash": "ab",
            "target": "server",
            "entries": {
                "0x10000000": {
                    "status": "EXACT",
                    "va": "0x10000000",
                    "match_percent": 100.0,
                    "passed": True,
                    "message": 'say "hi"',
                    "context_hash": None,
                    "delta": 0,
                }
            },
            "headers_hash": "cd",
            "binary_id": "ef",
        }
        generic = tomllib.loads(_dump(document))
        flat = tomllib.loads(_dump(document))
        assert flat == generic
        assert flat["entries"]["0x10000000"]["context_hash"] == ""
        assert flat["entries"]["0x10000000"]["match_percent"] == 100.0

    def test_nested_row_round_trips(self) -> None:
        from rebrew.verify.cache import _dump

        document = {
            "version": 2,
            "entries": {"0x10000000": {"status": "EXACT", "files": ["a.c"]}},
        }
        generic = tomllib.loads(_dump(document))
        assert tomllib.loads(_dump(document)) == generic


class TestVerifyBaselineDump:
    """The baseline rewrite round-trips through ``rtoml`` and ``tomllib``."""

    def test_summary_and_rows_round_trip(self) -> None:
        from rebrew.verify.cache import _dump

        document = {
            "schema_version": 2,
            "target": "server",
            "context_hash": None,
            "dry_run": False,
            "size_divergences": [],
            "compiler_hash": "ab",
            "summary": {
                "total": 1,
                "passed": 1,
                "library_providers": {"compiled": 0, "prebuilt": 0},
            },
            "results": [
                {
                    "status": "EXACT",
                    "match_percent": 100.0,
                    "passed": True,
                    "message": 'say "hi"',
                    "context_hash": None,
                    "delta": 0,
                }
            ],
        }
        generic = tomllib.loads(_dump(document))
        flat = tomllib.loads(_dump(document))
        assert flat == generic
        assert flat["context_hash"] == ""
        assert flat["results"][0]["match_percent"] == 100.0
        assert flat["size_divergences"] == []

    def test_mixed_result_list_round_trips(self) -> None:
        from rebrew.verify.cache import _dump

        document = {"results": [{"status": "EXACT"}, "nope"]}
        generic = tomllib.loads(_dump(document))
        assert tomllib.loads(_dump(document)) == generic


@pytest.mark.usefixtures("compiler_image")
class TestHitChecksTheResolvedSource:
    """A cache hit stats the path the fingerprint resolved. It does not resolve again."""

    def test_hit_does_not_resolve_the_source_twice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.discovery import contained_path

        cfg, _shared, _other = _seed_current_cache(tmp_path)
        hit_resolves = {"n": 0}

        def counting(*args: object, **kwargs: object) -> Path | None:
            hit_resolves["n"] += 1
            return contained_path(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr("rebrew.verify.cli.contained_path", counting)
        count, cached = _prepare_cached(cfg)
        assert count == 2
        assert cached == 2
        assert hit_resolves["n"] == 0


class TestFreshFingerprintReuse:
    """The save re-stats the resolved source. It does not resolve the roots again."""

    def test_unchanged_source_does_not_resolve_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")

        class _Source:
            filepath = "a.c"
            size = 4
            cflags = ""
            module = ""
            toolchain = ""

        entry = _Source()
        first = entry_fingerprint(cfg, entry)
        assert first is not None

        def refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("contained_path")

        monkeypatch.setattr("rebrew.source.discovery.contained_path", refuse)
        assert fresh_entry_fingerprint(cfg, entry) is first

    def test_shared_sibling_fingerprint_is_reused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.hash import share_entry_fingerprint

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")

        class _Source:
            filepath = "a.c"
            size = 4
            cflags = ""
            module = ""
            toolchain = ""

        first, sibling = _Source(), _Source()
        base = entry_fingerprint(cfg, first)
        assert base is not None
        shared = dataclasses.replace(base, size=8)
        share_entry_fingerprint(first, sibling, shared)

        def refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("contained_path")

        monkeypatch.setattr("rebrew.source.discovery.contained_path", refuse)
        assert fresh_entry_fingerprint(cfg, sibling, require_same_stat=True) is shared

    def test_unstashed_source_shares_nothing(self, tmp_path: Path) -> None:
        from rebrew.verify.hash import share_entry_fingerprint

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")

        class _Source:
            filepath = "a.c"
            size = 4
            cflags = ""
            module = ""
            toolchain = ""

        base = entry_fingerprint(cfg, _Source())
        assert base is not None
        sibling = _Source()
        share_entry_fingerprint(_Source(), sibling, base)
        assert fresh_entry_fingerprint(cfg, sibling) == base

    def test_stash_stays_bounded_over_a_long_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A run that fingerprints more entries than the cap must not pin them all.

        The stash holds a row per entry until the caller drops it, so a
        full-tree verify grew it without bound.  Past the cap the oldest
        rows fall out and their writers recompute instead.
        """
        import rebrew.verify.hash as vh

        monkeypatch.setattr(vh, "_FRESH_FINGERPRINTS_MAX", 4)

        class _Source:
            filepath = "a.c"
            size = 4
            cflags = ""
            module = ""
            toolchain = ""

        fingerprint = vh.EntryFingerprint("t", "c", "d", 4, "h", "s", 1, "/tmp/a.c")
        entries = [_Source() for _ in range(6)]
        for entry in entries:
            vh._remember_fingerprint(entry, fingerprint, 1, 2, 3, 4, "/tmp/a.c")
        assert len(vh._FRESH_FINGERPRINTS) <= 4
        # The newest entry survives; the oldest was evicted, never wrong-served.
        assert vh._recall_fingerprint(entries[-1]) is not None
        assert vh._recall_fingerprint(entries[0]) is None

    def test_in_place_rewrite_with_restored_mtime_recomputes(self, tmp_path: Path) -> None:
        """Reuse must key change time, not just mtime/size/inode.

        A same-size in-place rewrite that restores mtime keeps the inode.
        Reusing the earlier fingerprint would store this run's verdict under
        the previous body's source hash, so a later revert serves it back.
        """
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "a.c"
        src.write_text("int a(void) { return 1; }\n", encoding="utf-8")

        class _Source:
            filepath = "a.c"
            size = 4
            cflags = ""
            module = ""
            toolchain = ""

        entry = _Source()
        first = entry_fingerprint(cfg, entry)
        assert first is not None
        old = src.stat()
        src.write_text("int a(void) { return 2; }\n", encoding="utf-8")
        os.utime(src, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = src.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )
        # A writer about to store a verdict measured against ``first`` must
        # not bless it under the rewritten body's fingerprint.
        assert fresh_entry_fingerprint(cfg, entry, require_same_stat=True) is None
        fresh = fresh_entry_fingerprint(cfg, entry)
        assert fresh is not None
        assert fresh is not first
        assert fresh.source_hash != first.source_hash


class TestStaleSaveIsDropped:
    """A save must not stamp a verdict onto a source state it never measured."""

    def test_changed_source_after_measurement_is_not_stored(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        entry = entries[0]
        entry.verify_snapshot = {
            "source_hash": "measured-source",
            "headers_hash": entry_headers_fp(cfg, cfg.reversed_dir / "func_b.c", ""),
            "toolchain": DEFAULT_TOOLCHAIN,
            "cflags": "",
            "size": entry.size,
            "module": "",
        }
        (cfg.reversed_dir / "func_b.c").write_text(
            "int func_b(void) { return 3; }\n", encoding="utf-8"
        )
        save_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg, results, entries)
        loaded = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        assert loaded is not None
        assert "0x00002000" not in loaded.entries

    @pytest.mark.parametrize("changed_input", ["defines", "compiler", "context"])
    def test_changed_compile_identity_after_measurement_is_not_stored(
        self, tmp_path: Path, changed_input: str
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cfg.defines = ["MODE=1"]
        entries, results = _func_b_row(cfg)
        entry = entries[0]
        measured = entry_fingerprint(cfg, entry)
        assert measured is not None
        entry.verify_snapshot = {
            "source_hash": measured.source_hash,
            "headers_hash": measured.headers_fp,
            "toolchain": measured.toolchain,
            "cflags": measured.cflags,
            "defines": measured.defines,
            "compiler_hash": compiler_config_hash(cfg),
            "context_hash": "measured-context",
            "size": entry.size,
            "module": "",
            "binary_id": binary_id(cfg),
        }
        if changed_input == "defines":
            cfg.defines = ["MODE=2"]
        elif changed_input == "compiler":
            cfg.check_known_bindings = True
        else:
            results[0]["context_hash"] = "different-context"

        save_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg, results, entries)
        loaded = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        assert loaded is not None
        assert "0x00002000" not in loaded.entries

    def test_matching_context_is_stored(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        entry = entries[0]
        measured = entry_fingerprint(cfg, entry)
        assert measured is not None
        entry.verify_snapshot = {
            "source_hash": measured.source_hash,
            "headers_hash": measured.headers_fp,
            "toolchain": measured.toolchain,
            "cflags": measured.cflags,
            "defines": measured.defines,
            "compiler_hash": compiler_config_hash(cfg),
            "context_hash": "matching-context",
            "size": entry.size,
            "module": "",
            "binary_id": binary_id(cfg),
        }
        results[0]["context_hash"] = "matching-context"

        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        assert loaded.entries["0x00002000"].context_hash == "matching-context"

    def test_compiler_change_while_waiting_for_write_lock_drops_save(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextlib

        import rebrew.verify.cache as verify_cache

        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        entry = entries[0]
        measured = entry_fingerprint(cfg, entry)
        assert measured is not None
        entry.verify_snapshot = {
            "source_hash": measured.source_hash,
            "headers_hash": measured.headers_fp,
            "toolchain": measured.toolchain,
            "cflags": measured.cflags,
            "defines": measured.defines,
            "compiler_hash": compiler_config_hash(cfg),
            "context_hash": None,
            "size": entry.size,
            "module": "",
            "binary_id": binary_id(cfg),
        }

        @contextlib.contextmanager
        def change_before_lock(path: Path):
            del path
            cfg.base_cflags = "/Od"
            yield

        monkeypatch.setattr(verify_cache, "_verify_cache_write_lock", change_before_lock)
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        save_verify_cache(cache_path, cfg, results, entries)
        assert not cache_path.exists()

    def test_changed_source_after_hit_validation_is_not_stored(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        entries, results = _func_b_row(cfg)
        entry = entries[0]
        measured = entry_fingerprint(cfg, entry)
        assert measured is not None
        entry.verify_snapshot = {
            "source_hash": measured.source_hash,
            "headers_hash": measured.headers_fp,
            "toolchain": measured.toolchain,
            "cflags": measured.cflags,
            "size": entry.size,
            "module": "",
        }
        (cfg.reversed_dir / "func_b.c").write_text(
            "int func_b(void) { return 4; }\n", encoding="utf-8"
        )
        save_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg, results, entries)
        loaded = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        assert loaded is not None
        assert "0x00002000" not in loaded.entries


class TestEntryHeadersFp:
    def test_reached_header_edit_changes_fp(self, tmp_path: Path) -> None:
        """A header the source reaches shapes the entry fingerprint."""
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "func.c"
        src.write_text('#include "types.h"\nint func(void){return 0;}\n', encoding="utf-8")
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")

        fp1 = entry_headers_fp(cfg, src, "")
        header.write_text("typedef long BOOL;\n", encoding="utf-8")
        fp2 = entry_headers_fp(cfg, src, "")
        assert fp1 != fp2

    def test_comparison_inputs_see_a_header_edited_during_a_batch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A verdict measured on new header bytes must not be stored with the old identity."""
        from rebrew.compiler import cache as compiler_cache
        from rebrew.verify.hash import comparison_inputs, comparison_inputs_current

        monkeypatch.setattr(compiler_cache, "is_racy_stat", lambda *_args: False)
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "func.c"
        src.write_text('#include "types.h"\nint func(void){return 0;}\n', encoding="utf-8")
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")
        with compiler_cache.include_cache_scope():
            inputs = comparison_inputs(
                cfg, src, b"", toolchain=None, cflags="", module="", va=0x1000
            )
            assert comparison_inputs_current(cfg, src, inputs)
            header.write_text("typedef long BOOL;\n", encoding="utf-8")
            assert not comparison_inputs_current(cfg, src, inputs)

    def test_unreached_header_edit_keeps_fp(self, tmp_path: Path) -> None:
        """A header the source never reaches must not invalidate the entry."""
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "func.c"
        src.write_text("int func(void){return 0;}\n", encoding="utf-8")
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")

        fp1 = entry_headers_fp(cfg, src, "")
        header.write_text("typedef long BOOL;\n", encoding="utf-8")
        fp2 = entry_headers_fp(cfg, src, "")
        assert fp1 == fp2
        assert fp1 != ""

    def test_nested_shared_dir_is_an_include_root_without_a_parents_walk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A source under shared/sub hashes the shared root. A sibling does not.

        The check used to walk ``Path.parents`` once per source.
        """
        cfg = _make_cfg(tmp_path)
        shared = tmp_path / "src" / "shared"
        nested = shared / "sub"
        nested.mkdir(parents=True)
        sibling = tmp_path / "src" / "shared-extra"
        sibling.mkdir()
        cfg.shared_dir = shared
        under = nested / "func.c"
        under.write_text("int func(void){return 1;}\n", encoding="utf-8")
        beside = sibling / "func.c"
        beside.write_text("int func(void){return 1;}\n", encoding="utf-8")
        seen: dict[str, list[str]] = {}

        def capture(
            content: str,
            source_dir: str | None,
            include_dirs: list[str],
            *,
            flags_style: str | None,
        ) -> str:
            seen["dirs"] = list(include_dirs)
            return "digest"

        monkeypatch.setattr("rebrew.compiler.cache.header_dependency_hash", capture)

        def refuse(self: Path, other: object, /, *args: object, **kwargs: object) -> bool:
            raise AssertionError("parents walk")

        monkeypatch.setattr(Path, "is_relative_to", refuse)
        assert entry_headers_fp(cfg, under, "") == "digest"
        assert str(shared.resolve()) in seen["dirs"]
        assert entry_headers_fp(cfg, beside, "") == "digest"
        assert str(shared.resolve()) not in seen["dirs"]

    def test_header_style_follows_entry_toolchain(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        source = cfg.reversed_dir / "func.c"
        source.write_text("int func(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(type(cfg), "posix_style", True)
        monkeypatch.setattr(
            "rebrew.compiler.cache.header_dependency_hash",
            lambda *args, flags_style: flags_style,
        )

        assert entry_headers_fp(cfg, source, "") == "posix"
        assert entry_headers_fp(cfg, source, "", toolchain="msvc-6.0") == "msvc"

    def test_force_include_tracks_extensionless_files(self, tmp_path: Path) -> None:
        """Changing an extensionless forced include invalidates verification."""
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "func.c"
        src.write_text("int func(void){return 0;}\n", encoding="utf-8")
        header = cfg.reversed_dir / "settings"
        header.write_text("typedef int BOOL;\n", encoding="utf-8")

        fp1 = entry_headers_fp(cfg, src, "-include settings")
        assert fp1 == entry_headers_fp(cfg, src, "-include settings")
        header.write_text("typedef long BOOL;\n", encoding="utf-8")
        fp2 = entry_headers_fp(cfg, src, "-include settings")
        assert fp1 != fp2

    def test_save_persists_entry_headers_fp(self, tmp_path: Path) -> None:
        """The saved cache carries a per-entry reached-header fingerprint."""
        cfg = _make_cfg(tmp_path)
        src = cfg.reversed_dir / "func.c"
        src.write_text('#include "types.h"\nint func(void){return 0;}\n', encoding="utf-8")
        (cfg.reversed_dir / "types.h").write_text("typedef int BOOL;\n", encoding="utf-8")
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"

        entries, results = _row("func", 0x10001000)
        save_verify_cache(cache_path, cfg, results, entries)

        raw = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        saved = raw["entries"]["0x10001000"]["headers_fp"]
        from rebrew.compiler.overrides import resolve_compile_overrides

        _tc, _cf = resolve_compile_overrides(cfg, cfg.reversed_dir, "", "", "")
        assert saved == entry_headers_fp(cfg, src, _cf)
        assert saved != ""


class TestCompareLogicHashMembership:
    def test_covers_the_expected_modules(self) -> None:
        """The hash must cover the modules whose logic changes verify results:
        an omitted module means a logic fix won't invalidate stale caches.

        The test used to assert a count and a digest length over a set it
        built itself, which holds for a hash of nothing at all. What the
        cache identity actually depends on is the stat fingerprint of every
        source file in the package, so that is what is checked here.
        """
        import rebrew.compare.coff_reloc
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.matcher.parsers
        import rebrew.metadata.bindings
        from rebrew.verify.hash import _compare_logic_hash, _package_source_fingerprint

        names = {
            rebrew.metadata.bindings.source_bindings.__code__.co_filename,
            rebrew.compiler.compile.classify_compare_result.__code__.co_filename,
            rebrew.compiler.compile._extract_and_compare.__code__.co_filename,
            rebrew.compare.coff_reloc.smart_reloc_compare.__code__.co_filename,
            rebrew.matcher.parsers.parse_obj_symbol_and_relocs.__code__.co_filename,
            rebrew.formats.binary_loader.extract_raw_bytes.__code__.co_filename,
        }
        # The named entry points cover six distinct source files.
        assert len(names) == 6
        assert all("rebrew" in n for n in names)
        covered = {entry[0] for entry in _package_source_fingerprint()}
        missing = {str(Path(n).resolve()) for n in names} - covered
        assert not missing, sorted(missing)
        h = _compare_logic_hash()
        assert isinstance(h, str) and len(h) == 64

    def test_resolves_package_root_when_fingerprint_expires(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew
        from rebrew.verify import hash as verify_hash

        package = tmp_path / "__init__.py"
        package.write_text("# old\n", encoding="utf-8")
        monkeypatch.setattr(rebrew, "__file__", str(package))
        monkeypatch.setattr(verify_hash, "_PACKAGE_FP_MEMO", (None, 0.0))
        monkeypatch.setattr(verify_hash, "_COMPARE_LOGIC_MEMO", None)
        clock = iter((1.0, 1.0, 3.0))
        monkeypatch.setattr(verify_hash, "time", SimpleNamespace(monotonic=clock.__next__))
        resolve = Path.resolve
        resolved: list[Path] = []

        def record(path: Path, *, strict: bool = False) -> Path:
            if path == package:
                resolved.append(path)
            return resolve(path, strict=strict)

        monkeypatch.setattr(Path, "resolve", record)
        old = verify_hash._compare_logic_hash()
        package.write_text("# new\n", encoding="utf-8")
        assert verify_hash._compare_logic_hash() == old
        assert verify_hash._compare_logic_hash() != old
        assert resolved == [package, package]

    def test_slow_walk_does_not_overwrite_fresher_peer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A walk started before a peer's publish must not clobber it."""
        import rebrew
        from rebrew.verify import hash as verify_hash

        package = tmp_path / "__init__.py"
        package.write_text("# peer\n", encoding="utf-8")
        monkeypatch.setattr(rebrew, "__file__", str(package))
        monkeypatch.setattr(verify_hash, "_COMPARE_LOGIC_MEMO", None)
        fresh = (("fresh",), 2.0)
        monkeypatch.setattr(verify_hash, "_PACKAGE_FP_MEMO", (None, 0.0))
        # Our walk starts at t=1.0; the peer publishes at t=2.0 mid-walk.
        clock = iter((1.0,))
        monkeypatch.setattr(verify_hash, "time", SimpleNamespace(monotonic=clock.__next__))
        walk = verify_hash._scandir_py_entries

        def walk_then_peer_publishes(root: str) -> list[tuple[str, int, int, int, int, str]]:
            entries = walk(root)
            monkeypatch.setattr(verify_hash, "_PACKAGE_FP_MEMO", fresh)
            return entries

        monkeypatch.setattr(verify_hash, "_scandir_py_entries", walk_then_peer_publishes)
        result = verify_hash._package_source_fingerprint()
        assert result == fresh[0]
        assert fresh == verify_hash._PACKAGE_FP_MEMO

    def test_walks_the_package_whatever_path_stat_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One walk: a patched ``Path.stat`` selects no other package walker."""
        import rebrew
        from rebrew.verify import hash as verify_hash

        package = tmp_path / "__init__.py"
        package.write_text("# package\n", encoding="utf-8")
        monkeypatch.setattr(rebrew, "__file__", str(package))
        monkeypatch.setattr(verify_hash, "_PACKAGE_FP_MEMO", (None, 0.0))

        def _unused_stat(_path: Path, **_kwargs: object) -> os.stat_result:
            raise AssertionError("_package_source_fingerprint walked through Path.stat")

        monkeypatch.setattr(Path, "stat", _unused_stat)
        (entry,) = verify_hash._package_source_fingerprint()
        assert entry[0] == str(package.resolve())


class TestNonUtf8PathText:
    """Path text that is not valid UTF-8 still has to hash.

    A filename is a byte string on POSIX, so ``caf\\xe9.h`` is a legal
    header.  ``Path.rglob`` decodes it with ``surrogateescape``, and the
    resulting lone surrogate (U+DCE9) is what reaches the hash; a strict
    ``encode("utf-8")`` raised UnicodeEncodeError and took the whole verify
    run with it.
    """

    @staticmethod
    def _cfg(tmp_path: Path, includes: str) -> ProjectConfig:
        cfg = _make_cfg(tmp_path)
        cfg.compiler_includes = includes  # type: ignore[assignment]
        return cfg

    def test_headers_hash_accepts_non_utf8_filename(self, tmp_path: Path) -> None:
        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        vh._HEADERS_HASH_CACHE.clear()
        (cfg.reversed_dir / os.fsdecode(b"caf\xe9.h")).write_bytes(b"typedef int A;\n")
        digest = headers_hash(cfg)
        assert isinstance(digest, str) and len(digest) == 64
        # A lossy decode (errors="replace") hashes caf\xe9/caf\xea alike and
        # still yields 64 hex chars; the sibling test below separates names
        # only after deleting the file. Pin stability here so a widening
        # cache that serves a stale digest also fails.
        assert digest == headers_hash(cfg)

    def test_headers_hash_separates_distinct_non_utf8_names(self, tmp_path: Path) -> None:
        """Two different legacy names must not fold into one digest."""
        import rebrew.verify.hash as vh

        cfg = _make_cfg(tmp_path)
        vh._HEADERS_HASH_CACHE.clear()
        first_header = cfg.reversed_dir / os.fsdecode(b"caf\xe9.h")
        first_header.write_bytes(b"typedef int A;\n")
        first = headers_hash(cfg)
        vh._HEADERS_HASH_CACHE.clear()
        first_header.unlink()
        (cfg.reversed_dir / os.fsdecode(b"caf\xea.h")).write_bytes(b"typedef int A;\n")
        assert headers_hash(cfg) != first

    def test_compiler_config_hash_accepts_non_utf8_include(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path, os.fsdecode(b"references/caf\xe9"))
        digest = compiler_config_hash(cfg)
        assert isinstance(digest, str) and len(digest) == 64
        assert digest == compiler_config_hash(cfg)

    def test_compiler_config_hash_separates_non_utf8_includes(self, tmp_path: Path) -> None:
        first = compiler_config_hash(self._cfg(tmp_path, os.fsdecode(b"references/caf\xe9")))
        second = compiler_config_hash(self._cfg(tmp_path, os.fsdecode(b"references/caf\xea")))
        assert first != second


class TestCflagsEquivalent:
    """The cache predicate that decides reuse vs recompile of a cached verdict.

    Too strict costs a recompile; too loose serves a verdict the current flags
    would not reach, which is the failure the whole verify cache exists to
    prevent.
    """

    def test_identical_strings_are_equivalent(self) -> None:
        assert cflags_equivalent("/O2 /Gd", "/O2 /Gd")

    def test_whitespace_only_difference_is_equivalent(self) -> None:
        assert cflags_equivalent("/O2  /Gd", " /O2 /Gd ")

    @pytest.mark.parametrize(
        ("stored", "current"),
        [("/O2 /Gd", "/Gd /O2"), ("/O2 /O2 /Gd", "/O2 /Gd"), ("/Ox /Os", "/Os")],
    )
    def test_reorder_or_repeat_is_not_equivalent(self, stored: str, current: str) -> None:
        """cl's switches interact (/Ox /Os is not /Os), so only equal token lists match."""
        assert not cflags_equivalent(stored, current)

    def test_last_wins_difference_is_not_equivalent(self) -> None:
        """/O1 /O2 and /O2 /O1 leave a different last flag set: not equivalent."""
        assert not cflags_equivalent("/O1 /O2", "/O2 /O1")

    def test_order_sensitive_anchors_are_not_equivalent(self) -> None:
        """/D and /I are anchors whose order changes macro/include resolution."""
        assert not cflags_equivalent("/D A /D B", "/D B /D A")

    @pytest.mark.parametrize("stored, current", [("", "/O2"), ("/O2", ""), ("", "")])
    def test_an_empty_side_is_never_equivalent(self, stored: str, current: str) -> None:
        """A legacy or degenerate stored value is re-verified once, not trusted."""
        assert not cflags_equivalent(stored, current)


class TestEntryFingerprint:
    """The per-entry cache identity shared by the hit check and the writer."""

    @pytest.mark.parametrize("changed", ["source", "header"])
    @pytest.mark.parametrize("operation", ["touch", "edit"])
    def test_warm_fingerprint_reuses_bodies_and_closure_until_inputs_change(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        changed: str,
        operation: str,
    ) -> None:
        from rebrew.compiler import cache

        cfg = _make_cfg(tmp_path)
        source = cfg.reversed_dir / "a.c"
        header = cfg.reversed_dir / "h.h"
        source.write_text('#include "h.h"\nint a(void) { return VALUE; }\n')
        header.write_text("#define VALUE 1\n")
        # Age both files past the racily-clean window: on a coarse-timestamp
        # filesystem a just-written file's mtime does not advance on edit,
        # and inside the window a warm hit re-reads to validate instead of
        # trusting the stat key.  Aged, the warm path is the stat memo this
        # test pins; the racy path has its own test above.
        old_ns = time.time_ns() - 10 * 10**9
        for aged in (source, header):
            st = aged.stat()
            os.utime(aged, ns=(st.st_atime_ns, old_ns))
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        reads: list[Path] = []
        hashed: list[Path] = []
        scans: list[bool] = []
        read_bytes = Path.read_bytes
        scan = cache._scan_include_closure_impl
        from rebrew.utils import sha256_file

        def counted_read(path: Path) -> bytes:
            if path in (source, header):
                reads.append(path)
            return read_bytes(path)

        def counted_hash(path: Path) -> str:
            if path in (source, header):
                hashed.append(path)
            return sha256_file(path)

        def counted_scan(*args: Any, **kwargs: Any) -> Any:
            scans.append(bool(kwargs.get("msvc_include_parents")))
            return scan(*args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", counted_read)
        monkeypatch.setattr(cache, "_scan_include_closure_impl", counted_scan)
        monkeypatch.setattr(cache, "sha256_file", counted_hash)
        first = entry_fingerprint(cfg, entry)
        assert first is not None
        assert reads.count(source) == 1
        assert header in reads
        # The MSVC search matches the plain one for this tree, so one scan runs.
        assert scans == [False]

        reads.clear()
        hashed.clear()
        scans.clear()
        assert entry_fingerprint(cfg, entry) == first
        assert source not in reads
        # Warm validation re-digests the reached header (streamed by
        # ``_header_stats``) instead of re-reading it whole; the source body
        # stays on its stat memo.
        assert header in hashed
        assert scans == []

        reads.clear()
        hashed.clear()
        path = source if changed == "source" else header
        if operation == "touch":
            st = path.stat()
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        else:
            with path.open("a") as stream:
                stream.write("\n#define EDITED 1\n")
        after = entry_fingerprint(cfg, entry)
        assert after is not None
        if changed == "source":
            assert reads.count(source) == 1
            assert after.mtime_ns != first.mtime_ns
            assert (after.source_hash != first.source_hash) == (operation == "edit")
            assert scans == ([False] if operation == "edit" else [])
        else:
            assert source not in reads
            assert header in reads or header in hashed
            assert scans == [False]
            assert after.source_hash == first.source_hash
            assert (after.headers_fp != first.headers_fp) == (operation == "edit")

    def test_library_override_edit_invalidates_warm_fingerprint(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n")
        override = cfg.reversed_dir / "rebrew-libraries.toml"
        override.write_text('cflags = "/O1"\n')
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        before = entry_fingerprint(cfg, entry)
        assert before is not None and before.cflags == "/O1"
        assert entry_fingerprint(cfg, entry) == before
        override.write_text('cflags = "/O2 /Gd"\n')
        after = entry_fingerprint(cfg, entry)
        assert after is not None and after.cflags == "/O2 /Gd"

    def test_missing_source_path_is_a_miss(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        entry = SimpleNamespace(filepath="", size=4, cflags="", module="", toolchain="")
        assert entry_fingerprint(cfg, entry) is None

    def test_unreadable_source_is_a_miss(self, tmp_path: Path) -> None:
        """A None return is a cache miss, never a hit on a file that is gone."""
        cfg = _make_cfg(tmp_path)
        entry = SimpleNamespace(filepath="gone.c", size=4, cflags="", module="", toolchain="")
        assert entry_fingerprint(cfg, entry) is None

    def test_fingerprint_pins_toolchain_cflags_size_and_source(self, tmp_path: Path) -> None:
        from rebrew.verify.hash import DEFAULT_TOOLCHAIN

        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="/O1", module="", toolchain="")
        fp = entry_fingerprint(cfg, entry)
        assert fp is not None
        # No override names a compiler, so the project default applies and the
        # sentinel distinguishes it from a stored empty string.
        assert fp.toolchain == DEFAULT_TOOLCHAIN
        # The resolved flags, not the entry's raw override: a preset edit has
        # to reach the cache key or cached verdicts outlive it.
        assert fp.cflags
        assert "/O1" in fp.cflags
        assert fp.size == 4
        assert fp.source_hash == hashlib.sha256(b"int a(void) { return 1; }\n").hexdigest()
        assert fp.mtime_ns == (cfg.reversed_dir / "a.c").stat().st_mtime_ns

    def test_defines_are_order_independent(self, tmp_path: Path) -> None:
        """Two -D orders define the same program, so they must not bust the cache."""
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        cfg.defines = ["B", "A"]
        first = entry_fingerprint(cfg, entry)
        cfg.defines = ["A", "B"]
        second = entry_fingerprint(cfg, entry)
        assert first is not None and second is not None
        assert first.defines == second.defines

    def test_duplicate_defines_preserve_last_wins_order(self, tmp_path: Path) -> None:
        """Reordering a repeated macro changes the program and the cache key."""
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("int a(void) { return A; }\n", encoding="utf-8")
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        cfg.defines = ["A=1", "A=2"]
        first = entry_fingerprint(cfg, entry)
        cfg.defines = ["A=2", "A=1"]
        second = entry_fingerprint(cfg, entry)
        assert first is not None and second is not None
        assert first.defines != second.defines

    def test_source_edit_changes_the_source_hash(self, tmp_path: Path) -> None:
        """The hash, not just mtime, is what makes a content edit a miss.

        The edit changes the length too, so the assertion does not depend on the
        filesystem's mtime granularity beating the source-text memo.
        """
        cfg = _make_cfg(tmp_path)
        source = cfg.reversed_dir / "a.c"
        source.write_text("int a(void) { return 1; }\n", encoding="utf-8")
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        before = entry_fingerprint(cfg, entry)
        source.write_text("int a(void) { return 1 + 1; }\n", encoding="utf-8")
        after = entry_fingerprint(cfg, entry)
        assert before is not None and after is not None
        assert before.source_hash != after.source_hash

    def test_header_edit_changes_the_header_fingerprint(self, tmp_path: Path) -> None:
        """An edit to a reached header invalidates the entry within one process.

        The source file is untouched, so only the header fingerprint can see
        this; a memo keyed on the source alone would keep reporting the entry
        as cached for the rest of the run.
        """
        cfg = _make_cfg(tmp_path)
        (cfg.reversed_dir / "h.h").write_text("int h(void) { return 0; }\n", encoding="utf-8")
        (cfg.reversed_dir / "a.c").write_text(
            '#include "h.h"\nint a(void) { return h(); }\n', encoding="utf-8"
        )
        entry = SimpleNamespace(filepath="a.c", size=4, cflags="", module="", toolchain="")
        before = entry_fingerprint(cfg, entry)
        (cfg.reversed_dir / "h.h").write_text(
            "int h(void) { return 0; }\n#define EXTRA 1\n", encoding="utf-8"
        )
        after = entry_fingerprint(cfg, entry)
        assert before is not None and after is not None
        assert before.headers_fp != after.headers_fp


def _write_hit_sources(cfg: ProjectConfig) -> tuple[Path, Path]:
    """Two functions that reach ``shared.h``, plus a header neither reaches."""
    shared = cfg.reversed_dir / "shared.h"
    shared.write_text("typedef int BOOL;\n", encoding="utf-8")
    other = cfg.reversed_dir / "other.h"
    other.write_text("typedef int UNUSED;\n", encoding="utf-8")
    for index, name in enumerate(("fa", "fb")):
        va = 0x10001000 + index * 16
        write_source(
            cfg.reversed_dir / f"{name}.c",
            f'#include "shared.h"\n/* ADDRESS: SERVER 0x{va:08X} */\nint {name}(void) {{ return {index}; }}\n',
            encoding="utf-8",
            metadata_fields={f"SERVER.0x{va:08X}": {"kind": "FUNCTION", "size": 16}},
        )
    return shared, other


def _binding_row(
    symbol: str,
    bound_va: int | None,
    *,
    status: str,
    offset: int = 0,
) -> dict[str, Any]:
    """One ``relocation_bindings`` row in the shape the compare writer stores.

    A null ``bound_va`` is omitted. The verify-cache TOML writer drops nulls,
    so an unresolved row survives the round trip without that key.
    """
    row: dict[str, Any] = {
        "offset": offset,
        "symbol": symbol,
        "kind": "abs32",
        "typed": True,
        "status": status,
    }
    if bound_va is not None:
        row["bound_va"] = bound_va
    return row


def _seed_known_binding_cache(
    tmp_path: Path,
    evidence_for: Any,
) -> tuple[ProjectConfig, list[Any]]:
    """Cache written with ``check_known_bindings`` on, plus per-entry evidence."""
    from rebrew.catalog.loaders import scan_reversed_dir
    from rebrew.verify.cache import save_verify_cache

    cfg = _make_cfg(tmp_path)
    cfg.check_known_bindings = True
    _write_hit_sources(cfg)
    found = [
        entry
        for entry in scan_reversed_dir(cfg.reversed_dir, cfg=cfg)
        if not str(getattr(entry, "filepath", "")).endswith(".h")
    ]
    assert len(found) == 2
    rows = []
    for entry in found:
        row: dict[str, Any] = {
            "status": "EXACT",
            "va": f"0x{entry.va:08x}",
            "size": entry.size,
            "filepath": entry.filepath,
            "name": entry.name,
            "symbol": entry.symbol,
            "module": entry.module,
            "delta": 0,
            "match_percent": 100.0,
            "passed": True,
            "message": "EXACT MATCH",
            "similarity": 1.0,
            "reg_delta": 0,
            "effective_match": True,
            "diff_lines": 0,
            "context_hash": None,
        }
        evidence = evidence_for(entry)
        if evidence is not None:
            row["relocation_bindings"] = evidence
        rows.append(row)
    for entry in found:
        _measure_for_cache(cfg, entry)
    save_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg, rows, found)
    return cfg, found


def _seed_current_cache(tmp_path: Path) -> tuple[ProjectConfig, Path, Path]:
    """Write a verify cache with the shipped ``save_verify_cache``."""
    from rebrew.catalog.loaders import scan_reversed_dir
    from rebrew.verify.cache import save_verify_cache

    cfg = _make_cfg(tmp_path)
    shared, other = _write_hit_sources(cfg)
    found = [
        entry
        for entry in scan_reversed_dir(cfg.reversed_dir, cfg=cfg)
        if not str(getattr(entry, "filepath", "")).endswith(".h")
    ]
    assert len(found) == 2
    rows = [
        {
            "status": "EXACT",
            "va": f"0x{entry.va:08x}",
            "size": entry.size,
            "filepath": entry.filepath,
            "name": entry.name,
            "symbol": entry.symbol,
            "module": entry.module,
            "delta": 0,
            "match_percent": 100.0,
            "passed": True,
            "message": "EXACT MATCH",
            "similarity": 1.0,
            "reg_delta": 0,
            "effective_match": True,
            "diff_lines": 0,
            "context_hash": None,
        }
        for entry in found
    ]
    for entry in found:
        _measure_for_cache(cfg, entry)
    save_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg, rows, found)
    return cfg, shared, other


def _prepare_cached(cfg: ProjectConfig, context: Any = None) -> tuple[int, int]:
    """Return ``(annotation count, cached count)`` from the shipped hit check."""
    from rebrew.verify.cli import prepare_entries

    entries, _passed, _failed, _details, _results, cached, *_rest = prepare_entries(
        cfg, False, True, context=context
    )
    return len(entries), cached


def _bump_mtime(path: Path) -> None:
    """Move *path*'s mtime by one second and require the stat to change."""
    before = path.stat().st_mtime_ns
    updated = before + 1_000_000_000
    os.utime(path, ns=(updated, updated))
    assert path.stat().st_mtime_ns != before


@pytest.mark.usefixtures("compiler_image")
class TestCurrentWriterCacheIdentity:
    """Hit and miss through a cache file the current writer produced.

    ``prepare_entries`` is the check ``rebrew verify`` runs.  These tests do
    not stub the loader.  A stat change is applied in this process, which is
    the ``verify --watch`` case: a memo that ignored the new stat would still
    report a hit.
    """

    def test_unchanged_entries_hit(self, tmp_path: Path) -> None:
        cfg, shared, other = _seed_current_cache(tmp_path)
        count, cached = _prepare_cached(cfg)
        assert count == 2
        assert cached == count
        _bump_mtime(other)
        other.write_text("typedef long UNUSED;\n", encoding="utf-8")
        count, cached = _prepare_cached(cfg)
        assert count == 2
        assert cached == count
        # A touch alone keeps the stored header digest (it is content-based and
        # committed), so the entries still hit; an in-process content edit must
        # not be hidden by the memo.
        before = shared.stat().st_mtime_ns
        _bump_mtime(shared)
        assert shared.stat().st_mtime_ns != before
        assert _prepare_cached(cfg) == (2, 2)
        shared.write_text(shared.read_text(encoding="utf-8") + "/* edited */\n", encoding="utf-8")
        count, cached = _prepare_cached(cfg)
        assert count == 2
        assert cached == 0

    def test_source_edit_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        for path in cfg.reversed_dir.glob("*.c"):
            path.write_text(path.read_text(encoding="utf-8") + "/* touched */\n", encoding="utf-8")
        assert _prepare_cached(cfg) == (2, 0)

    def test_cflags_change_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        cfg.cflags = "/O1"
        assert _prepare_cached(cfg) == (2, 0)

    def test_toolchain_change_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        from rebrew.metadata.functions import update_field

        for va in (0x10001000, 0x10001010):
            update_field(cfg.metadata_dir, va, "toolchain", "watcom-2.0-win32", "SERVER")
        assert _prepare_cached(cfg) == (2, 0)

    def test_defines_change_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        cfg.defines = ["FOO"]
        assert _prepare_cached(cfg) == (2, 0)

    def test_size_change_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        from rebrew.metadata.functions import update_field

        for va in (0x10001000, 0x10001010):
            update_field(cfg.metadata_dir, va, "size", 32, "SERVER")
        assert _prepare_cached(cfg) == (2, 0)

    def test_module_change_misses(self, tmp_path: Path) -> None:
        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        from rebrew.metadata.functions import load_metadata, save_metadata

        rows = load_metadata(cfg.metadata_dir)
        save_metadata(
            cfg.metadata_dir, {("CLIENT", va): fields for (_module, va), fields in rows.items()}
        )
        for path in cfg.reversed_dir.glob("*.c"):
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace("ADDRESS: SERVER ", "ADDRESS: CLIENT "), encoding="utf-8")
        cfg.module = "CLIENT"
        assert _prepare_cached(cfg) == (2, 0)

    def test_context_digest_change_misses(self, tmp_path: Path) -> None:
        from rebrew.compiler.context import CompileContext

        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        context = CompileContext(path=cfg.root / "ctx.c", text="typedef int T;\n", sha256="abc")
        assert _prepare_cached(cfg, context) == (2, 0)

    def test_comparison_logic_change_misses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.verify.hash as verify_hash

        cfg, _shared, _other = _seed_current_cache(tmp_path)
        assert _prepare_cached(cfg) == (2, 2)
        monkeypatch.setattr(verify_hash, "_compare_logic_hash", lambda: "f" * 64)
        assert _prepare_cached(cfg) == (2, 0)


@pytest.mark.usefixtures("compiler_image")
class TestKnownBindingCacheAdmission:
    """``check_known_bindings`` serves a row only when recorded bindings still resolve.

    The hit counter is ``prepare_entries``'s cached count. A wrong ``bound_va``
    or a name that gained a VA misses that row. An unrelated catalog addition
    does not, and a conflict reuses the row while its ``bound_va`` is unchanged.
    """

    def test_warm_cache_hits_when_bound_vas_match(self, tmp_path: Path) -> None:
        def evidence(entry: Any) -> list[dict[str, Any]]:
            rows = [
                _binding_row(entry.name, entry.va, status="VALIDATED"),
            ]
            if entry.name == "fa":
                rows.append(_binding_row("fb", 0x10001010, status="CONFLICT", offset=4))
            return rows

        cfg, _found = _seed_known_binding_cache(tmp_path, evidence)
        assert _prepare_cached(cfg) == (2, 2)

    def test_wrong_bound_va_misses(self, tmp_path: Path) -> None:
        cfg, _found = _seed_known_binding_cache(
            tmp_path,
            lambda entry: [_binding_row(entry.name, entry.va + 1, status="VALIDATED")],
        )
        assert _prepare_cached(cfg) == (2, 0)

    def test_newly_resolved_symbol_misses(self, tmp_path: Path) -> None:
        cfg, _found = _seed_known_binding_cache(
            tmp_path,
            lambda entry: [
                _binding_row(entry.name, entry.va, status="VALIDATED"),
                _binding_row("helper", None, status="UNRESOLVED", offset=4),
            ],
        )
        assert _prepare_cached(cfg) == (2, 2)
        cfg.dll_exports = {0x5000: "helper"}
        assert _prepare_cached(cfg) == (2, 0)

    def test_resolved_symbol_that_disappears_misses(self, tmp_path: Path) -> None:
        cfg, _found = _seed_known_binding_cache(
            tmp_path,
            lambda entry: [
                _binding_row(entry.name, entry.va, status="VALIDATED"),
                _binding_row("helper", 0x5000, status="CONFLICT", offset=4),
            ],
        )
        cfg.dll_exports = {0x5000: "helper"}
        assert _prepare_cached(cfg) == (2, 2)
        cfg.dll_exports = {}
        assert _prepare_cached(cfg) == (2, 0)

    def test_missing_or_masked_evidence_misses(self, tmp_path: Path) -> None:
        cfg, _found = _seed_known_binding_cache(tmp_path, lambda _entry: None)
        assert _prepare_cached(cfg) == (2, 0)
        cfg, _found = _seed_known_binding_cache(
            tmp_path,
            lambda entry: [
                _binding_row(entry.name, entry.va, status="VALIDATED"),
                {
                    "offset": 4,
                    "symbol": "",
                    "kind": "mask",
                    "typed": False,
                    "status": "UNSUPPORTED",
                },
            ],
        )
        assert _prepare_cached(cfg) == (2, 0)

    def test_unrelated_catalog_entry_still_hits(self, tmp_path: Path) -> None:
        cfg, _found = _seed_known_binding_cache(
            tmp_path,
            lambda entry: [_binding_row(entry.name, entry.va, status="VALIDATED")],
        )
        assert _prepare_cached(cfg) == (2, 2)
        cfg.dll_exports = {0x9999: "unrelated"}
        assert _prepare_cached(cfg) == (2, 2)


class TestResultRowCopy:
    def test_cached_row_does_not_deepcopy(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A cache hit rebuilds its report row without copying the entry.

        ``asdict`` deep-copies every field, then the row drops the identity
        ones. The counter is ``copy.deepcopy`` calls, which stay at zero.
        """
        import copy

        from rebrew.verify.cache import VerifyCache, VerifyCacheEntry

        def _boom(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("deepcopy")

        monkeypatch.setattr(copy, "deepcopy", _boom)
        entry = VerifyCacheEntry(
            status="EXACT",
            va="0x10001000",
            size=16,
            filepath="src/f.c",
            name="f",
            symbol="f",
            module="SERVER",
            delta=0,
            match_percent=100.0,
            passed=True,
            message="EXACT MATCH",
            similarity=1.0,
            reg_delta=0,
            effective_match=True,
            diff_lines=0,
            context_hash=None,
            source_hash="ab",
            mtime_ns=1,
            cflags="/O2",
            headers_fp="cd",
            toolchain="(default)",
            defines="(none)",
        )
        row = entry.result_row()
        assert row["status"] == "EXACT"
        assert row["match_percent"] == 100.0
        assert "source_hash" not in row
        cache = VerifyCache(
            version=2,
            compiler_hash="ef",
            target="server",
            entries={"0x10001000": entry},
        )
        document = cache.to_dict()
        assert document["entries"]["0x10001000"]["source_hash"] == "ab"
        assert document["entries"]["0x10001000"]["status"] == "EXACT"


class TestVerifyCacheLineParse:
    """A verify cache of scalars is read without the general TOML parser."""

    def _simple_cache(self, cfg: ProjectConfig) -> Path:
        cache_path = cfg.root / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            "\n".join(
                [
                    "version = 2",
                    f'compiler_hash = "{compiler_config_hash(cfg)}"',
                    'target = "SERVER"',
                    'headers_hash = "abc"',
                    "[entries.0x00000010]",
                    'status = "EXACT"',
                    'va = "0x00000010"',
                    "size = 4",
                    'filepath = "a.c"',
                    'name = "func_a"',
                    'symbol = "_func_a"',
                    'module = "SERVER"',
                    "delta = 0",
                    "match_percent = 100.0",
                    "passed = true",
                    'message = "say \\"hi\\""',
                    "similarity = 1.0",
                    "reg_delta = 0",
                    "effective_match = true",
                    "diff_lines = 0",
                    'context_hash = ""',
                    'source_hash = "abc"',
                    "mtime_ns = 5",
                    'cflags = "/O2 /Gd"',
                    'headers_fp = "def"',
                    'toolchain = "(default)"',
                    'defines = "(none)"',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        return cache_path

    def test_simple_cache_does_not_call_tomllib(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = self._simple_cache(cfg)

        def refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("tomllib")

        monkeypatch.setattr("rebrew.verify.cache.tomllib.loads", refuse)
        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        row = loaded.entries["0x00000010"]
        assert row.message == 'say "hi"'
        assert row.context_hash is None
        assert row.match_percent == 100.0
        assert isinstance(row.match_percent, float)
        assert row.passed is True
        assert row.mtime_ns == 5

    def test_trailing_comment_loads_without_tomllib(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = self._simple_cache(cfg)
        text = cache_path.read_text(encoding="utf-8").replace(
            "version = 2\n", "version = 2 # keep\n", 1
        )
        cache_path.write_text(text, encoding="utf-8")

        def refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("tomllib")

        monkeypatch.setattr("rebrew.verify.cache.tomllib.loads", refuse)
        loaded = load_verify_cache(cache_path, cfg)
        assert loaded is not None
        assert loaded.version == 2
        assert loaded.entries["0x00000010"].message == 'say "hi"'


class TestCatalogHashUnicode:
    def test_nfd_and_nfc_names_hash_alike(self) -> None:
        import unicodedata

        nfd = unicodedata.normalize("NFD", "café")
        assert catalog_hash({nfd: 0x1000}) == catalog_hash(
            {unicodedata.normalize("NFC", "café"): 0x1000}
        )

    def test_lone_surrogate_name_does_not_raise(self) -> None:
        assert catalog_hash({"bad" + chr(0xDC80): 1})


class TestPatchPercentExactness:
    """A fresh percent one floored step from the stored one must overwrite it."""

    def test_near_100_percent_step_not_read_as_in_sync(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 2,
            "compiler_hash": compiler_config_hash(cfg),
            "headers_hash": headers_hash(cfg),
            "target": cfg.target_name,
            "entries": {
                "0x00001000": {
                    "source_hash": "abc",
                    "mtime_ns": 1,
                    "status": "PROVEN",
                    "va": "0x00001000",
                    "filepath": "func_a.c",
                    "name": "func_a",
                    "symbol": "_func_a",
                    "delta": 0,
                    "match_percent": 99.999999,
                    "passed": False,
                    "message": "",
                    "cflags": "",
                    "size": 8,
                }
            },
        }
        cache_path.write_text(cache_text(data), encoding="utf-8")
        source = cfg.reversed_dir / "func_a.c"
        if not source.exists():
            source.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        from rebrew.verify.cache import patch_verify_cache_entries

        # PROVEN patches skip the inputs check, leaving measured_path None,
        # the only lane where the in-sync percent comparison gates the write.
        patch_verify_cache_entries(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "PROVEN",
                    "match_percent": 100.0,
                    "delta": 0,
                }
            ],
        )
        raw = tomllib.loads(cache_path.read_text())
        assert raw["entries"]["0x00001000"]["match_percent"] == 100.0
