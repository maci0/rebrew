"""Tests for rebrew.metadata.document: qualified-key algebra, doc parse/build, write lock."""

from typing import Any
lazy from pathlib import Path

import pytest


class TestParsedDocumentCache:
    def test_second_load_does_not_parse_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A new process reuses the parsed rows. The parse count does not move with load."""
        import rebrew.metadata.files as document
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        store = tmp_path / "rebrew-functions.toml"
        store.write_text(
            'format = 3\n["GAME.0x00001000"]\nname = "f"\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        parses = 0
        real = document._load_member

        def counting(path: Path, raw: bytes | None = None) -> dict[str, Any]:
            nonlocal parses
            parses += 1
            return real(path, raw)

        monkeypatch.setattr(document, "_load_member", counting)
        first = load_metadata(tmp_path, deepcopy=False)
        assert parses == 1
        assert first[("GAME", 0x1000)]["name"] == "f"
        clear_metadata_cache()
        second = load_metadata(tmp_path, deepcopy=False)
        assert parses == 1
        assert second[("GAME", 0x1000)]["name"] == "f"

        store.write_text(
            'format = 3\n["GAME.0x00001000"]\nname = "g"\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        clear_metadata_cache()
        third = load_metadata(tmp_path, deepcopy=False)
        assert parses == 2
        assert third[("GAME", 0x1000)]["name"] == "g"

        (tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.json").write_text(
            "{", encoding="utf-8"
        )
        clear_metadata_cache()
        assert load_metadata(tmp_path, deepcopy=False)[("GAME", 0x1000)]["name"] == "g"
        # A corrupt disk cache can reuse the separately fingerprinted raw input.
        assert parses == 2

    def test_cold_clear_retires_sidecar_so_next_load_reparses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``cold=True`` deletes the sidecar; the plain clear leaves it warm."""
        import rebrew.metadata.files as document
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        store = tmp_path / "rebrew-functions.toml"
        store.write_text(
            'format = 3\n["GAME.0x00001000"]\nname = "f"\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        parses = 0
        real = document._load_member

        def counting(path: Path, raw: bytes | None = None) -> dict[str, Any]:
            nonlocal parses
            parses += 1
            return real(path, raw)

        monkeypatch.setattr(document, "_load_member", counting)
        load_metadata(tmp_path, deepcopy=False)
        sidecar = tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.json"
        assert sidecar.exists()
        clear_metadata_cache()
        load_metadata(tmp_path, deepcopy=False)
        assert parses == 1  # plain clear: sidecar decode, no TOML parse
        document.clear_parsed_members()
        clear_metadata_cache(cold=True)
        assert not sidecar.exists()
        load_metadata(tmp_path, deepcopy=False)
        assert parses == 2  # cold clear: TOML re-parsed

    def test_sidecar_from_older_rows_is_ignored(self, tmp_path: Path) -> None:
        """A sidecar without the current row version must not be served."""
        import json

        from rebrew.metadata.document import (
            _MSGPACK_MAGIC,
            _doc_cache_file,
            _read_doc_cache,
            _write_doc_cache,
        )

        store = tmp_path / "rebrew-functions.toml"
        store.write_text('format = 3\n["GAME.0x00001000"]\nname = "f"\n', encoding="utf-8")
        fingerprint = ((str(store), 1, 2, 3, 4),)
        rows = {("GAME", 0x1000): {"name": "f"}}
        _write_doc_cache(store, fingerprint, None, rows, "digest-a")
        assert _read_doc_cache(store, fingerprint, None, "digest-a") == rows

        cache_path = _doc_cache_file(store)
        raw = cache_path.read_bytes()
        assert raw.startswith(_MSGPACK_MAGIC)
        hdr_len = int.from_bytes(raw[4:8], "little")
        hdr = json.loads(raw[8 : 8 + hdr_len])
        hdr[0] -= 1
        old_hdr = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
        cache_path.write_bytes(
            _MSGPACK_MAGIC + len(old_hdr).to_bytes(4, "little") + old_hdr + raw[8 + hdr_len :]
        )
        assert _read_doc_cache(store, fingerprint, None, "digest-a") is None

        # Legacy JSON sidecars missing "version" must also be rejected.
        legacy = {
            "fingerprint": [[[str(store), 1, 2, 3, 4]], None, "digest-a"],
            "rows": [["GAME", 0x1000, {"name": "f"}]],
        }
        cache_path.write_text(json.dumps(legacy), encoding="utf-8")
        assert _read_doc_cache(store, fingerprint, None, "digest-a") is None

    def test_own_stale_sidecar_is_not_read_but_another_writers_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sidecar this process wrote for another fingerprint is skipped unread."""
        import json
        import os

        from rebrew.metadata import document
        from rebrew.metadata.document import _doc_cache_file, _read_doc_cache, _write_doc_cache

        store = tmp_path / "rebrew-functions.toml"
        store.write_text('format = 3\n["GAME.0x00001000"]\nname = "f"\n', encoding="utf-8")
        old, new = ((str(store), 1, 2, 3, 4),), ((str(store), 5, 6, 7, 8),)
        _write_doc_cache(store, old, None, {("GAME", 0x1000): {"name": "f"}}, "digest-a")
        real_loads = json.loads
        parsed: list[int] = []

        def loads(text: str) -> Any:
            parsed.append(len(text))
            return real_loads(text)

        monkeypatch.setattr(json, "loads", loads)
        assert _read_doc_cache(store, new, None, "digest-a") is None
        assert parsed == []

        # Another process replaced the sidecar with one for the current fingerprint.
        cache_path = _doc_cache_file(store)
        payload = {
            "version": document._DOC_CACHE_VERSION,
            "fingerprint": document._fingerprint_token(new, None, "digest-a"),
            "rows": [["GAME", 0x1000, {"name": "g"}]],
        }
        replacement = cache_path.with_name("replacement.json")
        replacement.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(replacement, cache_path)
        assert _read_doc_cache(store, new, None, "digest-a") == {("GAME", 0x1000): {"name": "g"}}

    def test_same_stat_rewrite_of_aged_store_is_not_served_stale(self, tmp_path: Path) -> None:
        """A same-size rewrite with a restored mtime must not serve the old parse.

        The fingerprint only hashes racy files; an aged store's stat cannot
        tell the rewrite from the bytes a cached parse was made from, so
        both the in-memory cache and the disk sidecar key on the store
        digest.  Writers additionally retire the sidecar on pop.
        """
        import os

        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        store = tmp_path / "rebrew-functions.toml"
        store.write_text('format = 3\n["GAME.0x00001000"]\nstatus = "STUB"\n', encoding="utf-8")
        assert load_metadata(tmp_path, deepcopy=False)[("GAME", 0x1000)]["status"] == "STUB"
        st = store.stat()
        os.utime(store, ns=(st.st_atime_ns, st.st_mtime_ns - 10_000_000_000))
        # Cold in-memory, warm sidecar: still the stored doc.
        clear_metadata_cache()
        assert load_metadata(tmp_path, deepcopy=False)[("GAME", 0x1000)]["status"] == "STUB"
        st = store.stat()
        store.write_text('format = 3\n["GAME.0x00001000"]\nstatus = "EXAC"\n', encoding="utf-8")
        os.utime(store, ns=(store.stat().st_atime_ns, st.st_mtime_ns))
        assert load_metadata(tmp_path, deepcopy=False)[("GAME", 0x1000)]["status"] == "EXAC"
        # A writer pop also retires the sidecar written for the pre-write doc.
        from rebrew.metadata.document import _doc_cache_file, pop_metadata_doc_cache
        from rebrew.metadata.functions import _metadata_cache

        assert _doc_cache_file(store.resolve()).exists()
        pop_metadata_doc_cache(_metadata_cache, store.resolve())
        assert not _doc_cache_file(store.resolve()).exists()

    def test_another_stores_publish_during_a_reload_does_not_answer_stale_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A peer publishing a different store while this read parses must not
        make the read answer the entry cached before the file changed."""
        import os

        import rebrew.metadata.document as document
        from rebrew.metadata.data import load_data_metadata
        from rebrew.metadata.functions import load_metadata

        store = tmp_path / "rebrew-functions.toml"
        store.write_text('format = 3\n["GAME.0x00001000"]\nstatus = "EXACT"\n', encoding="utf-8")
        (tmp_path / "rebrew-data.toml").write_text("format = 2\n", encoding="utf-8")
        aged = store.stat().st_mtime_ns - 10_000_000_000
        os.utime(store, ns=(aged, aged))
        assert load_metadata(tmp_path)[("GAME", 0x1000)]["status"] == "EXACT"
        # Another process rewrites the store; nothing in this process pops the cache.
        store.write_text('format = 3\n["GAME.0x00001000"]\nstatus = "STUB"\n', encoding="utf-8")
        os.utime(store, ns=(aged + 5_000_000_000, aged + 5_000_000_000))
        real = document._read_doc_cache
        peered: list[bool] = []

        def peer_publishes_first(path: Path, *args: Any, **kwargs: Any) -> Any:
            if not peered and path.name == "rebrew-functions.toml":
                peered.append(True)
                load_data_metadata(tmp_path)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(document, "_read_doc_cache", peer_publishes_first)
        assert load_metadata(tmp_path)[("GAME", 0x1000)]["status"] == "STUB"
        assert peered

    def test_fingerprint_token_does_not_hand_out_live_cached_list(self) -> None:
        """Mutating one token must not poison later tokens for the field set.

        Regression: ``_fingerprint_token`` returned the
        ``_KNOWN_FIELDS_SORTED_CACHE`` list itself into the sidecar token, so
        a caller mutating it rewrote the cached field order for every later
        read of that store.
        """
        import rebrew.metadata.document as document

        fingerprint = (("x.toml", 1, 2, 3, 4),)
        known = frozenset({"b", "a"})
        token = document._fingerprint_token(fingerprint, known)
        token[1].append("POISON")
        assert document._fingerprint_token(fingerprint, known)[1] == ["a", "b"]


class TestSimilarityReadersAfterSlimSidecar:
    """Readers of stored similarity see ``verification`` in a process that finds
    the slim sidecar another process wrote."""

    @staticmethod
    def _project(root: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        from rebrew.config import ProjectConfig
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        src = root / "src"
        src.mkdir()
        (src / "f.c").write_text("// GAME 0x00001000\nint f(void) { return 1; }\n")
        (root / "rebrew-functions.toml").write_text(
            'format = 3\n["GAME.0x00001000"]\nfile = "src/f.c"\nname = "f"\nsymbol = "_f"\n'
            'kind = "FUNCTION"\nsize = 8\nstatus = "NEAR_MATCHING"\nsimilarity = 97.5\n'
            '["GAME.0x00001000".verification]\nstatus = "NEAR_MATCHING"\nwriter = "verify"\n'
            f'input_hash = "{"a" * 64}"\nsimilarity = 97.5\n',
            encoding="utf-8",
        )
        # The receipt's input hashes are not under test: answer the stored score
        # whenever the row the reader hands over still carries its evidence.
        monkeypatch.setattr(
            "rebrew.verify.hash.similarity_checker",
            lambda _cfg: (
                lambda row: (
                    row.get("similarity") if isinstance(row.get("verification"), dict) else None
                )
            ),
        )
        # An earlier process's full load writes the full and slim sidecars.
        load_metadata(root, deepcopy=False)
        assert (root / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.slim.json").is_file()
        clear_metadata_cache()
        return ProjectConfig(
            root=root, reversed_dir=src, module="GAME", target_name="GAME", source_ext=".c"
        )

    def test_naming_load_data_keeps_similarity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.naming import load_data

        cfg = self._project(tmp_path, monkeypatch)
        _ghidra, existing, _covered = load_data(cfg)
        assert existing[0x1000]["similarity"] == "97.5"

    def test_coverage_import_keeps_receipt_similarity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.db import import_verify_rows

        cfg = self._project(tmp_path, monkeypatch)
        (tmp_path / "rebrew-project.toml").write_text("")
        monkeypatch.setattr("rebrew.coverage.db.load_config", lambda root, target: cfg)
        rows = import_verify_rows(tmp_path, "GAME", {}, "now")
        assert rows is not None
        assert [(row[1], row[5]) for row in rows] == [(0x1000, 0.975)]


class TestOmitHistorySidecar:
    """``omit_history=True`` lazily builds ``.nohist.json`` keeping ``verification``."""

    @staticmethod
    def _write_store(root: Path, *, similarity: float = 97.5) -> Path:
        store = root / "rebrew-functions.toml"
        store.write_text(
            "format = 3\n"
            '["GAME.0x00001000"]\n'
            'file = "src/f.c"\nname = "f"\nsymbol = "_f"\n'
            'kind = "FUNCTION"\nsize = 8\nstatus = "NEAR_MATCHING"\n'
            f"similarity = {similarity}\n"
            'binding_history = [{event = "rebind"}]\n'
            'status_history = [{status = "STUB"}]\n'
            '["GAME.0x00001000".verification]\n'
            'status = "NEAR_MATCHING"\nwriter = "verify"\n'
            f'input_hash = "{"a" * 64}"\nsimilarity = {similarity}\n',
            encoding="utf-8",
        )
        return store

    def test_lazy_creation_preserves_verification_and_omits_history(self, tmp_path: Path) -> None:
        from rebrew.metadata.document import _MSGPACK_MAGIC
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        self._write_store(tmp_path)
        nohist = tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.nohist.json"

        # Normal load must not eagerly write .nohist.json.
        full = load_metadata(tmp_path, deepcopy=False)
        assert not nohist.exists()
        assert "binding_history" in full[("GAME", 0x1000)]
        assert "status_history" in full[("GAME", 0x1000)]
        assert "verification" in full[("GAME", 0x1000)]

        # First omit_history load creates .nohist.json lazily on demand.
        clear_metadata_cache()
        load_metadata(tmp_path, deepcopy=False, omit_history=True)
        assert nohist.is_file()
        assert nohist.read_bytes().startswith(_MSGPACK_MAGIC)

        # Next cold-memory load reads .nohist.json directly: keeps verification, drops history.
        clear_metadata_cache()
        loaded = load_metadata(tmp_path, deepcopy=False, omit_history=True)
        row = loaded[("GAME", 0x1000)]
        assert row["verification"]["similarity"] == 97.5
        assert "binding_history" not in row
        assert "status_history" not in row

    def test_invalidates_on_cold_clear_and_metadata_edit(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata, save_metadata

        self._write_store(tmp_path, similarity=90.0)
        nohist = tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.nohist.json"

        load_metadata(tmp_path, deepcopy=False, omit_history=True)
        assert nohist.is_file()

        clear_metadata_cache(cold=True)
        assert not nohist.exists()

        # Rebuild, then edit store via writer: sidecar is retired and rebuilt fresh.
        load_metadata(tmp_path, deepcopy=False, omit_history=True)
        assert nohist.is_file()
        save_metadata(
            tmp_path,
            {
                ("GAME", 0x1000): {
                    "file": "src/f.c",
                    "name": "f",
                    "symbol": "_f",
                    "kind": "FUNCTION",
                    "size": 8,
                    "status": "EXACT",
                    "binding_history": [{"event": "rebind"}],
                    "status_history": [{"status": "NEAR_MATCHING"}],
                    "verification": {"status": "EXACT", "similarity": 100.0},
                }
            },
        )
        assert not nohist.exists()
        load_metadata(tmp_path, deepcopy=False, omit_history=True)
        clear_metadata_cache()
        row = load_metadata(tmp_path, deepcopy=False, omit_history=True)[("GAME", 0x1000)]
        assert row["status"] == "EXACT"
        assert row["verification"]["similarity"] == 100.0
        assert "binding_history" not in row
        assert "status_history" not in row

    def test_slim_takes_precedence_over_omit_history(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        self._write_store(tmp_path)
        nohist = tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.nohist.json"
        load_metadata(tmp_path, deepcopy=False)
        clear_metadata_cache()
        row = load_metadata(tmp_path, deepcopy=False, slim=True, omit_history=True)[
            ("GAME", 0x1000)
        ]
        assert not nohist.exists()
        assert "verification" not in row
        assert "status_history" not in row


class TestQualifiedKey:
    def test_with_module(self) -> None:
        from rebrew.metadata.document import qualified_key

        assert qualified_key("SERVER", 0x01006364) == "SERVER.0x01006364"

    def test_without_module(self) -> None:
        from rebrew.metadata.document import qualified_key

        with pytest.raises(ValueError, match="non-empty target"):
            qualified_key(None, 0x01006364)

    def test_nfd_module_normalized_to_nfc(self) -> None:
        from rebrew.metadata.document import qualified_key

        nfd = "MOD_\u0065\u0301"
        assert qualified_key(nfd, 0x1000) == "MOD_\u00e9.0x00001000"


class TestCanonicalVaKey:
    """A cache row's VA and a hand-typed todo key must land on one key even
    when they are spelled differently; anything that is not a VA has to stay
    distinct instead of collapsing onto a neighbour."""

    def test_hex_spellings_collapse_onto_one_int(self) -> None:
        from rebrew.metadata.document import canonical_va_key

        assert canonical_va_key("0x1000") == canonical_va_key("0x00001000") == 0x1000
        assert canonical_va_key(" 0X1000 ") == 0x1000

    def test_int_passes_through(self) -> None:
        from rebrew.metadata.document import canonical_va_key

        assert canonical_va_key(0x1000) == 0x1000

    def test_lax_int_spellings_stay_distinct_strings(self) -> None:
        from rebrew.metadata.document import canonical_va_key

        # int(s, 16) alone reads underscores and non-ASCII digits as a VA
        # other readers skip; those keys must pass through unchanged.
        assert canonical_va_key("0x1_0") == "0x1_0"
        assert canonical_va_key("0x١٠") == "0x١٠"
        # Past the signed-64-bit VA bound (16 significant hex digits) the
        # value names no address a consumer can hold; pass it through too.
        overlong = "0x" + "f" * 5000
        assert canonical_va_key(overlong) == overlong

    def test_non_va_values_stay_distinct(self) -> None:
        from rebrew.metadata.document import canonical_va_key

        assert canonical_va_key("0xZZZZ") == "0xZZZZ"
        assert canonical_va_key("Main") == "Main"
        assert canonical_va_key(None) == "None"
        assert len({canonical_va_key(v) for v in ("0xZZZZ", "Main", 12.0)}) == 3


class TestParseMetadataKey:
    @pytest.mark.parametrize("address", ["0x1_0", "0x١0", "0x10 ", "0x", "0x-4"])
    def test_non_ascii_or_padded_address_is_rejected(self, address: str) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key(f"SERVER.{address}") is None

    def test_uppercase_prefix_and_dotted_module_use_the_same_identity(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key("srv.0x10.0X00002400") == ("srv.0x10", 0x2400)

    def test_valid(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key("SERVER.0x01006364") == ("SERVER", 16802660)

    def test_nfd_module_normalized_to_nfc(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        nfd_key = "MOD_\u0065\u0301.0x00001000"
        assert parse_metadata_key(nfd_key) == ("MOD_\u00e9", 0x1000)

    def test_invalid_hex_returns_none(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key("SERVER.0xZZZ") is None

    def test_no_module_dot_returns_none(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key("not_a_key") is None

    def test_overlong_hex_address_returns_none_not_digit_limit_crash(self) -> None:
        from rebrew.metadata.document import parse_metadata_key

        assert parse_metadata_key("SERVER.0x" + "f" * 5000) is None
        assert parse_metadata_key("SERVER.0x" + "0" * 5000 + "1") == ("SERVER", 1)


class TestResolveMetadataKey:
    @pytest.mark.parametrize("indexed", [False, True])
    def test_duplicate_identity_is_rejected(self, indexed: bool) -> None:
        from rebrew.metadata.document import build_metadata_key_index, resolve_metadata_key

        doc = {"SERVER.0x00001000": {"status": "VERIFIED"}, "SERVER.0X1000": {"status": "DRIFT"}}
        with pytest.raises(ValueError, match="duplicate metadata keys"):
            if indexed:
                build_metadata_key_index(doc)
            else:
                resolve_metadata_key(doc, "SERVER", 0x1000)
        assert len(doc) == 2

    def test_absent_entry_returns_canonical(self) -> None:
        from rebrew.metadata.document import resolve_metadata_key

        assert resolve_metadata_key({}, "SERVER", 0x24000) == "SERVER.0x00024000"

    def test_canonical_key_preferred(self) -> None:
        from rebrew.metadata.document import resolve_metadata_key

        doc = {"SERVER.0x00024000": {"status": "UNCHECKED"}}
        assert resolve_metadata_key(doc, "SERVER", 0x24000) == "SERVER.0x00024000"

    def test_non_canonical_spelling_resolved(self) -> None:
        from rebrew.metadata.document import resolve_metadata_key

        doc = {"SERVER.0x24000": {"name": "g_iat_region"}}
        assert resolve_metadata_key(doc, "SERVER", 0x24000) == "SERVER.0x24000"

    def test_index_avoids_scan_for_absent_keys(self) -> None:
        from rebrew.metadata.document import build_metadata_key_index, resolve_metadata_key

        doc = {"SERVER.0x24000": {"name": "g_iat_region"}}
        index = build_metadata_key_index(doc)
        assert resolve_metadata_key(doc, "SERVER", 0x24000, index=index) == "SERVER.0x24000"
        # New VA: indexed miss returns canonical without requiring a doc scan.
        assert resolve_metadata_key(doc, "SERVER", 0x25000, index=index) == "SERVER.0x00025000"

    def test_other_module_ignored(self) -> None:
        from rebrew.metadata.document import resolve_metadata_key

        doc = {"OTHER.0x24000": {"name": "x"}}
        assert resolve_metadata_key(doc, "SERVER", 0x24000) == "SERVER.0x00024000"

    def test_unicode_nfc_nfd_module_resolved(self) -> None:
        from rebrew.metadata.document import build_metadata_key_index, resolve_metadata_key

        # Entry in doc uses NFC precomposed character (Ö)
        doc = {"M\u00d6DULE.0x24000": {"name": "g_iat_region"}}
        # Lookup using decomposed NFD character (O + combining diaeresis)
        nfd_mod = "MO\u0308DULE"
        assert resolve_metadata_key(doc, nfd_mod, 0x24000) == "M\u00d6DULE.0x24000"
        # Indexed lookup also succeeds
        index = build_metadata_key_index(doc)
        assert resolve_metadata_key(doc, nfd_mod, 0x24000, index=index) == "M\u00d6DULE.0x24000"


class TestParseMetadataDocValidation:
    @pytest.mark.parametrize("second", ["SERVER.0x00001000", "SERVER.0X1000"])
    def test_duplicate_keys_are_rejected(self, second: str) -> None:
        from rebrew.metadata.document import parse_metadata_doc

        document = {"format": 2, "SERVER.0x1000": {"size": 4}, second: {"size": 8}}
        with pytest.raises(ValueError, match="duplicate metadata"):
            parse_metadata_doc(document)
        assert document["SERVER.0x1000"] == {"size": 4}

    def test_digest_failure_warns_and_reads_without_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        from rebrew.metadata.document import load_metadata_doc
        from rebrew.metadata.storage import metadata_store

        store_path = tmp_path / "rebrew-functions.toml"
        store_path.write_text(
            'format = 3\n["GAME.0x00001000"]\nname = "f"\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        # Age the file past the racy window: its fingerprint then carries no
        # content hash, forcing the digest path under test (a fresh file keys
        # both cache layers on the fingerprint hash).
        import os

        aged = store_path.stat()
        os.utime(store_path, ns=(aged.st_atime_ns, aged.st_mtime_ns - 10_000_000_000))
        real_store = metadata_store(store_path.resolve())

        class _FailingDigest:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            def digest(self) -> str | None:
                # Only the functions store's digest fails; other probes delegate.
                if self._inner is real_store:
                    raise OSError("digest boom")
                result: str | None = self._inner.digest()
                return result

        def _store(path: Path) -> Any:
            inner = metadata_store(path)
            return _FailingDigest(real_store if path == store_path.resolve() else inner)

        monkeypatch.setattr("rebrew.metadata.document.metadata_store", _store)
        with caplog.at_level(logging.WARNING, logger="rebrew.metadata.document"):
            cache: Any = {}
            doc = load_metadata_doc(store_path, cache, "function metadata", deepcopy=False)
        assert doc[("GAME", 0x1000)]["name"] == "f"
        assert "metadata digest failed" in caplog.text
        assert "digest boom" in caplog.text

    def test_doc_cache_clones_outside_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Hit-path ``clone_plain`` must not run under ``_METADATA_DOC_CACHE_LOCK``.

        The cache used to clone under that lock. Workers sharing it must still
        isolate copies with cloning outside it.
        """
        import rebrew.metadata.document as doc_mod
        import rebrew.utils as utils
        from rebrew.metadata.document import load_metadata_doc

        store_path = tmp_path / "rebrew-functions.toml"
        store_path.write_text(
            'format = 3\n["GAME.0x00001000"]\nname = "f"\nkind = "FUNCTION"\n',
            encoding="utf-8",
        )
        import os

        aged = store_path.stat()
        os.utime(store_path, ns=(aged.st_atime_ns, aged.st_mtime_ns - 10_000_000_000))
        cache: dict[Any, Any] = {}
        assert load_metadata_doc(store_path, cache, "function metadata", deepcopy=True)
        held_during_clone: list[bool] = []
        real_clone = utils.clone_plain

        def _clone(value: object) -> object:
            held_during_clone.append(doc_mod._METADATA_DOC_CACHE_LOCK.locked())
            return real_clone(value)

        monkeypatch.setattr(utils, "clone_plain", _clone)
        monkeypatch.setattr(doc_mod, "clone_plain", _clone)
        assert load_metadata_doc(store_path, cache, "function metadata", deepcopy=True)
        assert held_during_clone
        assert not any(held_during_clone)

    def test_known_fields_read_without_warnings(self, caplog: pytest.LogCaptureFixture) -> None:
        from rebrew.metadata.document import parse_metadata_doc

        assert parse_metadata_doc(
            {"format": 2, "S.0x1000": {"size": 4}}, known_fields=frozenset({"SIZE"})
        ) == {("S", 0x1000): {"size": 4}}
        assert caplog.text == ""

    @pytest.mark.parametrize("field", ["CFLAGSS", "SIZE", "marker_type"])
    def test_unknown_or_retired_field_is_rejected(self, field: str) -> None:
        from rebrew.metadata.document import parse_metadata_doc

        with pytest.raises(ValueError):
            parse_metadata_doc(
                {"format": 2, "S.0x1000": {field: 4}},
                known_fields=frozenset({"SIZE"}),
                source="store.toml",
            )

    @pytest.mark.parametrize("version", [None, 1, 3, True, 2.0, "2"])
    def test_current_integer_format_is_required(self, version: object) -> None:
        from rebrew.metadata.document import parse_metadata_doc

        with pytest.raises(ValueError, match="format = 2"):
            parse_metadata_doc({"format": version})


class TestWriterDocumentValidation:
    @pytest.mark.parametrize("store, version", [("functions", 3), ("data", 2)])
    def test_validation_does_not_clone_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store: str, version: int
    ) -> None:
        import copy

        import tomlkit
        from tomlkit.items import Table

        from rebrew.metadata import document
        from rebrew.metadata.storage import metadata_write_lock

        path = tmp_path / f"rebrew-{store}.toml"
        original = f"# keep context\nformat = {version}\n" + "".join(
            f'["S.0x{va:x}"]\nname = "f{va}"\n' for va in range(1, 5)
        )
        path.write_text(original)
        real = copy.deepcopy

        def reject_row_clone(value: Any, *args: Any, **kwargs: Any) -> Any:
            assert not (isinstance(value, Table) and "name" in value), "cloned metadata row"
            return real(value, *args, **kwargs)

        monkeypatch.setattr(copy, "deepcopy", reject_row_clone)
        with metadata_write_lock(tmp_path, path.name):
            doc = document.load_metadata_for_write(path, "test", known_fields=frozenset({"NAME"}))
        assert tomlkit.dumps(doc) == original
        doc["S.0x1"]["name"] = "changed"
        assert path.read_text() == original

    @pytest.mark.parametrize("fragment", [False, True])
    @pytest.mark.parametrize(
        "invalid",
        [
            "format = 2\n",
            'format = 3\n["S.0x2"]\nunknown = 4\n',
            'format = 3\n[source.files."helper.c".S]\npurpose = ""\n',
        ],
    )
    def test_invalid_input_remains_refused(
        self, tmp_path: Path, fragment: bool, invalid: str
    ) -> None:
        from rebrew.metadata.document import load_metadata_for_write
        from rebrew.metadata.storage import metadata_write_lock

        path = tmp_path / "rebrew-functions.toml"
        path.write_text('format = 3\n["S.0x1"]\nname = "f"\n')
        member = path
        if fragment:
            directory = path.with_suffix(".d")
            directory.mkdir()
            member = directory / "bad.toml"
        member.write_text(invalid)
        before = {p: p.read_bytes() for p in {path, member}}
        with metadata_write_lock(tmp_path, path.name), pytest.raises(ValueError):
            load_metadata_for_write(path, "test", known_fields=frozenset({"NAME"}))
        assert {p: p.read_bytes() for p in before} == before

    @pytest.mark.parametrize("alias", ["S.0x1", "S.0X00000001"])
    def test_colliding_fragment_identities_remain_refused(self, tmp_path: Path, alias: str) -> None:
        from rebrew.metadata.document import load_metadata_for_write
        from rebrew.metadata.storage import metadata_write_lock

        path = tmp_path / "rebrew-functions.toml"
        path.write_text('format = 3\n["S.0x1"]\nname = "f"\n')
        directory = path.with_suffix(".d")
        directory.mkdir()
        member = directory / "duplicate.toml"
        member.write_text(f'format = 3\n["{alias}"]\nname = "g"\n')
        before = {p: p.read_bytes() for p in (path, member)}
        with metadata_write_lock(tmp_path, path.name), pytest.raises(ValueError, match="duplicate"):
            load_metadata_for_write(path, "test", known_fields=frozenset({"NAME"}))
        assert {p: p.read_bytes() for p in before} == before

    def test_default_parser_and_cached_reader_stay_detached(self, tmp_path: Path) -> None:
        import tomlkit

        from rebrew.metadata.document import parse_metadata_doc
        from rebrew.metadata.functions import load_metadata

        text = 'format = 3\n["S.0x1"]\nname = "f"\nglobals = ["a"]\n'
        doc = tomlkit.parse(text)
        rows = parse_metadata_doc(doc, version=3)
        rows[("S", 1)]["globals"].append("b")
        assert doc["S.0x1"]["globals"] == ["a"]
        path = tmp_path / "rebrew-functions.toml"
        path.write_text(text)
        first = load_metadata(tmp_path)
        first[("S", 1)]["globals"].append("c")
        assert load_metadata(tmp_path)[("S", 1)]["globals"] == ["a"]
        assert path.read_text() == text


class TestMetadataWriteLock:
    def test_fresh_directory_does_not_crash(self, tmp_path: Path) -> None:
        """First-ever write into a nonexistent metadata root must not raise:
        the ``.lock`` sidecar open happens before any data-write mkdir."""
        from rebrew.metadata.storage import metadata_write_lock

        target = tmp_path / "brand" / "new" / "rebrew-functions.toml"
        with metadata_write_lock(target.parent, target.name):
            pass
        assert not target.exists()  # lock only — no data file implied

    def test_concurrent_writers_do_not_lose_updates(self, tmp_path: Path) -> None:
        """N threads doing read-modify-write cycles under the shared lock must
        all land: without serialization, last-writer-wins drops siblings."""
        import threading
        import tomllib

        from thread_util import join_all

        from rebrew.metadata.document import parse_metadata_doc
        from rebrew.metadata.storage import metadata_write_lock
        from rebrew.utils import atomic_write_text

        target = tmp_path / "rebrew-functions.toml"
        atomic_write_text(target, "format = 2\n")

        def _write(i: int) -> None:
            with metadata_write_lock(tmp_path, "rebrew-functions.toml"):
                doc = parse_metadata_doc(tomllib.loads(target.read_text(encoding="utf-8")))
                doc[("M", i)] = {"note": str(i)}
                lines = "format = 2\n" + "".join(
                    f"""["M.0x{va:x}"]\nnote = "{entry["note"]}"\n"""
                    for (_, va), entry in sorted(doc.items(), key=lambda kv: kv[0])
                )
                atomic_write_text(target, lines)

        threads = [threading.Thread(target=_write, args=(i,), daemon=True) for i in range(16)]
        for t in threads:
            t.start()
        join_all(threads)

        doc = parse_metadata_doc(tomllib.loads(target.read_text(encoding="utf-8")))
        assert {va for _, va in doc} == set(range(16))

    def test_reentrant_nested_acquisition_does_not_deadlock(self, tmp_path: Path) -> None:
        """A nested acquisition on the same filename must not deadlock.

        The GA batch holds ``metadata_write_lock("rebrew-functions.toml")``
        while ``update_stub_to_matched`` promotes STATUS through
        ``update_source_status`` -> ``update_statuses_batch``, which locks the
        same file again.  A non-reentrant lock wedges the worker thread forever.
        """
        import threading

        from rebrew.metadata.storage import metadata_write_lock

        done = threading.Event()
        result: list[str] = []

        def _nested() -> None:
            with (
                metadata_write_lock(tmp_path, "rebrew-functions.toml"),
                metadata_write_lock(tmp_path, "rebrew-functions.toml"),
            ):
                result.append("inner")
            result.append("outer")
            done.set()

        worker = threading.Thread(target=_nested, daemon=True)
        worker.start()
        assert done.wait(timeout=10), "nested metadata_write_lock deadlocked"
        assert result == ["inner", "outer"]

    def test_nested_lock_on_other_directory_takes_its_flock(self, tmp_path: Path) -> None:
        """Holding the lock for one metadata root must not skip the ``flock``
        of a same-named file in another root: another process would then
        interleave its read-modify-write on the second file."""
        fcntl = pytest.importorskip("fcntl")

        from rebrew.metadata.storage import metadata_write_lock

        dir_a, dir_b = tmp_path / "a", tmp_path / "b"
        with (
            metadata_write_lock(dir_a, "rebrew-functions.toml"),
            metadata_write_lock(dir_b, "rebrew-functions.toml"),
            # A second open file description stands in for another process.
            (dir_b / "rebrew-functions.toml.lock").open("w") as other_fd,
            pytest.raises(BlockingIOError),
        ):
            fcntl.flock(other_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
