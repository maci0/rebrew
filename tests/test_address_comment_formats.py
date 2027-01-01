"""Configured comment dialects preserve syntax-bound address identity."""

import os
from types import SimpleNamespace
lazy from pathlib import Path

import pytest

from rebrew.config import AddressCommentFormat, address_comments_for_file, load_config
from rebrew.errors import ConfigError
from rebrew.metadata.anchors import add_address_anchor, address_comment, parse_address_anchors
from rebrew.metadata.bindings import read_source_bindings
from rebrew.source.register import plan_registration


class TestCommentFormats:
    @pytest.mark.parametrize(
        "style, expected",
        [
            ("c89", "/* ADDRESS: MAIN 0x00001000 */"),
            ("cpp", "// ADDRESS: MAIN 0x00001000"),
            ("delphi", "{ ADDRESS: MAIN 0x00001000 }"),
        ],
    )
    def test_builtin_round_trip(self, style: str, expected: str) -> None:
        syntax = AddressCommentFormat(style=style)
        declaration = "procedure Run; begin end;" if style == "delphi" else "void Run(void) {}"
        assert address_comment("MAIN", 0x1000, syntax=syntax) == expected
        source = add_address_anchor(declaration + "\r\n", "MAIN", 0x1000, "Run", syntax=syntax)
        assert source == expected + "\r\n" + declaration + "\r\n"
        assert add_address_anchor(source, "MAIN", 0x1000, "Run", syntax=syntax) == source
        (anchor,) = parse_address_anchors(source, syntax=syntax)
        assert (anchor.module, anchor.va, anchor.name, anchor.definition_line) == (
            "MAIN",
            0x1000,
            "Run",
            2,
        )

    def test_custom_body_regex_and_template_and_cache_isolation(self) -> None:
        syntax = AddressCommentFormat(
            regex=r"NATIVE (?P<module>\S+)@(?P<va>0x[0-9a-f]+)",
            template="/* NATIVE $module@$va */",
        )
        source = add_address_anchor(
            "int Run(void) { return 1; }\n", "MAIN", 0x1000, "Run", syntax=syntax
        )
        assert parse_address_anchors(source) == []
        assert parse_address_anchors(source, syntax=syntax)[0].name == "Run"
        assert parse_address_anchors(source) == []

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"style": "typo"},
            {"regex": "["},
            {"regex": r"ADDRESS: (\S+) (0x[0-9a-f]+)"},
            {"template": "/* $module $va $unknown */"},
            {"template": "/* ADDRESS: $module $va */\n"},
            {"style": "delphi", "template": "/* ADDRESS: $module $va */"},
            {"regex": r"NATIVE (?P<module>\S+) (?P<va>0x[0-9a-f]+)"},
            {"template": "/* ADDRESS: $module $va */ code /* */"},
        ],
    )
    def test_invalid_configuration_is_rejected(self, kwargs: dict[str, str]) -> None:
        with pytest.raises(ConfigError):
            AddressCommentFormat(**kwargs)

    def test_template_body_limit_counts_nfc_characters(self) -> None:
        """NFD template bodies are counted in NFC characters, like anchors.

        The anchor parser gates this same 4096 limit with
        ``within_char_limit``; a raw ``len`` counted an NFD body of 2500
        graphemes as 5000 and rejected a template the parser accepts.
        """
        regex = r"ADDRESS:\s+(?P<module>\S+)\s+(?P<va>0x[0-9a-fA-F]+)(?:\s+.*)?"
        for pad in ("é" * 2500, "e\u0301" * 2500):
            syntax = AddressCommentFormat(
                style="cpp",
                regex=regex,
                template=f"/* ADDRESS: $module $va {pad} */",
            )
            assert syntax.template is not None
        for pad in ("é" * 5000, "e\u0301" * 5000):
            with pytest.raises(ConfigError, match="round-trip"):
                AddressCommentFormat(
                    style="cpp",
                    regex=regex,
                    template=f"/* ADDRESS: $module $va {pad} */",
                )

    def test_delphi_implementation_only_strings_comments_and_forward_declarations(self) -> None:
        syntax = AddressCommentFormat(style="delphi")
        source = (
            "unit U;\ninterface\nprocedure Run;\nimplementation\n"
            "const S = '{ ADDRESS: WRONG 0x9999 }';\n"
            "{ disabled (* ADDRESS: WRONG 0x8888 *) }\n"
            "procedure Later; forward;\n"
            "{ ADDRESS: MAIN 0x1000 }\nprocedure Run; far;\nbegin end;\n"
            "(* ADDRESS: MAIN 0x2000 *)\nprocedure TForm.Click(Sender: TObject);\nbegin end;\nend.\n"
        )
        anchors = parse_address_anchors(source, syntax=syntax)
        assert [(a.name, a.va) for a in anchors] == [("Run", 0x1000), ("TForm.Click", 0x2000)]
        assert add_address_anchor(source, "MAIN", 0x1000, "Run", syntax=syntax) == source

    def test_delphi_directives_after_heading_and_top_level_var_anchors(self) -> None:
        syntax = AddressCommentFormat(style="delphi")
        source = (
            "unit U;\n"
            "interface\n"
            "var\n"
            "  { ADDRESS: MAIN 0x00221000 }\n"
            "  GlobalPtr: Pointer;\n"
            "  { ADDRESS: MAIN 0x00221004 }\n"
            "  GlobalCount: Integer;\n"
            "procedure Run;\n"
            "implementation\n"
            "{ ADDRESS: MAIN 0x00010000 }\n"
            "procedure Run;\n"
            "{$IFDEF PLUS}\n"
            "var\n"
            "  LocalVal: Integer;\n"
            "{$ENDIF}\n"
            "begin\n"
            "end;\n"
            "{ ADDRESS: MAIN 0x00010020 }\n"
            "procedure WithNested;\n"
            "{$F-}\n"
            "  { ADDRESS: MAIN 0x00010010 }\n"
            "  procedure Helper;\n"
            "  begin\n"
            "  end;\n"
            "begin\n"
            "  Helper;\n"
            "end;\n"
            "end.\n"
        )
        anchors = parse_address_anchors(source, syntax=syntax)
        assert [(a.name, a.kind, a.va) for a in anchors] == [
            ("GlobalPtr", "DATA", 0x00221000),
            ("GlobalCount", "DATA", 0x00221004),
            ("Run", "FUNCTION", 0x00010000),
            ("WithNested", "FUNCTION", 0x00010020),
            ("Helper", "FUNCTION", 0x00010010),
        ]
        # Local var inside a routine body must not be indexed as a top-level DATA anchor.
        local_var_source = (
            "unit U;\n"
            "implementation\n"
            "procedure Run;\n"
            "var\n"
            "  { ADDRESS: MAIN 0x00221000 }\n"
            "  LocalVal: Integer;\n"
            "begin\n"
            "end;\n"
            "end.\n"
        )
        with pytest.raises(ValueError, match="exactly one"):
            parse_address_anchors(local_var_source, syntax=syntax)
        dpr_source = "{ ADDRESS: MAIN 0x00000043 }\nprogram HOLIDAY;\nbegin\nend.\n"
        assert [
            (a.name, a.kind, a.va) for a in parse_address_anchors(dpr_source, syntax=syntax)
        ] == [("HOLIDAY", "FUNCTION", 0x00000043)]

    @pytest.mark.parametrize(
        "following",
        [
            "{$IFDEF X}\nprocedure Run; begin end;",
            "procedure Run; forward;",
            "procedure Run; external;",
            "var A, B: Integer;",
            "",
            "begin Run; end;",
        ],
    )
    def test_delphi_refuses_unbound_addresses(self, following: str) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            parse_address_anchors(
                "{ ADDRESS: MAIN 0x1000 }\n" + following,
                syntax=AddressCommentFormat(style="delphi"),
            )


class TestCommentConfiguration:
    def test_custom_intake_and_prune_preserve_edited_stubs(self, tmp_path: Path) -> None:
        from rebrew.intake import classify_all, prune_stale_stubs

        (tmp_path / "rebrew-project.toml").write_text(
            "[project.address_comments]\n"
            "regex = 'NATIVE (?P<module>\\S+)@(?P<va>0x[0-9a-f]+)'\n"
            'template = "/* NATIVE $module@$va */"\n'
            '[targets.main]\nmodule="MAIN"\nreversed_dir="src"\n'
        )
        sources = tmp_path / "src"
        sources.mkdir()
        assert (
            classify_all(
                tmp_path,
                sources,
                "MAIN",
                [(0x1000, 4, "a"), (0x2000, 4, "b")],
                "unknown",
                "",
                metadata_dir=tmp_path,
            )
            == 2
        )
        edited = sources / "fcn_00002000.c"
        edited.write_text(edited.read_text().replace("\n}", "\n    return;\n}"))
        assert (
            prune_stale_stubs(
                tmp_path, sources, "MAIN", [], metadata_dir=tmp_path, prior_inventory=[]
            )
            == 1
        )
        assert edited.is_file()
        assert "NATIVE MAIN@0x00002000" in edited.read_text()

    def test_custom_comments_survive_source_merge(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import record_function_rows
        from rebrew.source.merge import app

        (tmp_path / "rebrew-project.toml").write_text(
            "[project.address_comments]\n"
            "regex = 'NATIVE (?P<module>\\S+)@(?P<va>0x[0-9a-f]+)'\n"
            'template = "/* NATIVE $module@$va */"\n'
            '[targets.main]\nbinary = "original.exe"\nmodule = "MAIN"\nreversed_dir = "src"\n'
        )
        cfg = load_config(root=tmp_path, target="main")
        cfg.reversed_dir.mkdir()
        sources = []
        for name, va in (("first", 0x1000), ("second", 0x2000)):
            path = cfg.reversed_dir / f"{name}.c"
            path.write_text(
                address_comment("MAIN", va, syntax=cfg.address_comments)
                + f"\nint {name}(void) {{ return 1; }}\n"
            )
            sources.append(path)
        rows, _ = plan_registration(cfg, sources)
        record_function_rows(cfg.metadata_dir, rows)
        monkeypatch.setattr("rebrew.source.merge.require_config", lambda **kwargs: cfg)
        output = cfg.reversed_dir / "combined.c"
        result = CliRunner().invoke(app, ["--force", "--output", str(output), *map(str, sources)])
        assert result.exit_code == 0, result.output
        assert [
            (a.name, a.va)
            for a in parse_address_anchors(output.read_text(), syntax=cfg.address_comments)
        ] == [("first", 0x1000), ("second", 0x2000)]
        assert "ADDRESS:" not in output.read_text()

    def test_shared_source_conflicts_and_configuration_edits(self, tmp_path: Path) -> None:
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            '[targets.a.address_comments]\nstyle="c89"\n[targets.b.address_comments]\nstyle="delphi"\n'
        )
        source = tmp_path / "src/shared/f.c"
        with pytest.raises(ConfigError, match="incompatible"):
            address_comments_for_file(source)
        config.write_text('[project.address_comments]\nstyle="cpp"\n')
        assert address_comments_for_file(source).style == "cpp"
        config.write_text('[project.address_comments]\nstyle="delphi"\n')
        assert address_comments_for_file(source).style == "delphi"

    def test_unchanged_configuration_is_parsed_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typing import Any

        from rebrew.utils import load_tomllib

        (tmp_path / "rebrew-project.toml").write_text('[project.address_comments]\nstyle="cpp"\n')
        parses: list[Path] = []

        def counting(path: Path) -> dict[str, Any]:
            parses.append(path)
            return load_tomllib(path)

        monkeypatch.setattr("rebrew.config.address_comments.load_tomllib", counting)
        for name in ("a.c", "b.c", "c.c"):
            assert address_comments_for_file(tmp_path / "src/shared" / name).style == "cpp"
        assert len(parses) == 1

    def test_explicit_module_checks_only_project_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import patch

        from rebrew.config import address_comments

        config = tmp_path / "rebrew-project.toml"
        config.write_text('[targets.game.address_comments]\nstyle="delphi"\n')
        source = tmp_path / "outside" / "unit.c"

        def lookup() -> AddressCommentFormat:
            return address_comments_for_file(source, module="Game", project_root=tmp_path)

        assert lookup().style == "delphi"
        monkeypatch.setattr(address_comments, "resolved_path", lambda p: pytest.fail(str(p)))
        with patch.object(
            type(config), "stat", autospec=True, side_effect=type(config).stat
        ) as stats:
            assert lookup().style == "delphi"
        assert [call.args[0] for call in stats.call_args_list] == [config]

    def test_project_parse_cache_drops_stale_documents(self, tmp_path: Path) -> None:
        from rebrew.config import address_comments

        address_comments.clear_project_caches()
        projects = []
        for index in range(address_comments.PROJECT_CACHE_MAX + 3):
            root = tmp_path / f"proj{index}"
            root.mkdir()
            (root / "rebrew-project.toml").write_text('[project.address_comments]\nstyle="cpp"\n')
            projects.append(root)
        for root in projects:
            assert address_comments_for_file(root / "src/shared/a.c").style == "cpp"
        assert len(address_comments.PROJECT_TOML) == address_comments.PROJECT_CACHE_MAX
        assert len(address_comments.PROJECT_LAYOUT) == address_comments.PROJECT_CACHE_MAX

        live = projects[-1] / "rebrew-project.toml"
        for index in range(address_comments.PROJECT_CACHE_MAX + 1):
            live.write_text(f'[project.address_comments]\nstyle="cpp"\n# {index}\n')
            # A same-length rewrite inside one timestamp tick can keep the
            # stamp, which is a hit, not a new entry.  Move mtime so each
            # write is a distinct document the cache must not retain.
            os.utime(live, ns=(index + 1, index + 1))
            assert address_comments_for_file(projects[-1] / "src/shared/a.c").style == "cpp"
        assert len(address_comments.PROJECT_TOML) <= address_comments.PROJECT_CACHE_MAX
        assert len(address_comments.PROJECT_LAYOUT) <= address_comments.PROJECT_CACHE_MAX
        assert live in address_comments.PROJECT_TOML
        assert live in address_comments.PROJECT_LAYOUT

    def test_project_caches_survive_concurrent_clear(self, tmp_path: Path) -> None:
        """Locked clear must not KeyError against a concurrent hit-path reinsert."""
        import threading
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.config import address_comments

        root = tmp_path / "proj"
        root.mkdir()
        (root / "rebrew-project.toml").write_text('[project.address_comments]\nstyle="cpp"\n')
        source = root / "src" / "shared" / "a.c"
        source.parent.mkdir(parents=True)
        address_comments.clear_project_caches()
        assert address_comments_for_file(source).style == "cpp"
        errors: list[BaseException] = []
        errors_lock = threading.Lock()
        start = threading.Barrier(9, timeout=5)

        def lookup() -> None:
            start.wait()
            try:
                for _ in range(64):
                    assert address_comments_for_file(source).style == "cpp"
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        def clear() -> None:
            start.wait()
            try:
                for _ in range(64):
                    address_comments.clear_project_caches()
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        with ThreadPoolExecutor(max_workers=9) as pool:
            futs = [pool.submit(lookup) for _ in range(8)]
            futs.append(pool.submit(clear))
            for fut in futs:
                fut.result(timeout=10)
        assert errors == []
        assert address_comments_for_file(source).style == "cpp"

    @pytest.mark.parametrize("module", ['"SERVER "', '" "'])
    def test_module_follows_the_loader(self, tmp_path: Path, module: str) -> None:
        """A module the loader trims, or replaces by the derived name, keys the target's dialect."""
        from rebrew.config import target_module

        (tmp_path / "rebrew-project.toml").write_text(
            f'[targets.server]\nbinary = "s.exe"\nmodule = {module}\nreversed_dir = "src"\n'
            '[targets.server.address_comments]\nstyle = "cpp"\n'
        )
        source = tmp_path / "src" / "f.c"
        source.parent.mkdir()
        cfg = load_config(root=tmp_path, target="server")
        assert target_module(cfg) == "SERVER"
        found = address_comments_for_file(source, module="SERVER", project_root=tmp_path)
        assert found == cfg.address_comments
        assert found.style == "cpp"

    def test_blank_shared_dir_means_no_shared_sources(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\nshared_dir = " "\n[project.address_comments]\nstyle = "cpp"\n'
            '[targets.server]\nbinary = "s.exe"\nmodule = "SERVER"\nreversed_dir = "src"\n'
        )
        cfg = load_config(root=tmp_path, target="server")
        assert cfg.shared_dir is None
        assert address_comments_for_file(tmp_path / "src" / "f.c").style == "cpp"

    def test_project_target_override_registration_and_metadata_read(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project.address_comments]\nstyle = "cpp"\n'
            '[targets.main]\nbinary = "original.exe"\nmodule = "MAIN"\nreversed_dir = "src"\nsource_ext = ".pas"\n'
            '[targets.main.address_comments]\nstyle = "delphi"\n'
        )
        source = tmp_path / "src" / "U.pas"
        source.parent.mkdir()
        source.write_text("{ ADDRESS: MAIN 0x1000 }\nprocedure Run; begin end;\n")
        cfg = load_config(root=tmp_path, target="main")
        assert cfg.address_comments.style == "delphi"
        assert cfg.as_dict()["address_comments"]["style"] == "delphi"
        assert address_comments_for_file(source) == cfg.address_comments
        functions, data = plan_registration(cfg, [source])
        assert functions[0]["identity"]["name"] == "Run"
        assert data == []
        bindings = read_source_bindings(source, metadata_dir=tmp_path)
        assert [(a.name, a.va) for a in bindings] == [("Run", 0x1000)]

    def test_custom_configuration_reaches_registration_and_bindings(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project.address_comments]\n"
            "regex = 'NATIVE (?P<module>\\S+)@(?P<va>0x[0-9a-f]+)'\n"
            'template = "/* NATIVE $module@$va */"\n'
            '[targets.main]\nbinary = "original.exe"\nmodule = "MAIN"\nreversed_dir = "src"\n'
        )
        source = tmp_path / "src" / "f.c"
        source.parent.mkdir()
        source.write_text("/* NATIVE MAIN@0x00001000 */\nint Run(void) { return 0; }\n")
        cfg = load_config(root=tmp_path, target="main")
        functions, _ = plan_registration(cfg, [source])
        assert functions[0]["va"] == 0x1000
        assert read_source_bindings(source, metadata_dir=tmp_path)[0].name == "Run"

    def test_delphi_source_state_is_rejected(self, tmp_path: Path) -> None:
        source = tmp_path / "U.pas"
        source.write_text("{ STATUS: EXACT }\n{ ADDRESS: MAIN 0x1000 }\nprocedure Run; begin end;")
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_modules={"MAIN"},
            address_comments=AddressCommentFormat(style="delphi"),
        )
        with pytest.raises(ValueError, match="metadata tags"):
            plan_registration(cfg, [source])
