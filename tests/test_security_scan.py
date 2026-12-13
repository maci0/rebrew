"""Tests for rebrew.security_scan: rule matching, path scanning, CLI."""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

import rebrew.app.main
from rebrew.security_scan import (
    _SNIPPET_MAX_CHARS,
    scan_paths,
    scan_source,
    security_scan,
)

runner = CliRunner()


def _write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _scan(text: str) -> list[dict[str, Any]]:
    return scan_source(text, file="test.c")


class TestUnboundedCopy:
    def test_strcpy_finding_fields(self) -> None:
        findings = _scan("void copy_it(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        assert len(findings) == 1
        finding = findings[0]
        assert finding["rule"] == "unbounded-copy"
        assert finding["cwe"] == "CWE-120"
        assert finding["severity"] == "high"
        assert finding["confidence"] == "high"
        assert finding["line"] == 2
        assert finding["function"] == "copy_it"
        assert finding["snippet"] == "strcpy(d, s);"

    def test_safe_strcpy_s_not_flagged(self) -> None:
        assert _scan("void f(char *d, char *s, unsigned n) {\n    strcpy_s(d, n, s);\n}\n") == []

    def test_windows_and_wide_variants(self) -> None:
        source = (
            "void f(char *a, char *b) {\n"
            "    lstrcpyW(a, b);\n"
            "    lstrcatA(a, b);\n"
            "    wcscpy(a, b);\n"
            "    wcscat(a, b);\n"
            "}\n"
        )
        assert [f["rule"] for f in _scan(source)] == ["unbounded-copy"] * 4

    def test_get_and_vsprintf(self) -> None:
        source = "void f(char *d, char *fmt) {\n    gets(d);\n    vsprintf(d, fmt, ap);\n}\n"
        found = {(f["line"], f["rule"]) for f in _scan(source)}
        assert found == {(2, "unbounded-copy"), (3, "unbounded-copy")}

    def test_nel_before_the_call_keeps_the_snippet_on_its_line(self) -> None:
        # U+0085 is legal inside a C string literal, and str.splitlines counts
        # it as a line break, which shifts every later line by one against the
        # tree-sitter row the finding is reported at.
        source = 'char *note = "a\u0085b";\nvoid f(char *d, char *s) {\n    strcpy(d, s);\n}\n'
        findings = _scan(source)
        assert [(f["line"], f["snippet"]) for f in findings] == [(3, "strcpy(d, s);")]


class TestFormatString:
    def test_non_literal_format_flagged(self) -> None:
        findings = _scan("void f(char *fmt) {\n    printf(fmt, x);\n}\n")
        assert [f["rule"] for f in findings] == ["format-string"]
        assert findings[0]["cwe"] == "CWE-134"
        assert findings[0]["severity"] == "medium"
        assert findings[0]["confidence"] == "medium"

    def test_literal_format_not_flagged(self) -> None:
        assert _scan('void f(char *s) {\n    printf("%s", s);\n}\n') == []

    def test_fprintf_format_is_second_argument(self) -> None:
        flagged = _scan("void f(FILE *fp, char *fmt) {\n    fprintf(fp, fmt, n);\n}\n")
        assert [f["rule"] for f in flagged] == ["format-string"]
        assert _scan('void f(FILE *fp) {\n    fprintf(fp, "%d", n);\n}\n') == []

    def test_snprintf_format_is_third_argument(self) -> None:
        flagged = _scan("void f(char *b, unsigned n, char *fmt) {\n    snprintf(b, n, fmt);\n}\n")
        assert [f["rule"] for f in flagged] == ["format-string"]
        assert _scan('void f(char *b, unsigned n) {\n    snprintf(b, n, "%s", s);\n}\n') == []

    def test_vprintf_and_vsnprintf_indexes(self) -> None:
        source = (
            "void f(char *b, unsigned n, char *fmt) {\n"
            "    vprintf(fmt, ap);\n"
            "    vsnprintf(b, n, fmt, ap);\n"
            "}\n"
        )
        assert [(f["line"], f["rule"]) for f in _scan(source)] == [
            (2, "format-string"),
            (3, "format-string"),
        ]

    def test_sprintf_reports_both_rules_sorted(self) -> None:
        findings = _scan("void f(char *d, char *fmt) {\n    sprintf(d, fmt, x);\n}\n")
        assert [(f["line"], f["rule"]) for f in findings] == [
            (2, "format-string"),
            (2, "unbounded-copy"),
        ]


class TestCommandExec:
    def test_system_flagged(self) -> None:
        findings = _scan("void f(char *cmd) {\n    system(cmd);\n}\n")
        assert [f["rule"] for f in findings] == ["command-exec"]
        assert findings[0]["cwe"] == "CWE-78"
        assert findings[0]["severity"] == "medium"

    def test_create_process_flagged(self) -> None:
        source = "void f(void) {\n    CreateProcessA(a, b, c, d, e, f, g, h, i, j);\n}\n"
        assert [f["rule"] for f in _scan(source)] == ["command-exec"]

    def test_shell_execute_flagged(self) -> None:
        source = "void f(void) {\n    ShellExecuteW(h, op, file, params, dir, cmd);\n}\n"
        assert [f["rule"] for f in _scan(source)] == ["command-exec"]

    def test_safe_call_not_flagged(self) -> None:
        assert _scan("void f(void) {\n    MessageBoxA(h, msg, title, 0);\n}\n") == []

    def test_shell_execute_ex_flagged(self) -> None:
        for callee in ("ShellExecuteExA", "ShellExecuteExW"):
            source = f"void f(void) {{\n    {callee}(&sei);\n}}\n"
            assert [f["rule"] for f in _scan(source)] == ["command-exec"], callee

    def test_create_process_variants_flagged(self) -> None:
        for callee in (
            "CreateProcessAsUserA",
            "CreateProcessAsUserW",
            "CreateProcessWithLogonW",
        ):
            source = f"void f(void) {{\n    {callee}(a, b, c, d, e, f, g, h, i, j);\n}}\n"
            assert [f["rule"] for f in _scan(source)] == ["command-exec"], callee

    def test_underscore_and_exec_family_flagged(self) -> None:
        for callee in (
            "_wsystem",
            "_popen",
            "execl",
            "execv",
            "execvp",
            "execlp",
            "_execv",
            "_wexecv",
            "_wexeclp",
            "spawnv",
            "spawnvp",
            "_spawnlp",
            "_wspawnlpe",
        ):
            source = f"void f(void) {{\n    {callee}(a);\n}}\n"
            assert [f["rule"] for f in _scan(source)] == ["command-exec"], callee


class TestUncheckedMemcpy:
    def test_variable_size_flagged(self) -> None:
        findings = _scan("void f(char *d, char *s, unsigned n) {\n    memcpy(d, s, n);\n}\n")
        assert [f["rule"] for f in findings] == ["unchecked-memcpy"]
        assert findings[0]["cwe"] == "CWE-787"
        assert findings[0]["severity"] == "low"
        assert findings[0]["confidence"] == "low"

    def test_literal_size_not_flagged(self) -> None:
        assert _scan("void f(char *d, char *s) {\n    memcpy(d, s, 16);\n}\n") == []

    def test_alias_and_sizeof_size_flagged(self) -> None:
        source = (
            "void f(char *d, char *s, unsigned n) {\n"
            "    CopyMemory(d, s, n);\n"
            "    RtlCopyMemory(d, s, sizeof(int));\n"
            "}\n"
        )
        assert [(f["line"], f["rule"]) for f in _scan(source)] == [
            (2, "unchecked-memcpy"),
            (3, "unchecked-memcpy"),
        ]


class TestInsecureRandom:
    def test_assigned_rand_flagged(self) -> None:
        findings = _scan("int f(void) {\n    int r = rand();\n    return r;\n}\n")
        assert [f["rule"] for f in findings] == ["insecure-random"]
        assert findings[0]["cwe"] == "CWE-338"
        assert findings[0]["function"] == "f"

    def test_seed_statement_not_flagged(self) -> None:
        assert _scan("void f(void) {\n    srand(1);\n}\n") == []

    def test_random_in_condition_flagged(self) -> None:
        findings = _scan(
            "int f(void) {\n    if (random() % 2)\n        return 1;\n    return 0;\n}\n"
        )
        assert [f["rule"] for f in findings] == ["insecure-random"]


class TestStackAlloc:
    def test_variable_size_flagged(self) -> None:
        findings = _scan("void *f(unsigned n) {\n    return alloca(n);\n}\n")
        assert [f["rule"] for f in findings] == ["stack-alloc"]
        assert findings[0]["cwe"] == "CWE-770"

    def test_literal_size_not_flagged(self) -> None:
        assert _scan("void *f(void) {\n    return alloca(16);\n}\n") == []

    def test_underscore_variant_flagged(self) -> None:
        findings = _scan("void *f(unsigned n) {\n    return _alloca(n);\n}\n")
        assert [f["rule"] for f in findings] == ["stack-alloc"]


class TestFindings:
    def test_sorted_across_lines(self) -> None:
        source = (
            "void f(char *d, char *s, unsigned n) {\n    strcpy(d, s);\n    memcpy(d, s, n);\n}\n"
        )
        assert [(f["line"], f["rule"]) for f in _scan(source)] == [
            (2, "unbounded-copy"),
            (3, "unchecked-memcpy"),
        ]

    def test_snippet_capped(self) -> None:
        source = "void f(char *d, char *s) { " + " " * 300 + "strcpy(d, s); }\n"
        findings = _scan(source)
        assert len(findings) == 1
        assert len(findings[0]["snippet"]) == _SNIPPET_MAX_CHARS

    def test_syntax_error_does_not_raise(self) -> None:
        # Tree-sitter yields a partial tree on syntax errors, so recognizable
        # callees stay reportable: no raise and a well-shaped list, not an empty one.
        findings = scan_source("void broken( {\n    strcpy(x);\n", file="bad.c")
        assert isinstance(findings, list)
        for finding in findings:
            assert {"rule", "file", "line", "message"} <= finding.keys()
            assert finding["file"] == "bad.c"
        assert any(f["rule"] == "unbounded-copy" for f in findings)

    def test_empty_source_yields_nothing(self) -> None:
        assert scan_source("", file="e.c") == []
        assert scan_source("   \n\t\n", file="e.c") == []

    def test_message_names_callee(self) -> None:
        findings = _scan("void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        assert findings[0]["message"].startswith("strcpy():")


class TestScanPaths:
    def test_empty_sequence(self) -> None:
        assert scan_paths([]) == []

    def test_ordering_across_files(self, tmp_path: Path) -> None:
        first = _write(tmp_path, "a.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        second = _write(tmp_path, "b.c", "void g(char *d, char *s) {\n    strcat(d, s);\n}\n")
        findings = scan_paths([second, first])
        assert [f["file"] for f in findings] == [str(first), str(second)]


class TestSecurityScan:
    def test_result_shape_and_counts(self, tmp_path: Path) -> None:
        _write(tmp_path, "one.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        result = security_scan(tmp_path)
        assert set(result) == {"root", "files_scanned", "findings", "count", "by_severity"}
        assert result["root"] == str(tmp_path)
        assert result["files_scanned"] == 1
        assert result["count"] == 1
        assert result["by_severity"] == {"high": 1, "medium": 0, "low": 0}

    def test_empty_tree(self, tmp_path: Path) -> None:
        result = security_scan(tmp_path)
        assert result["files_scanned"] == 0
        assert result["findings"] == []
        assert result["count"] == 0
        assert result["by_severity"] == {"high": 0, "medium": 0, "low": 0}

    def test_by_severity_counts(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "mixed.c",
            "void f(char *d, char *s, unsigned n) {\n    strcpy(d, s);\n    printf(fmt);\n"
            "    memcpy(d, s, n);\n}\n",
        )
        result = security_scan(tmp_path)
        assert result["by_severity"] == {"high": 1, "medium": 1, "low": 1}

    def test_non_recursive_skips_subdirectories(self, tmp_path: Path) -> None:
        _write(tmp_path, "top.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        _write(tmp_path, "sub/deep.c", "void g(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        assert security_scan(tmp_path)["files_scanned"] == 2
        shallow = security_scan(tmp_path, recursive=False)
        assert shallow["files_scanned"] == 1
        assert shallow["count"] == 1

    def test_missing_directory_empty(self, tmp_path: Path) -> None:
        result = security_scan(tmp_path / "absent")
        assert result["files_scanned"] == 0
        assert result["count"] == 0


class TestSecurityScanCli:
    def test_json_output(self, tmp_path: Path) -> None:
        _write(tmp_path, "one.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        result = runner.invoke(rebrew.app.main.app, ["source", "security", str(tmp_path), "--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert set(payload) == {
            "root",
            "files_scanned",
            "findings",
            "items",
            "total",
            "count",
            "by_severity",
            "offset",
            "limit",
            "truncated",
        }
        assert payload["count"] == 1
        assert payload["offset"] == 0
        assert payload["limit"] is None
        assert payload["truncated"] is False
        assert payload["findings"][0]["rule"] == "unbounded-copy"

    def test_json_paginates_findings(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "many.c",
            "void f(char *d, char *s) {\n"
            "    strcpy(d, s);\n"
            "    strcat(d, s);\n"
            "    sprintf(d, s);\n"
            "}\n",
        )
        full = runner.invoke(rebrew.app.main.app, ["source", "security", str(tmp_path), "--json"])
        assert full.exit_code == 0, full.output
        all_findings = cli_payload(full)["findings"]
        # strcpy/strcat/sprintf → three unbounded-copy + sprintf format-string.
        # ``>= 2`` also passes after strcat or the format-string rule goes silent.
        assert [f["rule"] for f in all_findings] == [
            "unbounded-copy",
            "unbounded-copy",
            "format-string",
            "unbounded-copy",
        ]
        result = runner.invoke(
            rebrew.app.main.app,
            ["source", "security", str(tmp_path), "--json", "--offset", "0", "--limit", "1"],
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == len(all_findings)
        assert payload["total"] == len(all_findings)
        assert payload["offset"] == 0
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert payload["findings"] == all_findings[:1]
        assert payload["items"] == payload["findings"]
        assert payload["by_severity"] == cli_payload(full)["by_severity"]

    def test_every_exec_and_spawn_form_is_flagged_once(self, tmp_path: Path) -> None:
        """The ``vpe``/``lpe`` environment forms and ``_wpopen`` are command execution too."""
        from rebrew.security_scan import _COMMAND_EXEC

        listed = [function.name for function in _COMMAND_EXEC.functions]
        assert len(listed) == len(set(listed))
        family = [
            f"{prefix}{base}{suffix}"
            for prefix in ("", "_", "_w")
            for base in ("exec", "spawn")
            for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")
        ]
        callees = [*family, "_wpopen"]
        assert not set(callees) - set(listed)
        body = "".join(f"    {callee}(a);\n" for callee in callees)
        _write(tmp_path, "calls.c", f"void f(void) {{\n{body}}}\n")
        result = runner.invoke(rebrew.app.main.app, ["source", "security", str(tmp_path), "--json"])
        assert result.exit_code == 0
        findings = cli_payload(result)["findings"]
        assert [f["line"] for f in findings if f["rule"] == "command-exec"] == list(
            range(2, 2 + len(callees))
        )

    def test_human_output(self, tmp_path: Path) -> None:
        _write(tmp_path, "one.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        result = runner.invoke(
            rebrew.app.main.app, ["source", "security", str(tmp_path)], env={"COLUMNS": "200"}
        )
        assert result.exit_code == 0
        assert "unbounded-copy" in result.output
        assert "CWE-120" in result.output
        assert "one.c:2" in result.output

    def test_no_findings_message(self, tmp_path: Path) -> None:
        _write(tmp_path, "safe.c", 'void f(char *s) {\n    printf("%s", s);\n}\n')
        result = runner.invoke(rebrew.app.main.app, ["source", "security", str(tmp_path)])
        assert result.exit_code == 0
        assert "no security findings" in result.output.lower()

    def test_min_severity_filters(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "mixed.c",
            "void f(char *d, char *s, unsigned n) {\n    strcpy(d, s);\n    memcpy(d, s, n);\n}\n",
        )
        result = runner.invoke(
            rebrew.app.main.app,
            ["source", "security", str(tmp_path), "--min-severity", "high", "--json"],
        )
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["count"] == 1
        assert payload["by_severity"] == {"high": 1, "medium": 0, "low": 0}
        assert [f["rule"] for f in payload["findings"]] == ["unbounded-copy"]

    def test_invalid_min_severity_errors(self, tmp_path: Path) -> None:
        result = runner.invoke(
            rebrew.app.main.app,
            ["source", "security", str(tmp_path), "--min-severity", "bogus", "--json"],
        )
        assert result.exit_code == 2
        assert cli_payload(result) == {
            "error": "invalid --min-severity 'bogus'; expected one of: high, medium, low",
            "code": 2,
        }
        last = [line for line in result.stderr.splitlines() if line.strip()][-1]
        assert '"kind":"usage"' in last

    def test_missing_directory_errors(self, tmp_path: Path) -> None:
        from rebrew.utils import redact_log_personal_data

        result = runner.invoke(
            rebrew.app.main.app,
            ["source", "security", str(tmp_path / "absent"), "--json"],
        )
        assert result.exit_code == 2
        assert cli_payload(result) == {
            "error": redact_log_personal_data(f"source directory not found: {tmp_path / 'absent'}"),
            "code": 2,
        }

    def test_default_directory_from_project(self, tmp_path: Path, monkeypatch: Any) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n\n'
            '[targets.T]\nbinary = "bin/T/game.exe"\nreversed_dir = "src/T"\n',
            encoding="utf-8",
        )
        _write(tmp_path, "src/T/one.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(rebrew.app.main.app, ["source", "security", "--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["count"] == 1
        assert payload["findings"][0]["file"].endswith("src/T/one.c")


class TestConcurrentQueryInit:
    def test_concurrent_query_init(self) -> None:
        """Concurrent callers must receive the exact same singleton query without racing."""
        import threading

        import tree_sitter as ts
        import tree_sitter_c
        from thread_util import join_all

        from rebrew import security_scan

        lang = ts.Language(tree_sitter_c.language())
        old = security_scan._call_query
        try:
            security_scan._call_query = None
            queries: list[ts.Query] = []
            queries_lock = threading.Lock()
            barrier = threading.Barrier(8, timeout=30)

            def _worker() -> None:
                barrier.wait()
                query = security_scan._get_call_query(lang)
                with queries_lock:
                    queries.append(query)

            threads = [threading.Thread(target=_worker, daemon=True) for _ in range(8)]
            for t in threads:
                t.start()
            join_all(threads)

            assert len(queries) == 8
            assert len({id(q) for q in queries}) == 1
        finally:
            security_scan._call_query = old

    def test_unavailable_parser_raises(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Zero findings from a scanner that cannot parse mean nothing."""
        import rebrew.security_scan as scan_mod

        monkeypatch.setattr(scan_mod, "get_ts_parser", lambda: None)
        path = _write(tmp_path, "noparser.c", "void f(void) {}\n")
        with pytest.raises(scan_mod.SecurityScanUnavailable):
            scan_paths([path])

    def test_cli_reports_an_unavailable_scanner(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.security_scan as scan_mod

        monkeypatch.setattr(scan_mod, "get_ts_parser", lambda: None)
        _write(tmp_path, "a.c", "void f(char *d, char *s) {\n    strcpy(d, s);\n}\n")
        result = runner.invoke(rebrew.app.main.app, ["source", "security", str(tmp_path), "--json"])
        assert result.exit_code == 2, result.output
        assert "did not run" in result.output
        assert "No security findings" not in result.output
