"""TOML field parsing and validation."""

from __future__ import annotations

import re
lazy import logging
lazy import math
lazy import shlex
lazy import tomllib
lazy import unicodedata
lazy from collections.abc import Mapping
lazy from pathlib import Path
lazy from typing import Any

lazy import tomlkit

lazy from rebrew.config.constants import (
    BUILTIN_MSVC_PROFILES,
    FUNCTION_STRUCTURE_JSON,
    config_warn,
)
lazy from rebrew.errors import (
    ConfigError,
)
lazy from rebrew.utils import (
    RESERVED_WINDOWS_STEMS,
    load_tomllib,
    parse_int_literal,
    preset_module_key,
    read_toml_text,
    resolved_path,
    strip_bidi_format,
    try_parse_int,
)
lazy from rebrew.workspace.config import config_path

#: Characters stripped from a target name when deriving its module:
#: ``server.dll`` yields ``SERVERDLL``, an identifier-shaped module name.
#: Set ``module`` when annotations use another (e.g. ``SERVER``).
MODULE_STRIP_RE = re.compile(r"[^A-Za-z0-9_]")


def target_module_value(raw: Any, target: str, field_name: str) -> str:
    """Return the annotation module for one target.

    Absent or blank ``module`` uses the derived name (target upper-cased,
    non-identifier characters stripped). An explicit module must be one
    token: whitespace never matches ``/* ADDRESS: MODULE 0xVA */``, and a
    module containing ``.0x`` makes ``parse_metadata_key`` split the module
    off the VA. A target whose name derives nothing and sets no module
    fails the load — an empty module drops every function out of
    verify/todo/status.
    """
    # NFC before stripping, else NFD ``cafe\u0301`` -> ``CAFE`` but NFC
    # ``café`` -> ``CAF``: two modules for one target. ASCII is already NFC.
    target_nfc = target if target.isascii() else unicodedata.normalize("NFC", target)
    derived = MODULE_STRIP_RE.sub("", target_nfc).upper()
    if raw is None:
        text = derived
    elif isinstance(raw, str):
        text = raw.strip() or derived
    else:
        # A present non-string names a module the operator meant; using the
        # derived default would filter every function out of
        # verify/todo/status under a module nobody wrote.
        raise ConfigError(f"Expected string for {field_name}, got {type(raw).__name__} ({raw!r})")
    if not text:
        raise ConfigError(
            f"rebrew-project.toml {field_name} is empty and {target!r} has no "
            "identifier characters to derive a module from"
        )
    if any(ch.isspace() for ch in text):
        raise ConfigError(
            f"rebrew-project.toml {field_name} = {text!r} is not a single token "
            "(address modules are one word: /* ADDRESS: MODULE 0xVA */)"
        )
    if ".0x" in text.casefold():
        raise ConfigError(
            f"rebrew-project.toml {field_name} = {text!r} contains '.0x', "
            "which breaks MODULE.0xVA metadata keys"
        )
    return text if text.isascii() else unicodedata.normalize("NFC", text)


def target_module(cfg: Any) -> str:
    """Return the annotation module for *cfg*.

    The module is the ``MODULE`` half of every ``MODULE.0xVA`` metadata key
    and of every ``/* ADDRESS: MODULE 0xVA */`` line, so it must resolve the
    same way everywhere: an entry written under one spelling is invisible to
    a reader using another.  The rule is ``cfg.module``, else the target name
    with non-identifier characters stripped and upper-cased (the same
    derivation :func:`load_config` applies), else ``""``.

    Callers that write metadata need a real module name.
    :func:`rebrew.metadata.document.qualified_key` raises ``ValueError`` for an
    empty module.

    Mock-safe via ``getattr`` — takes any config-shaped object.
    """
    target_module_name = str(getattr(cfg, "module", "") or "")
    if target_module_name:
        return (
            target_module_name
            if target_module_name.isascii()
            else unicodedata.normalize("NFC", target_module_name)
        )
    target = str(getattr(cfg, "target_name", "") or "")
    # NFC before the strip, as in ``target_module_value``: an NFD target
    # name would otherwise derive a different module than its NFC spelling.
    # ASCII target names are already NFC.
    target_nfc = target if target.isascii() else unicodedata.normalize("NFC", target)
    return MODULE_STRIP_RE.sub("", target_nfc).upper()


def inventory_path_for(reversed_dir: Path | str, cfg: Any = None) -> Path:
    """Inventory path for a source dir, honouring a target's override.

    Drop-in for the ``X / FUNCTION_STRUCTURE_JSON`` joins scattered across
    the tools: when *cfg* names an ``inventory_file`` override AND *X* is
    that target's own ``reversed_dir``, the override wins; otherwise the
    legacy join.  Always returns a Path (possibly non-existent — callers
    check existence as before, and the old ``... if X else None`` guards
    stay at the call sites); mock-safe via getattr.
    """
    rd = Path(reversed_dir)
    override = str(getattr(cfg, "inventory_file", "") or "").strip()
    cfg_reversed = getattr(cfg, "reversed_dir", "")
    if override and cfg_reversed:
        try:
            if resolved_path(rd) == resolved_path(Path(cfg_reversed)):
                p = config_path(override)
                root = getattr(cfg, "root", None)
                return p if p.is_absolute() else (Path(root) / p if root else p)
        except (OSError, ValueError, TypeError) as exc:
            # Falling through reads a different project's inventory; that is
            # silent data corruption, so name the failed comparison.
            logging.getLogger(__name__).warning(
                "inventory_file %r could not be resolved against reversed_dir %s (%s); "
                "using %s instead",
                override,
                rd,
                exc,
                rd / FUNCTION_STRUCTURE_JSON,
            )
    elif cfg_reversed:
        try:
            if resolved_path(rd) == resolved_path(Path(cfg_reversed)):
                bin_dir = getattr(cfg, "bin_dir", None)
                if bin_dir and str(bin_dir).strip() and str(bin_dir) != ".":
                    per_target = Path(bin_dir) / FUNCTION_STRUCTURE_JSON
                else:
                    target_name = str(getattr(cfg, "target_name", "") or "").strip()
                    per_target = (
                        rd / f"function_structure.{target_name}.json" if target_name else None
                    )
                if per_target is not None and (
                    per_target.exists()
                    or (
                        getattr(cfg, "shared_reversed_dir", False)
                        and not (rd / FUNCTION_STRUCTURE_JSON).exists()
                    )
                ):
                    return per_target
        except OSError, ValueError, TypeError:
            pass
    return rd / FUNCTION_STRUCTURE_JSON


def parse_va_ranges(values: list[Any] | None, field_name: str) -> list[tuple[int, int]]:
    """Parse ``["0x5e0000-0x64ffff", ...]`` into inclusive ``(lo, hi)`` pairs.

    Used by ``targets.<name>.external_ranges``: address bands the target's
    binary fills with code from a statically linked library rather than from
    the project's sources (the D3DX8/T&L band in a client build).  A band is a
    fact about the *link*, so it belongs in configuration next to
    ``external_libs`` — not hardcoded per tool.  A malformed band raises
    :class:`ConfigError`: dropping it would silently re-include library bytes
    in the project's work accounting.
    """
    if not isinstance(values, list):
        if values is not None:
            raise ConfigError(
                f"rebrew-project.toml {field_name} must be a list of '0xLO-0xHI' ranges, "
                f"got {type(values).__name__}"
            )
        return []

    parsed: list[tuple[int, int]] = []
    for v in values:
        if not isinstance(v, str) or "-" not in v:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: invalid range {v!r}; expected '0xLO-0xHI'"
            )
        lo_s, _, hi_s = v.partition("-")
        try:
            lo, hi = parse_int_literal(lo_s.strip()), parse_int_literal(hi_s.strip())
        except ValueError:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: invalid range {v!r}; expected '0xLO-0xHI'"
            ) from None
        if hi < lo:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: invalid range {v!r}: end before start"
            )
        parsed.append((lo, hi))
    return parsed


def parse_accepted_operands(values: Any, field_name: str) -> list[dict[str, str]]:
    """Parse reviewed operand findings: tables of ``symbol``, ``variable`` and ``reason``.

    Each names one finding of ``build check-data-placement --operands``. A
    missing reason, an unknown key or a second entry for the same finding
    raises :class:`ConfigError`.
    """
    keys = {"symbol", "variable", "reason"}
    if not isinstance(values, list):
        raise ConfigError(
            f"rebrew-project.toml {field_name} must be an array of tables, "
            f"got {type(values).__name__}"
        )
    parsed: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for value in values:
        if (
            not isinstance(value, Mapping)
            or set(value) != keys
            or not all(isinstance(item, str) and item.strip() for item in value.values())
        ):
            raise ConfigError(
                f"rebrew-project.toml {field_name}: expected non-empty strings "
                f"symbol, variable and reason, got {value!r}"
            )
        entry = {key: str(value[key]) for key in ("symbol", "variable", "reason")}
        finding = (entry["symbol"], entry["variable"])
        if finding in seen:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: duplicate entry for "
                f"{entry['symbol']} and {entry['variable']}"
            )
        seen.add(finding)
        parsed.append(entry)
    return parsed


def parse_int_list(values: list[Any] | None, field_name: str) -> list[int]:
    """Parse a list of integers from a toml array, allowing hex strings.

    A malformed entry raises :class:`ConfigError`: these lists carry VAs
    (``iat_thunks``, ``r2_bogus_vas``), and dropping a typo'd VA silently
    removes the thunk/bogus-size exclusion it named.
    """
    if not isinstance(values, list):
        if values is not None:
            raise ConfigError(
                f"rebrew-project.toml {field_name} must be a list of integers, "
                f"got {type(values).__name__}"
            )
        return []

    parsed: list[int] = []
    for v in values:
        if isinstance(v, bool):
            # bool is an int subclass; True must not become reloc offset 1.
            raise ConfigError(f"rebrew-project.toml {field_name}: unexpected boolean {v!r}")
        if isinstance(v, int):
            parsed.append(v)
        elif isinstance(v, float):
            # Past 2**53 a float cannot name every integer: float(2**60 + 1)
            # is 2**60, so accepting it silently rewrites the VA/thunk this
            # list names (same bound as try_parse_int / llm_budget_value).
            if math.isfinite(v) and v.is_integer() and abs(v) <= 2**53:
                parsed.append(int(v))
            else:
                raise ConfigError(
                    f"rebrew-project.toml {field_name}: unexpected float {v!r} (write an integer)"
                )
        elif isinstance(v, str):
            try:
                parsed.append(parse_int_literal(v))
            except ValueError:
                raise ConfigError(
                    f"rebrew-project.toml {field_name}: invalid integer {v!r}"
                ) from None
        else:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: unexpected {type(v).__name__} {v!r}"
            )
    return parsed


#: A ``[targets.<name>].defines`` entry is emitted as ``/D{entry}`` or
#: ``-D{entry}``. ``NAME`` and ``NAME=value`` (no whitespace, e.g.
#: ``CLIENT=1``) are macros; a token with spaces is not, so ``#ifdef`` branches
#: would compile the wrong side and the diff would look like a source bug.
DEFINE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:=[^\s]*)?$")


def parse_defines(values: Any, field_name: str) -> list[str]:
    """Parse compile-time defines from a TOML array.

    An unset setting returns an empty list. Trim string entries and drop
    blank entries. A non-array setting, a non-string entry (``str(None)``
    would become ``-DNone``), or a nonempty string that is not ``NAME`` or
    ``NAME=value`` with no whitespace raises ``ConfigError``. For example,
    ``defines = ["CLIENT=1"]`` is valid.
    """
    if not isinstance(values, list):
        if values is not None:
            raise ConfigError(
                f"rebrew-project.toml {field_name} must be a list of defines, "
                f"got {type(values).__name__}"
            )
        return []
    out: list[str] = []
    for v in values:
        if not isinstance(v, str):
            raise ConfigError(f"rebrew-project.toml {field_name}: non-string define {v!r}")
        name = v.strip()
        if not name:
            continue
        if DEFINE_NAME_RE.fullmatch(name) is None:
            raise ConfigError(
                f"rebrew-project.toml {field_name}: {v!r} is not a C define name "
                "(NAME, or NAME=value with no whitespace)"
            )
        out.append(name)
    return out


def parse_hex_dict(mapping: dict[str, Any] | None) -> dict[int, str]:
    """Parse a dict where keys are hex strings and values are strings.

    A malformed key or non-string value raises :class:`ConfigError`. An
    export name in ``dll_exports`` must be a string: in ``0x1000 = 42``,
    coercing ``42`` with ``str()`` would produce a name that silently matches
    nothing, and dropping the row loses the export entirely.
    """
    if not isinstance(mapping, dict):
        if mapping is not None:
            raise ConfigError(
                f"rebrew-project.toml dll_exports must be a table, got {type(mapping).__name__}"
            )
        return {}

    result: dict[int, str] = {}
    for k, v in mapping.items():
        try:
            addr = parse_int_literal(str(k))
        except ValueError:
            raise ConfigError(f"rebrew-project.toml dll_exports: invalid hex key {k!r}") from None
        if not isinstance(v, str):
            raise ConfigError(
                f"rebrew-project.toml dll_exports[{hex(addr)}]: expected string value, "
                f"got {type(v).__name__}"
            )
        result[addr] = v
    return result


def parse_str_list(values: list[Any] | None, field_name: str) -> list[str]:
    """Read a list of strings, refusing the load on a malformed entry.

    These lists name exclusions (``library_modules``, ``ignored_symbols``):
    dropping a mistyped entry would silently count excluded bytes as project
    work, like the VA lists beside this parser.
    """
    if values is None:
        return []
    if not isinstance(values, list):
        raise ConfigError(
            f"rebrew-project.toml {field_name} must be a list of strings, "
            f"got {type(values).__name__}"
        )
    result: list[str] = []
    for v in values:
        if isinstance(v, str):
            result.append(v)
        else:
            raise ConfigError(f"rebrew-project.toml {field_name}: expected string, got {v!r}")
    return result


def safe_int(value: Any, default: int, field_name: str = "integer") -> int:
    """Convert *value* to int, raising on a present-but-malformed value.

    ``None`` (not set) returns *default* silently, so absent optional keys
    never warn on an otherwise valid config. Non-integral floats (``3.9``)
    are rejected rather than truncated: bare ``int(3.9)`` would silently
    store ``3`` for timeouts/jobs/limits, and falling back to *default*
    would run with a budget nobody wrote.
    """
    if value is None:
        return default
    parsed = try_parse_int(value)
    if parsed is None:
        raise ConfigError(f"Expected integer for {field_name}, got {value!r}")
    return parsed


def _bounded_int(
    value: Any,
    default: int,
    field_name: str,
    *,
    minimum: int,
    kind: str,
    maximum: int | None = None,
) -> int:
    parsed = safe_int(value, default, field_name)
    if parsed < minimum:
        raise ConfigError(f"Expected {kind} integer for {field_name}, got {value!r}")
    if maximum is not None and parsed > maximum:
        config_warn(
            f"Expected at most {maximum} for {field_name}, got {value!r}; clamping to {maximum}"
        )
        return maximum
    return parsed


def positive_int(value: Any, default: int, field_name: str, *, maximum: int | None = None) -> int:
    """Parse a positive integer config value, falling back to *default*.

    *maximum* clamps with a warning, matching :func:`non_negative_int`: an
    unbounded int feeds ``float()`` conversions and thread-pool sizes whose
    overflow raises instead of degrading.
    """
    return _bounded_int(value, default, field_name, minimum=1, kind="positive", maximum=maximum)


def non_negative_int(
    value: Any, default: int, field_name: str, *, maximum: int | None = None
) -> int:
    """Parse a non-negative integer, falling back to *default*; cap at *maximum* when set.

    The ceiling matters for a wall-clock budget, not a threshold the consumer
    merely compares: ``rebrew.compiler.compile`` turns ``recompile_retries``
    into ``retries + 1`` attempts that each wait ``retry_backoff_delay``, so
    the count multiplies directly into minutes a build spends retrying one
    transient error. Clamping with a warning, like :func:`llm_max_requests`,
    shows the operator the value they wrote and what it resolved to rather
    than watching a compile appear to hang.
    """
    return _bounded_int(value, default, field_name, minimum=0, kind="non-negative", maximum=maximum)


#: Link fields are unsigned 32-bit PE optional-header values;
#: ``patch_pe_headers`` masks with ``& 0xFFFFFFFF``, so a bool, negative, or
#: oversized number would write a different header than configured.
_PE_U32_MAX = 0xFFFFFFFF


def parse_optional_int(value: Any, field_name: str) -> int | None:
    """Parse an optional PE unsigned-32 link field.

    ``None`` means unset. Decimal and ``0x`` strings are accepted, and an
    integral float (``1048576.0``) matches :func:`safe_int` /
    :func:`parse_int_list`. A bool is not an integer here (``True`` would
    become stack reserve 1). A non-integral float (``3.5``) is refused
    rather than truncated. Values outside ``0 .. 0xFFFFFFFF`` raise
    :class:`ConfigError` instead of being truncated when the header is
    patched. Unparseable values raise the same way.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise ConfigError(f"Expected integer for {field_name}, got {value!r}")
    if isinstance(value, str):
        try:
            parsed = parse_int_literal(value)
        except ValueError:
            raise ConfigError(f"Invalid integer {value!r} for {field_name}") from None
    else:
        # Integral floats (1048576.0) match safe_int/parse_int_list; a
        # non-integral float (3.5) or wrong type is refused rather than
        # truncated (int(3.5) -> 3) or treated as unset PE headers.
        parsed = try_parse_int(value)
        if parsed is None:
            raise ConfigError(f"Expected integer for {field_name}, got {value!r}")
    if parsed < 0 or parsed > _PE_U32_MAX:
        raise ConfigError(
            f"rebrew-project.toml {field_name} = {value!r} is outside "
            f"0..0x{_PE_U32_MAX:X} (PE optional-header fields are unsigned 32-bit; "
            "a wider value would be truncated when the header is patched)"
        )
    return parsed


def parse_str_dict(value: Any, field_name: str) -> dict[str, str]:
    """Parse a string-to-string mapping from config, refusing a malformed entry.

    Values name link inputs and source directories (``external_libs``,
    ``crt_sources``): skipping a mistyped row would silently leave those
    bytes in the project's work accounting, like :func:`parse_hex_dict`.
    """
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(
            f"rebrew-project.toml {field_name} must be a table of strings, "
            f"got {type(value).__name__}"
        )
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ConfigError(
                f"rebrew-project.toml {field_name}: expected string entry, got {key!r} = {item!r}"
            )
        result[key] = item
    return result


def parse_source_ext(value: Any) -> str:
    """Parse and normalize the configured source extension(s).

    Accepts a single extension (``".c"``) or a comma-separated list
    (``".c,.cpp"``) so projects with mixed C/C++ sources can declare both.
    """
    if value is None:
        return ".c"
    if not isinstance(value, str):
        raise ConfigError(f"Expected string for source_ext, got {type(value).__name__}")
    exts = [part.strip() for part in value.split(",") if part.strip()]
    if not exts or all(ext == "." for ext in exts):
        raise ConfigError("Expected non-empty source_ext")
    normalized: list[str] = []
    for ext in exts:
        if ext == ".":
            raise ConfigError("source_ext has an empty extension '.'")
        if "/" in ext or "\\" in ext:
            raise ConfigError(f"source_ext must be a file extension, got {value!r}")
        if not ext.startswith("."):
            config_warn(f"source_ext {ext!r} is missing a leading dot; using .{ext}")
            ext = f".{ext}"
        normalized.append(ext)
    return ",".join(normalized) if normalized else ".c"


def as_table(value: Any, field_name: str) -> dict[str, Any]:
    """Return a TOML table as a dict or raise a clear config error."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"rebrew-project.toml [{field_name}] must be a TOML table")
    return value


#: ``rebrew-project.toml`` sections every :func:`load_config` reads as tables.
PROJECT_TABLE_SECTIONS = ("project", "targets", "compiler", "link", "llm", "cache", "metadata")


def check_project_document(raw: Mapping[str, Any]) -> None:
    """Raise :class:`ConfigError` unless *raw* has the shape every reader assumes.

    [project], [targets], [compiler], [link], [llm], [cache] and [metadata]
    must be tables when present, and every ``[targets.X]`` must be a table.
    ``load_config``, the ``cfg`` editor, ``build driver``, ``calibrate-bss``
    and ``init --refresh-agents`` all read the parsed document through these
    sections.
    """
    for name in PROJECT_TABLE_SECTIONS:
        as_table(raw.get(name), name)
    for name, target in as_table(raw.get("targets"), "targets").items():
        if not isinstance(target, dict):
            raise ConfigError(f"rebrew-project.toml [targets.{name}] must be a TOML table")


def read_project_toml(path: Path) -> dict[str, Any]:
    """The ``rebrew-project.toml`` at *path*, parsed and :func:`check_project_document`-checked.

    Raises :class:`ConfigError` when it does not parse or has the wrong shape,
    and ``OSError`` when it cannot be read.
    """
    try:
        raw = load_tomllib(path)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    check_project_document(raw)
    return raw


def load_project_toml(path: Path) -> Any:
    """Load *path* as a tomlkit document, preserving formatting.

    The project file read-modify-write helper: parse, check with
    :func:`check_project_document`, raise :class:`ConfigError` on a bad
    shape.  Callers hold :func:`project_toml_lock` across load+save.
    """

    try:
        # newline="": universal-newline reads collapse CRLF to LF, and the
        # round-trip write in save_project_toml would restyle the whole file.
        doc = tomlkit.parse(read_toml_text(path))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Failed to parse {path}: {exc}") from exc
    check_project_document(doc)
    return doc


def save_project_toml(doc: Any, path: Path) -> None:
    """Write tomlkit *doc* back to *path*, preserving formatting."""

    from rebrew.utils import atomic_write_text

    atomic_write_text(path, tomlkit.dumps(doc), encoding="utf-8")


def project_default_target(raw: Mapping[str, Any]) -> str | None:
    """``[project].default_target`` of a checked document, or ``None`` when unset.

    Raises :class:`ConfigError` when it is set to anything but a non-empty string.
    """
    target = as_table(raw.get("project"), "project").get("default_target")
    if target is None:
        return None
    if not isinstance(target, str):
        raise ConfigError(
            f"rebrew-project.toml [project].default_target must be a string, "
            f"got {type(target).__name__}"
        )
    if not target.strip():
        first = next(iter(as_table(raw.get("targets"), "targets")), None)
        hint = "" if first is None else f'. Add: default_target = "{first}"'
        raise ConfigError(f"rebrew-project.toml [project].default_target must not be empty{hint}")
    return str(target)


def as_str(value: Any, default: str, field_name: str) -> str:
    """Return a string config value, raising on a present non-string.

    Distinguishes "not set" (``None`` → *default* silently) from "set to a
    non-string" (raise). Empty string is preserved when present so
    callers can treat "" as intentionally empty.
    """
    if value is None:
        return default
    if isinstance(value, str):
        return value
    raise ConfigError(f"Expected string for {field_name}, got {type(value).__name__}")


#: Longest derived file name a target spells: ``coverage-<target>.toml.lock``
#: in ``.rebrew/`` — the longest ``<target>``-bearing name the writers build.
_TARGET_FILENAME_OVERHEAD = len("coverage-.toml.lock")
#: Windows and POSIX ``NAME_MAX`` (255 bytes) minus that overhead, in bytes.
_MAX_TARGET_BYTES = 255 - _TARGET_FILENAME_OVERHEAD


def validate_target_name(name: str, label: str = "target name") -> str:
    """Validate a target name as one path component and normalize it to NFC.

    Reject empty names, leading or trailing whitespace, "." and "..", path
    separators, control characters, and invisible format characters
    (zero-width space/joiners, bidi overrides and marks, word joiner, BOM,
    soft hyphen, tag characters): a target is an identity that becomes a
    directory and a ``coverage-<target>.toml`` file, so ``a\\u200bb`` beside
    ``ab`` would be two targets that render as one, and a leading BOM names a
    directory no lookup spells the same way.  A lone surrogate is rejected
    too: it cannot encode as UTF-8 for the derived file name.  Also reject
    Win32-invalid names the host cannot judge: a target becomes ``src/<target>/``, ``bin/<target>/``
    and ``coverage-<target>.toml``, so ``< > " | ? * :``, a trailing dot
    (stripped by Win32), a DOS device stem (``CON``, ``nul.best.c``) or a name
    whose longest derived file name exceeds ``NAME_MAX`` would load on Linux
    and then fail — or silently address a device or an NTFS alternate data
    stream — on the claimed Windows/macOS hosts.  The rules apply on every
    host so one project file means the same thing everywhere.
    """
    if not name or not name.strip():
        raise ConfigError(f"{label} must not be empty")
    # ASCII target names are already NFC (the common load_config path).
    if not name.isascii():
        name = unicodedata.normalize("NFC", name)
    if name != name.strip() or name in (".", ".."):
        raise ConfigError(f"{label} {name!r} is not a plain file name")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ConfigError(f"{label} {name!r} must not contain a path separator")
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in name):
        raise ConfigError(f"{label} {name!r} must not contain control characters")
    if strip_bidi_format(name) != name:
        raise ConfigError(f"{label} {name!r} must not contain invisible format characters")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in name):
        raise ConfigError(f"{label} {name!r} must not contain lone surrogates")
    if name.endswith("."):
        raise ConfigError(f"{label} {name!r} must not end with a dot")
    if any(ch in name for ch in '<>"|?*:'):
        raise ConfigError(f"{label} {name!r} contains a character Windows forbids in file names")
    if name.partition(".")[0].upper() in RESERVED_WINDOWS_STEMS:
        raise ConfigError(f"{label} {name!r} is a reserved Windows device name")
    if len(name.encode("utf-8")) > _MAX_TARGET_BYTES:
        raise ConfigError(
            f"{label} {name!r} is too long: coverage-<target>.toml.lock would "
            f"exceed the 255-byte file name limit"
        )
    return name


def normalized_targets(targets: Mapping[str, Any]) -> dict[str, Any]:
    """``targets`` re-keyed to NFC, or a :class:`ConfigError` on a collision.

    A target name is an identity: ``--target`` on the command line, the module
    derived from it, ``coverage-<target>.toml`` and the ``[targets.X]``
    table all have to agree on one spelling.  The module side already
    normalizes (:func:`target_module_value`), so an NFD key in the TOML would
    produce an NFC module that no ``--target`` spelling reaches, and every
    function under it would drop out of verify/todo.  Normalizing the keys
    instead makes both sides agree.  Two keys that differ only in normalization
    are two names for one target: that is a real ambiguity, not a spelling to
    pick a winner for, so it fails loud.  Keys that differ only in case fail
    loud too: ``coverage-<target>.toml`` and the default ``src/<target>/``
    collide on the case-insensitive filesystems Windows and macOS use by
    default, so ``Server`` and ``server`` are two names for one file there
    even though a case-sensitive Linux filesystem keeps them apart.
    """
    out: dict[str, Any] = {}
    seen: dict[str, str] = {}
    folded: dict[str, str] = {}
    for name, data in targets.items():
        if not isinstance(name, str):
            continue
        key = name if name.isascii() else unicodedata.normalize("NFC", name)
        if key in out:
            raise ConfigError(
                f"rebrew-project.toml [targets] has two keys that are the same name "
                f"under Unicode normalization: {seen[key]!r} and {name!r}"
            )
        fold = key.casefold()
        if fold in folded:
            raise ConfigError(
                f"rebrew-project.toml [targets] has two keys that are the same name "
                f"ignoring case: {folded[fold]!r} and {name!r} (they collide on "
                f"case-insensitive filesystems)"
            )
        folded[fold] = name
        out[key] = data
        seen[key] = name
    return out


def as_bool(value: Any, field_name: str) -> bool:
    """Return a bool config value, raising on a non-boolean.

    TOML booleans are real ``bool``s.  Reject stringy ``"false"``/``"0"`` —
    ``bool("false")`` is ``True`` in Python, which would silently enable an
    assembly-output flag like ``recompile_emit_assembly``.  A stringy value
    that was meant to enable a flag (``"true"``) must fail at load instead
    of warning and running with the flag off, matching ``parse_env_bool``.
    """
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    raise ConfigError(
        f"Expected boolean for {field_name}, got {value!r}; write a TOML boolean (true/false)"
    )


def resolve_path(root: Path, rel: str | Path | None) -> Path | None:
    """Resolve a path relative to project root.  Returns *None* if *rel* is ``None``."""
    if rel is None:
        return None
    if not isinstance(rel, (str, Path)):
        config_warn(f"Expected path string, got {type(rel).__name__}; ignoring")
        return None
    p = config_path(rel)
    if p.is_absolute():
        return p
    return root / p


def required_path(root: Path, value: Any, default: str, field_name: str) -> Path:
    """Resolve a configured path, rejecting explicit empty or invalid values."""
    if value is None:
        value = default
    if isinstance(value, str) and not value.strip():
        raise ConfigError(f"rebrew-project.toml {field_name} must not be empty")
    resolved = resolve_path(root, value)
    if resolved is None:
        raise ConfigError(f"rebrew-project.toml {field_name} must be a path string")
    return resolved


def install_tool_alt(path: Path, root: Path) -> Path | None:
    """The rebrew-install copy of a missing project-relative tools/ path."""
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    from rebrew.utils import find_install_tool

    return find_install_tool(rel)


def split_compiler_runner(compiler: dict[str, Any]) -> tuple[str, str]:
    """Resolve ``(runner, command)`` without removing the runner from the command.

    Use an explicit ``runner`` when configured. Otherwise detect a leading
    PE loader, warning and splitting on whitespace if shell
    parsing fails. A blank command returns ``("", "")`` for a registered
    image-backed profile and raises ``ConfigError`` otherwise.
    """
    profile = str(compiler.get("profile") or "").strip()
    default_command = "wine CL.EXE"
    if "command" not in compiler and profile:
        from rebrew.compiler.toolchain import TOOLCHAINS

        # The CL.EXE default belongs to MSVC; another family's image or a
        # native overlay with host_path supplies its own compiler binary.
        spec = TOOLCHAINS.get(profile)
        if spec is not None and (
            (spec.image is not None and spec.family != "msvc")
            or (spec.image is None and spec.runtime == "native" and spec.host_path is not None)
        ):
            default_command = ""
    command_raw = as_str(compiler.get("command"), default_command, "compiler.command")
    if not command_raw.strip():
        if profile in BUILTIN_MSVC_PROFILES:
            return "", ""
        # Image-backed profiles and native overlays with host_path need no
        # host command; other native profiles are rejected below.
        # Outside the try: the except clause below must be able to name it.
        from rebrew.registry import RegistryError

        try:
            from rebrew.compiler.toolchain import TOOLCHAINS

            spec = TOOLCHAINS.get(profile)
        except RegistryError:  # a plugin registration conflict is reported at load
            raise
        except Exception as exc:  # toolchain import is best-effort
            logging.getLogger(__name__).debug(
                "toolchain registry unavailable for profile %r: %s", profile, exc, exc_info=True
            )
            spec = None
        if spec is not None and (
            spec.image is not None or (spec.runtime == "native" and spec.host_path is not None)
        ):
            return "", ""
        raise ConfigError("rebrew-project.toml compiler.command must not be empty")
    if "runner" in compiler:
        runner = as_str(compiler.get("runner"), "", "compiler.runner").strip()
        if runner:
            from rebrew.config.env import pe_runner_name

            # Path runners (``tools/wibo``, an absolute loader path) are
            # legitimate for native profiles; a bare typo (``wien``) names
            # no loader and would otherwise fail only when the compile
            # subprocess launches, long after the config load that could
            # name the bad key. ``REBREW_RUNNER`` already fails fast on the
            # same class of typo; this is its TOML counterpart.
            if not pe_runner_name(runner) and "/" not in runner and "\\" not in runner:
                raise ConfigError(
                    "rebrew-project.toml [compiler] runner = "
                    f"{runner!r} is not a PE runner (wine, wibo, or zine); "
                    "set a path to use another loader"
                )
        return runner, command_raw

    from rebrew.utils import safe_shlex_split

    parts = safe_shlex_split(command_raw)
    try:
        shlex.split(command_raw)
    except ValueError as exc:
        if "\\" not in command_raw:
            # Unbalanced quote: the naive split below puts the whole string in the
            # command, so the compile fails on argv rather than here.
            config_warn(f"compiler.command is not shell-parseable ({exc}); splitting on whitespace")

    from rebrew.config.env import pe_runner_name

    if parts and pe_runner_name(parts[0]):
        runner = parts[0]
        return runner, command_raw

    return "", command_raw


def merge_cflags_presets(
    global_compiler: Mapping[str, Any],
    target_compiler: Mapping[str, Any],
    *,
    target_name: str = "",
) -> dict[str, str]:
    """Merge global and target CFLAGS presets, with target values winning per module.

    ``rebrew cfg module set-cflags MODULE FLAGS`` writes
    ``[compiler.cflags_presets]``. With ``--target X`` it writes
    ``[targets.X.compiler.cflags_presets]``.
    """
    where = f"targets.{target_name}" if target_name else "targets.<target>"
    tables = [
        (global_compiler.get("cflags_presets"), "compiler.cflags_presets"),
        (target_compiler.get("cflags_presets"), f"{where}.compiler.cflags_presets"),
    ]
    merged: dict[str, str] = {}
    for value, label in tables:
        presets = as_table(value, label)
        for key, val in presets.items():
            if not isinstance(val, str):
                raise ConfigError(f"rebrew-project.toml {label}.{key} must be a string")
            merged[preset_module_key(str(key))] = val
    return merged
