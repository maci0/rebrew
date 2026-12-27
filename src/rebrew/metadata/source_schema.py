"""Strict schemas for addressless definitions and support files in the function store."""

import re
from dataclasses import dataclass
lazy import unicodedata
lazy from pathlib import PurePosixPath
lazy from typing import Any

lazy from rebrew.utils import is_safe_c_ident, preset_module_key, within_char_limit

_WIN_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{n}" for n in range(1, 10)),
        *(f"LPT{n}" for n in range(1, 10)),
    }
)


_WIN_INVALID_RE = re.compile(
    r'[<>:"|?*]|(?:^|/)(?:(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|[ .]*(?:/|\Z))|(?!\.\.?(?:/|\Z))[^/]*[ .](?:/|\Z))',
    re.IGNORECASE | re.ASCII,
)
_NON_CANONICAL_RE = re.compile(
    r'[\\<>:"|?*]|//|\.\.|^/|^\./|/\./|/\.\Z|/\Z|[ .](?:/|\Z)|(?:^|/)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|/|\Z)',
    re.IGNORECASE | re.ASCII,
)


def validate_identity_file(value: str) -> str:
    """Validate and return a trimmed, relative file identity.

    Source identities resolve from the metadata root and compiled-library
    providers from the project root. Reject absolute paths, drive-qualified
    paths and ``..`` components. An empty identity remains legal and is
    skipped by ``record_function_rows``. Callers must check filesystem
    containment when resolving an identity for use.
    """
    # NFC at ingestion: a macOS (NFD) filename and its NFC spelling in
    # config/metadata are one file, else they store as two identities and
    # ``row["file"] == identity_file(...)`` lookups miss. Matches the NFC-only
    # stored_file_matches / coverage readset paths.
    raw = value if type(value) is str else str(value)
    text = raw.strip()
    if not text:
        return ""
    if not text.isascii():
        text = unicodedata.normalize("NFC", text)
    normalised = text.replace("\\", "/") if "\\" in text else text
    if normalised.startswith("/") or (len(normalised) > 1 and normalised[1] == ":"):
        raise ValueError(f"file {value!r} must be relative to the project, not absolute")
    # Windows reserves these device names per component (``aux.c``,
    # ``dir/NUL``), strips trailing dots/spaces from each component
    # (``dir /file.c`` resolves as ``dir/file.c``), and rejects
    # ``<>:"|?*`` in names; an identity passing here must resolve to the
    # same file on every claimed host. Mirrors the lint W034 fast-path
    # regex in ``lint.metadata_rules``.
    if _WIN_INVALID_RE.search(normalised) is not None:
        raise ValueError(f"file {value!r} is not a valid Windows file identity")
    # Parse path components only when the spelling could contain a parent segment.
    if ".." in normalised and ".." in PurePosixPath(normalised).parts:
        raise ValueError(f"file {value!r} must not escape the project with '..'")
    # Return the POSIX spelling the checks above used: a Windows ``dir\file.c``
    # otherwise stored as a second identity beside ``identity_file``'s
    # ``dir/file.c`` for the same source (``stored_file_matches`` already
    # compares separator-insensitively; the stored form now matches it).
    return normalised


_HEX_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")


def _is_canonical_identity_file(file: Any) -> bool:
    """True when *file* passes the provenance checks without a path parse.

    The canonical spellings (``validate_identity_file`` returns *file*
    unchanged and ``PurePosixPath(file).as_posix() == file``) are the hot
    case, run per definition on every metadata load; building a
    ``PurePosixPath`` per file dominated that load.  Absolute and escaping
    identities still raise from ``validate_identity_file``, as before.
    """
    if not isinstance(file, str) or not file:
        return False
    # ASCII is already NFC; skip normalize on this per-definition load path
    # (same fast path as ``rebrew.utils.fold_ident``).
    if not file.isascii() and unicodedata.normalize("NFC", file) != file:
        # Stored identities are NFC; an NFD key never equals the
        # identity_file(...) lookup (selection support_modules).
        return False
    # str.strip removes more than an ASCII ``\s`` matches (U+001F, U+00A0).
    if (
        file.strip() == file
        and _NON_CANONICAL_RE.search(file) is None
        and (len(file) <= 1 or file[1] != ":")
    ):
        return True
    # Rare spellings keep the legacy verdicts (and raises) exactly.
    try:
        return (
            validate_identity_file(file) == file
            and PurePosixPath(file).as_posix() == file
            and "\\" not in file
        )
    except ValueError:
        return False


#: Table depth under a file key: ``definitions`` is symbol -> module -> entry,
#: ``files`` is module -> entry.
_SOURCE_TABLE_DEPTHS = (("definitions", 2), ("files", 1))


def _merged_spellings(kept: Any, other: Any, depth: int, file: str) -> Any:
    """*kept* and *other*, one file's tables under two spellings, as one table.

    Refuses a ``(symbol, module)`` or ``module`` the two spellings record
    differently: which record is current is unknown.
    """
    if not isinstance(kept, dict) or not isinstance(other, dict):
        raise ValueError(f"source metadata for {file!r} must be a table")
    merged = dict(kept)
    for key, value in other.items():
        if key not in merged:
            merged[key] = value
        elif depth > 1:
            merged[key] = _merged_spellings(merged[key], value, depth - 1, file)
        elif merged[key] != value:
            raise ValueError(
                f"source metadata records {key!r} for {file!r} differently under two "
                "Unicode spellings of the file; keep one"
            )
    return merged


def _nfc_keyed(table: dict[Any, Any], depth: int) -> dict[Any, Any]:
    """*table* with each file key NFC, merging an NFD key into its NFC spelling.

    6.116 stored a key as the path spelled it, so one file could land as both
    a typed (NFC) and a macOS-listed (NFD) key. Returns *table* itself when
    every key is already NFC (the per-load hot path).
    """
    if all(
        not isinstance(key, str) or key.isascii() or unicodedata.is_normalized("NFC", key)
        for key in table
    ):
        return table
    keyed: dict[Any, Any] = {}
    for key, value in table.items():
        nfc = unicodedata.normalize("NFC", key) if isinstance(key, str) else key
        keyed[nfc] = _merged_spellings(keyed[nfc], value, depth, nfc) if nfc in keyed else value
    return keyed


def nfc_source_section(section: dict[str, Any]) -> None:
    """Re-key ``definitions`` and ``files`` to NFC in place, before a write edits them."""
    for name, depth in _SOURCE_TABLE_DEPTHS:
        table = section.get(name)
        if not isinstance(table, dict):
            continue
        for key in [k for k in table if isinstance(k, str) and not k.isascii()]:
            nfc = unicodedata.normalize("NFC", key)
            if nfc != key:
                value = table.pop(key)
                table[nfc] = (
                    _merged_spellings(table[nfc], value, depth, nfc) if nfc in table else value
                )


@dataclass(frozen=True, slots=True)
class AssemblyProvenance:
    """One reviewed definition, bound to its content and a target module."""

    file: str
    symbol: str
    module: str
    source_hash: str
    evidence: str


@dataclass(frozen=True, slots=True)
class SourceFilePurpose:
    """A target-scoped reason for a support translation unit with no native VA."""

    file: str
    module: str
    purpose: str


def validate_source_document(
    document: Any,
) -> tuple[tuple[AssemblyProvenance, ...], tuple[SourceFilePurpose, ...]]:
    """Validate the reserved source section once, returning both record sets."""
    if (
        not isinstance(document, dict)
        or len(document) != 2
        or "definitions" not in document
        or "files" not in document
    ):
        raise ValueError("source metadata requires definitions and files")
    files = validate_source_files(document["files"])
    definitions = document["definitions"]
    if not isinstance(definitions, dict):
        raise ValueError("source provenance definitions must be a table")
    records: list[AssemblyProvenance] = []
    append = records.append
    hex_match = _HEX_SHA256_RE.match
    safe_c_ident = is_safe_c_ident
    module_key = preset_module_key
    char_limit = within_char_limit
    valid_modules: set[str] = set()
    prov_cls = AssemblyProvenance
    for file, symbols in _nfc_keyed(definitions, 2).items():
        if not _is_canonical_identity_file(file):
            raise ValueError(f"invalid source provenance file {file!r}")
        if not isinstance(symbols, dict):
            raise ValueError(f"source provenance for {file!r} must be a table")
        for symbol, modules in symbols.items():
            if (
                not isinstance(symbol, str)
                # A C symbol, not a Python identifier: isidentifier() accepts
                # café/名前, which no C definition can carry.
                or not safe_c_ident(symbol)
                or not isinstance(modules, dict)
            ):
                raise ValueError(f"invalid source definition {file!r}: {symbol!r}")
            for module, entry in modules.items():
                if module not in valid_modules:
                    if not isinstance(module, str) or not module or module_key(module) != module:
                        raise ValueError(f"invalid source provenance module {module!r}")
                    valid_modules.add(module)
                if not isinstance(entry, dict):
                    raise ValueError(f"invalid source provenance module {module!r}")
                if len(entry) != 2 or "source_hash" not in entry or "evidence" not in entry:
                    raise ValueError(f"invalid source provenance fields for {symbol!r}")
                digest, evidence = entry["source_hash"], entry["evidence"]
                if not isinstance(digest, str) or len(digest) != 64 or hex_match(digest) is None:
                    raise ValueError(f"invalid source hash for {symbol!r}")
                if (
                    not isinstance(evidence, str)
                    or not evidence.strip()
                    or not char_limit(evidence, 2000)
                ):
                    raise ValueError(
                        f"original-assembly evidence for {symbol!r} must contain 1 to 2,000 characters"
                    )
                append(prov_cls(file, symbol, module, digest, evidence))
    return tuple(records), files


def validate_source_metadata(document: Any) -> tuple[AssemblyProvenance, ...]:
    """Validate the reserved source section and return its definition receipts."""
    return validate_source_document(document)[0]


def validate_source_files(files: Any) -> tuple[SourceFilePurpose, ...]:
    """Validate target-scoped support purposes without assigning addresses."""
    if not isinstance(files, dict):
        raise ValueError("source metadata files must be a table")
    records: list[SourceFilePurpose] = []
    append = records.append
    module_key = preset_module_key
    valid_modules: set[str] = set()
    purpose_cls = SourceFilePurpose
    for file, modules in _nfc_keyed(files, 1).items():
        if not _is_canonical_identity_file(file):
            raise ValueError(f"invalid source metadata file {file!r}")
        if not isinstance(modules, dict):
            raise ValueError(f"source file targets for {file!r} must be a table")
        for module, entry in modules.items():
            if module not in valid_modules:
                if not isinstance(module, str) or not module or module_key(module) != module:
                    raise ValueError(f"invalid source file target {module!r}")
                valid_modules.add(module)
            if not isinstance(entry, dict):
                raise ValueError(f"invalid source file target {module!r}")
            if (
                len(entry) != 1
                or "purpose" not in entry
                or not isinstance(entry["purpose"], str)
                or not entry["purpose"].strip()
            ):
                raise ValueError(f"source support file {file!r} requires a non-empty purpose")
            append(purpose_cls(file, module, entry["purpose"]))
    return tuple(records)
