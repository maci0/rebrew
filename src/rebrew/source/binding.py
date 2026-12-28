"""Preview reviewed retirement/replacement of a native function's source claim."""

from __future__ import annotations

import logging
from typing import TypedDict
lazy import hashlib
lazy import json
lazy import re
lazy import threading
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    EXPECTED_DIGEST_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
)
lazy from rebrew.c_syntax.parser import (
    find_c_function_definitions,
    find_function_name_in_node,
    function_signatures,
    mask_msvc_syntax,
    mask_va_arg_types,
    parse_c_source,
    prototype_type_key,
)
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.metadata.binding_history import change_source_binding, validate_binding_history
lazy from rebrew.metadata.bindings import derive_c_symbol
lazy from rebrew.metadata.functions import get_entry, identity_file, load_metadata
lazy from rebrew.metadata.source_provenance import function_definition_hashes
lazy from rebrew.source.c_rename import ORDINARY_ROLES, ParsedSource, definitions, occurrences
lazy from rebrew.source.discovery import fold_suffix, is_folded_suffix, iter_sources
lazy from rebrew.source.rename_ops import RenameError
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import (
    agree,
    counted,
    detect_source_encoding,
    file_bytes_equal,
    numpy_module,
    preset_module_key,
    read_json_text,
    read_source_text,
    resolved_path,
    shell_quote,
    split_source_lines,
    try_parse_int,
    untrusted_ident,
)

app = typer.Typer(
    help="Review and change source bindings while retaining native inventory and evidence.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source binding retire 0x401000 --reason proof --dry-run\n\n"
        "  rebrew source binding rebind 0x401000 src/f.c --reason proof\n\n"
        "Preview first; --expected-digest rejects changed review inputs."
    ),
)


def _storage_macro_definition(source: str, name: str) -> bool:
    """Validate a definition whose storage macro confuses the C grammar."""
    tree, raw = parse_c_source(mask_va_arg_types(mask_msvc_syntax(source)))
    pending = [tree.root_node]
    definitions = []
    macros: dict[bytes, set[bytes]] = {}
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type == "preproc_def":
            macro = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if macro is not None:
                macros.setdefault(raw[macro.start_byte : macro.end_byte], set()).add(
                    raw[value.start_byte : value.end_byte].strip() if value else b""
                )
        elif node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            if declarator and find_function_name_in_node(declarator, raw) == name:
                definitions.append(node)
    if len(definitions) != 1:
        return False
    node = definitions[0]
    first = node.named_children[0]
    macro = raw[first.start_byte : first.end_byte]
    if first.type != "type_identifier" or macros.get(macro) != {b"static"}:
        return False
    # Reparse the complete raw extent with only the storage alias blanked.
    body = bytearray(raw[node.start_byte : node.end_byte])
    body[first.start_byte - node.start_byte : first.end_byte - node.start_byte] = b" " * len(macro)
    parsed, _ = parse_c_source(bytes(body))
    children = parsed.root_node.named_children
    return (
        len(children) == 1
        and children[0].type == "function_definition"
        and not children[0].has_error
    )


def has_unique_source_definition(source: str, name: str) -> bool:
    """Recognize one complete C definition, including simple storage aliases."""
    return name in function_definition_hashes(source) or _storage_macro_definition(source, name)


def supported_decorated_signature(prototype: str) -> bool:
    """Reject calling-convention sizes that need unknown typedef or struct layouts."""
    tree, _ = parse_c_source(mask_msvc_syntax(prototype + " {}"))
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "function_declarator":
            parameters = node.child_by_field_name("parameters")
            if parameters is None:
                return False
            for parameter in parameters.named_children:
                if parameter.type != "parameter_declaration":
                    return False
                typ = parameter.child_by_field_name("type")
                declarator = parameter.child_by_field_name("declarator")
                if typ is None:
                    return False
                if typ.type in {"primitive_type", "sized_type_specifier"}:
                    continue
                if declarator is None or declarator.type not in {
                    "pointer_declarator",
                    "array_declarator",
                }:
                    return False
            return True
        pending.extend(reversed(node.named_children))
    return False


#: A generated function name: its hex suffix is the VA it was generated for.
_GENERATED_NAME = re.compile(r"(?:fcn|sub|FUN)_([0-9A-Fa-f]{6,16})")


#: Verified ``call rel32`` targets per binary revision, keyed on stat
#: identity (ino, size, mtime_ns, ctime_ns). One scan per revision serves
#: every generated-name check; a bare per-VA probe reloaded the image and
#: re-disassembled every code section per call. Bounded by entry count;
#: a miss only rescans.
_CALL_TARGETS_CACHE_MAX = 4
_call_targets_cache: dict[tuple[int, int, int, int], tuple[frozenset[int], int]] = {}
#: Guards ``_call_targets_cache``: pool workers (coverage/verify) call
#: ``_is_call_target`` concurrently, and the unlocked check-then-store plus
#: eviction loop raced (two threads could evict the same key, KeyError,
#: or grow past the bound). Held only for dict ops, never across the scan.
_call_targets_cache_lock = threading.Lock()


def _call_target_set(binary: Path) -> tuple[frozenset[int], int] | None:
    """Verified ``call rel32`` targets in *binary* plus its address mask.

    Returns None for a non-x86 or unreadable image. A path that cannot be
    stat-ed (tests stub the loader) scans uncached so a stubbed image is
    never pinned to a stale identity.
    """
    try:
        stat = binary.stat()
    except OSError:
        return _scan_call_targets(binary)
    identity = (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
    with _call_targets_cache_lock:
        cached = _call_targets_cache.get(identity)
    if cached is not None:
        return cached
    scanned = _scan_call_targets(binary)
    if scanned is None:
        return None
    try:
        after = binary.stat()
    except OSError:
        return scanned
    if (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != identity:
        return scanned
    with _call_targets_cache_lock:
        # Re-check under the lock: a peer may have published this identity
        # while we scanned; last write wins with the same value.
        _call_targets_cache[identity] = scanned
        while len(_call_targets_cache) > _CALL_TARGETS_CACHE_MAX:
            _call_targets_cache.pop(next(iter(_call_targets_cache)), None)
    return scanned


def _scan_call_targets(binary: Path) -> tuple[frozenset[int], int] | None:
    """Scan *binary* once for its boundary-verified ``call rel32`` targets."""
    import capstone

    from rebrew.binary.analysis import capstone_handle
    from rebrew.formats.binary_loader import (
        X86_MAX_INSN_BYTES,
        capstone_config_for,
        load_binary,
        parse_branch_immediate,
    )

    try:
        info = load_binary(binary)
    except OSError, ValueError:
        # WARNING, not DEBUG (dropped by default): an unreadable binary must
        # not read as "no call targets", or a generated-name refusal is
        # silently skipped. The False answer stands (fail closed below).
        logging.getLogger(__name__).warning(
            "call-target scan failed for %s; treating as no call targets",
            binary,
            exc_info=True,
        )
        return None
    arch_str = str(info.arch)
    if not arch_str.startswith("x86"):
        return None
    cs_arch, cs_mode = capstone_config_for(info)
    is_16 = cs_mode == capstone.CS_MODE_16
    addr_mask = 0xFFFFFFFFFFFFFFFF if cs_mode == capstone.CS_MODE_64 else 0xFFFFFFFF
    md = capstone_handle(cs_arch, cs_mode, detail=False)
    chunk_size = 65536
    # Prefilter lanes are optional: without numpy the disasm scan alone is the
    # scalar reference. Route through the shared probe so tests can force either.
    np = None if is_16 else numpy_module()
    found: set[int] = set()

    for section in info.sections.values():
        if not section.is_code_section:
            continue
        sec_len = min(section.raw_size, section.size)
        if sec_len < 3:
            continue
        data = info.data[section.file_offset : section.file_offset + sec_len]
        candidates: set[int] | None = None
        if np is not None:
            # Skip hint only: a 64-bit all-ones Python mask overflows
            # ``int64 & mask``, and a VA outside int64 must not abort the scan.
            try:
                if sec_len < 5:
                    continue
                arr = np.frombuffer(data, dtype=np.uint8)
                e8_pos = np.flatnonzero(arr[:-4] == 0xE8)
                if e8_pos.size == 0:
                    continue
                # rel32 targets for every 0xE8; mask in uint64 so x86-64 works.
                rel_bytes = np.lib.stride_tricks.sliding_window_view(arr, 4)[e8_pos + 1]
                rels = rel_bytes.copy().view("<i4").ravel().astype(np.int64)
                targets = (section.va + e8_pos.astype(np.int64) + 5 + rels).astype(
                    np.uint64
                ) & np.uint64(addr_mask)
                candidates = {int(t) for t in np.unique(targets).tolist()}
                if not candidates:
                    continue
            except OverflowError, ValueError, TypeError:
                candidates = None
        # Verify at true instruction boundaries via chunked disasm_lite (bounded RAM).
        # An undecodable byte ends the section's scan, as one md.disasm pass
        # would: past it no instruction boundary is known (a false-negative limit).
        mv = memoryview(data)
        pos = 0
        while pos < sec_len:
            end = min(pos + chunk_size, sec_len)
            is_final = end >= sec_len
            next_pos = pos
            carried = False
            for addr, size, mnem, op_str in md.disasm_lite(mv[pos:end], section.va + pos):
                off = int(addr) - section.va
                if not is_final and off + X86_MAX_INSN_BYTES > end:
                    # Re-decode this instruction at the start of the next chunk.
                    carried = True
                    break
                # Capstone prints immediates of 9 or less in decimal (no
                # ``0x``); the NumPy prefilter already matches those VAs as
                # integers, so the verify pass must parse the same forms or
                # a low call target that passed the lane hint is dropped.
                if mnem == "call" and (parsed := parse_branch_immediate(op_str)) is not None:
                    target = parsed & addr_mask
                    if candidates is None or target in candidates:
                        found.add(target)
                next_pos = off + int(size)
            if next_pos <= pos or (next_pos < end and not carried):
                break
            pos = next_pos
    return frozenset(found), addr_mask


def _is_call_target(binary: Path, va: int) -> bool:
    """True when an x86 ``call rel32`` in a code section of *binary* lands on *va*.

    An inventory can miss functions; a direct call proves one starts there.
    Non-x86 or unreadable images answer False.
    """
    scanned = _call_target_set(binary)
    if scanned is None:
        return False
    targets, addr_mask = scanned
    return (va & addr_mask) in targets


def _rename_first_hint(cfg: ProjectConfig, name: str) -> str:
    """The command that clears a name refusal: rename the replacement definition, then rebind."""
    target = f" --target {shell_quote(cfg.target_name)}" if getattr(cfg, "target_name", "") else ""
    return (
        f"rename the replacement definition first: 'rebrew source rename {name} <new name>{target}"
        " --dry-run' (rows of other targets bound to that definition follow the rename), then"
        " repeat the rebind with '--name <new name>'"
    )


def _refuse_generated_name_of_another_function(cfg: ProjectConfig, va: int, name: str) -> None:
    """Refuse *name* when it is the generated name of a different function in this target.

    A twin's source from another binary carries that binary's address in its name
    (GoldTL ``fcn_005c61c0`` for Gold's 0x5ba750), and the same address can be a
    different function here, already called by that name.
    """
    from rebrew.catalog.loaders import cached_function_vas

    match = _GENERATED_NAME.fullmatch(name)
    named = try_parse_int(match.group(1), base=16) if match is not None else None
    if named is None or named == va:
        return
    rows = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    # Membership only: the cached VA set avoids re-parsing the inventory and
    # an O(inventory) scan on every generated-name refusal check.
    known = (
        (target_module(cfg) or "", named) in rows
        or named in cached_function_vas(cfg)
        or _is_call_target(cfg.target_binary, named)
    )
    if known:
        raise ValueError(
            f"{name} is the generated name of another {target_module(cfg)} function at "
            f"0x{named:08x}; {_rename_first_hint(cfg, name)}"
        )


def _anchor_replacement(
    cfg: ProjectConfig, source: Path, text: str, module: str, va: int, name: str, line: int
) -> str:
    """Place the target's address at its selected definition."""
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.anchors import address_comment, parse_address_anchors

    syntax = address_comments_for_file(source, module=module, project_root=cfg.root)
    module_key = preset_module_key(module)
    anchors = [
        anchor
        for anchor in parse_address_anchors(text, syntax=syntax)
        if anchor.kind == "FUNCTION" and preset_module_key(anchor.module) == module_key
    ]
    for anchor in anchors:
        if anchor.definition_line == line and anchor.va != va:
            raise ValueError(f"replacement definition already anchors {module}.0x{anchor.va:x}")
    existing = [anchor for anchor in anchors if anchor.va == va]
    if len(existing) == 1 and existing[0].definition_line == line and existing[0].name == name:
        return text
    # Remove older anchors for this address in this file, keeping line numbers
    # stable until the selected anchor has been placed.
    lines = split_source_lines(text, keepends=True)
    for anchor in existing:
        lines[anchor.line - 1] = ""
    newline = "\r\n" if "\r\n" in text else "\n"
    lines.insert(line - 1, address_comment(module, va, syntax=syntax) + newline)
    result = "".join(lines)
    if not any(
        anchor.module == module and anchor.va == va and anchor.name == name
        for anchor in parse_address_anchors(result, syntax=syntax)
    ):
        raise ValueError("could not anchor the selected replacement definition")
    return result


def _refuse_conflicting_prototype(
    text: str, name: str, key: str, path: Path, cfg: ProjectConfig
) -> None:
    """Refuse when *path* already declares *name* at file scope with other types.

    The name then already means another function in this target (a placeholder
    or a stale twin name); binding a definition to it breaks that caller.
    Types that leave the call layout unchanged are no conflict.
    """
    if name not in text:
        return
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    original = text.encode("utf-8", errors="surrogateescape")
    pending = list(tree.root_node.named_children)
    while pending:
        node = pending.pop()
        if node.type.startswith("preproc_"):
            pending.extend(node.named_children)
        if node.type != "declaration":
            continue
        declarator = node.child_by_field_name("declarator")
        if declarator is None or find_function_name_in_node(declarator, raw) != name:
            continue
        line = original[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")
        clean = bytearray(original[node.start_byte : node.end_byte])
        for child in node.named_children:
            if child.type == "storage_class_specifier":
                start, end = child.start_byte - node.start_byte, child.end_byte - node.start_byte
                clean[start:end] = b" " * (end - start)
        other = prototype_type_key(clean.decode("utf-8", errors="surrogateescape"))
        parameters = []
        parts = [declarator]
        while parts:
            part = parts.pop()
            if part.type == "function_declarator":
                params = part.child_by_field_name("parameters")
                if params is not None:
                    parameters.append(params)
            parts.extend(part.named_children)
        unspecified = len(parameters) == 1 and not parameters[0].named_children
        compatible = other == key
        if unspecified and other is not None:
            compatible = _unprototyped_compatible(key, other)
        elif not compatible and other is not None and getattr(cfg, "arch", "") != "x86_16":
            # Pointers and integers differ in size on 16-bit targets.
            compatible = _call_layout(key) == _call_layout(other)
        if other is not None and not compatible:
            raise ValueError(
                f"{name} is already declared as '{line.strip()}' in "
                f"{identity_file(path, cfg.root)}; {_rename_first_hint(cfg, name)}"
            )


_WORD_TYPES = frozenset(
    ("void", "char", "short", "int", "long", "signed", "unsigned", "const", "volatile")
)


def _call_layout(key: str) -> tuple[str, ...]:
    """What a call through this prototype puts where: convention, return and argument slots.

    Integers of at most a word and pointers share one slot kind, so a caller that
    passes ``int`` or ``short`` for a pointer parameter still calls the definition
    correctly. Every other type (floating, 64-bit, by-value records, typedef names,
    function-pointer returns) keeps its spelling. An unreadable key equals only itself.
    """
    prefix, opening, suffix = key.partition("(")
    if not opening or not suffix.endswith(")") or suffix.startswith("*"):
        return (key,)

    def kind(text: str, pointer: bool) -> str:
        words = text.split()
        plain = all(word in _WORD_TYPES for word in words) and words.count("long") < 2
        return "word" if pointer or plain else text

    conventions = [word for word in prefix.replace("*", " ").split() if word.startswith("__")]
    returned = " ".join(word for word in prefix.split() if not word.startswith("__"))
    slots = [" ".join(conventions), kind(returned, "*" in returned)]
    depth, start = 0, 0
    parameters = suffix[:-1]
    for index, char in enumerate(parameters + ","):
        depth += (char == "(") - (char == ")")
        if char == "," and depth == 0:
            item = parameters[start:index]
            start = index + 1
            if item:
                slots.append(kind(item, "*" in item or "[" in item))
    return tuple(slots)


def _unprototyped_compatible(key: str, other: str) -> bool:
    """Compare return/ABI types and require parameters unchanged by default promotions."""
    prefix, opening, suffix = key.partition("(")
    if not opening or other != prefix + "()":
        return False
    tree, raw = parse_c_source(mask_msvc_syntax(prefix + " f(" + suffix + ";"))
    if tree.root_node.has_error:
        return False
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "variadic_parameter":
            return False
        if node.type == "parameter_declaration":
            declarator = node.child_by_field_name("declarator")
            if declarator is not None:
                continue  # Pointer and array parameters do not undergo scalar promotions.
            typ = node.child_by_field_name("type")
            if typ is None:
                return False
            spelling = (
                raw[typ.start_byte : typ.end_byte].decode("utf-8", errors="surrogateescape").split()
            )
            if typ.type == "type_identifier" or any(
                word in {"float", "char", "short", "_Bool"} for word in spelling
            ):
                return False
        pending.extend(node.named_children)
    return True


def _obsolete_body(
    cfg: ProjectConfig, va: int, current: dict[str, Any], source: Path
) -> Path | None:
    """Remove only a single-body file with no remaining storage or metadata owner."""
    from rebrew.c_syntax.parser import find_extern_variables
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.source_provenance import load_source_files

    if not current.get("file"):
        return None
    # Hoisted: metadata_dir probes ancestors per access (see selection.py).
    metadata_dir = cfg.metadata_dir
    root = cfg.root if current.get("kind") == "LIBRARY" else metadata_dir
    old: Path = (root / current["file"]).absolute()
    resolved = resolved_path(old)
    if resolved == source or old.is_symlink() or not old.is_file():
        return None
    own_key = (target_module(cfg), va)
    res_root = resolved_path(cfg.root)
    res_meta = resolved_path(metadata_dir)
    if not resolved.is_relative_to(res_root):
        return None
    seen_files: set[tuple[bool, str]] = set()
    for (module, address), row in load_metadata(metadata_dir, deepcopy=False, slim=True).items():
        if (module, address) == own_key:
            continue
        row_file = row.get("file")
        if not row_file:
            continue
        is_lib = row.get("kind") == "LIBRARY"
        cache_key = (is_lib, row_file)
        if cache_key in seen_files:
            continue
        seen_files.add(cache_key)
        base = res_root if is_lib else res_meta
        if resolved_path(base / row_file) == resolved:
            return None
    for row in load_data_metadata(metadata_dir, deepcopy=False).values():
        row_file = row.get("file")
        if not row_file:
            continue
        is_lib = row.get("kind") == "LIBRARY"
        cache_key = (is_lib, row_file)
        if cache_key in seen_files:
            continue
        seen_files.add(cache_key)
        base = res_root if is_lib else res_meta
        if resolved_path(base / row_file) == resolved:
            return None
    for row in load_source_files(metadata_dir):
        cache_key = (False, row.file)
        if cache_key in seen_files:
            continue
        seen_files.add(cache_key)
        if resolved_path(res_meta / row.file) == resolved:
            return None
    text, _ = read_source_text(old)
    names = find_c_function_definitions(text)
    if len(names) != 1 or names[0][0] != current.get("name"):
        return None
    if any(var.is_definition for var in find_extern_variables(text, include_definitions=True)):
        return None
    tree, _ = parse_c_source(mask_msvc_syntax(text))
    if tree.root_node.has_error:
        return None
    if _named_by_build(cfg, old):
        return None
    return old


_WIDE_BOMS = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")


def _read_text_if_any_needle(
    path: Path, needles: tuple[bytes, ...], raw: bytes | None = None
) -> str | None:
    """Decode *path* only when one of the ASCII *needles* can appear in its text."""
    data = path.read_bytes() if raw is None else raw
    if (
        needles
        and not data.startswith(_WIDE_BOMS)
        and not any(needle in data for needle in needles)
    ):
        return None
    return data.decode(detect_source_encoding(data), errors="replace")


def _named_by_build(cfg: ProjectConfig, path: Path) -> bool:
    """Whether the ``CMakeLists.txt`` source list or a discovered source's ``#include`` names
    *path*'s file name.

    Matching the file name alone keeps the file whenever the build may still read it: an
    include resolves through the compiler's search path, and a list entry may start with a
    CMake variable.
    """
    from rebrew.buildsys.link_order import find_sources_block
    from rebrew.compiler.cache import include_specs
    from rebrew.source.discovery import iter_sources_and_headers, source_exts

    # Casefold alone misses NFC/NFD pairs (an NFD spelling from a macOS
    # volume vs the NFC ``path.name``): fold_ident NFC-normalizes first.
    from rebrew.utils import fold_ident

    target_name = fold_ident(path.name)

    def names_it(spelling: str) -> bool:
        return fold_ident(spelling.replace("\\", "/").rsplit("/", 1)[-1]) == target_name

    cmake = cfg.root / "CMakeLists.txt"
    if cmake.is_file():
        text, _ = read_source_text(cmake)
        block = find_sources_block(text, {fold_suffix(ext) for ext in source_exts(cfg)})
        if block is not None and any(names_it(token) for token in block.managed):
            return True
    resolved = resolved_path(path)
    include_needle = (b"include",)
    for source in iter_sources_and_headers(cfg.reversed_dir, cfg):
        if resolved_path(source) == resolved:
            continue
        # Most TUs never include another source: skip decoding and the include
        # walker when the literal token cannot appear (same gate as rebase_includes).
        text = _read_text_if_any_needle(source, include_needle)
        if text is None or "include" not in text:
            continue
        if any(names_it(spelling) for _kind, spelling in include_specs(text)):
            return True
    return False


def _change(
    cfg: ProjectConfig,
    va: int,
    *,
    source: Path | None,
    name: str | None,
    symbol: str | None,
    counterpart_va: int | None,
    reason: str,
    dry_run: bool,
    expected_digest: str | None,
    retarget_references: bool = False,
    _batch_cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    module = target_module(cfg) or ""
    module_key = preset_module_key(module)
    # Hoisted: metadata_dir probes ancestors per access; this runs per row/file.
    metadata_dir = cfg.metadata_dir
    current = get_entry(metadata_dir, va, module)
    history = validate_binding_history(current.get("binding_history", []))
    identity = None
    inputs: dict[Path, str] = {}
    selection_digest = None
    anchor_line = None
    new_key = None
    replacement_text = ""
    replacement_encoding = ""

    # Discovered sources, scanned once: the replacement check below and the
    # reference walk further down both need the same inventory.
    discovered_sources: list[Path] | None = (
        _batch_cache.get("sources") if _batch_cache is not None else None
    )
    resolved_by_path: dict[Path, Path] = (
        _batch_cache.setdefault("resolved_by_path", {}) if _batch_cache is not None else {}
    )

    def _resolve_cached(p: Path) -> Path:
        hit = resolved_by_path.get(p)
        if hit is None:
            hit = resolved_path(p)
            resolved_by_path[p] = hit
        return hit

    def pin(path: Path, parsed_text: str | None = None) -> None:
        raw = path.read_bytes()
        if parsed_text is not None:
            text = raw.decode(detect_source_encoding(raw), errors="replace")
            if text != parsed_text or not file_bytes_equal(path, raw):
                raise ValueError(f"binding review input changed while parsing: {path}")
        digest = hashlib.sha256(raw).hexdigest()
        if inputs.setdefault(_resolve_cached(path), digest) != digest:
            raise ValueError(f"binding review input changed while parsing: {path}")

    if _batch_cache is not None and "binary_pin" in _batch_cache:
        bin_path, bin_digest = _batch_cache["binary_pin"]
        inputs[bin_path] = bin_digest
    else:
        pin(cfg.target_binary)
        if _batch_cache is not None:
            bin_resolved = _resolve_cached(cfg.target_binary)
            _batch_cache["binary_pin"] = (bin_resolved, inputs[bin_resolved])
    if source is not None:
        source = _resolve_cached(source)
        if not source.is_relative_to(_resolve_cached(cfg.root)):
            raise ValueError("replacement source must be inside the project")
        replacement_text, replacement_encoding = read_source_text(source)
        text = replacement_text
        name = name or str(
            current.get("name") or (history[-1]["previous"].get("name") if history else "")
        )
        if not name:
            raise ValueError("replacement must contain one unambiguous definition; select --name")
        _refuse_generated_name_of_another_function(cfg, va, name)
        # Preserve library ancestry without accepting a new attribution by name.
        kind = str(
            current.get("kind")
            or (history[-1]["previous"].get("kind") if history else None)
            or "FUNCTION"
        )
        if discovered_sources is None:
            discovered_sources = list(iter_sources(cfg.reversed_dir, cfg))
            if _batch_cache is not None:
                _batch_cache["sources"] = discovered_sources
        resolved_source_set: set[Path] | None = (
            _batch_cache.get("resolved_source_set") if _batch_cache is not None else None
        )
        if resolved_source_set is not None:
            game_source = source in resolved_source_set
        else:
            game_source = any(_resolve_cached(p) == source for p in discovered_sources)
            if _batch_cache is not None and len(resolved_by_path) >= len(discovered_sources):
                _batch_cache["resolved_source_set"] = {
                    _resolve_cached(p) for p in discovered_sources
                }
        if kind == "LIBRARY" and not current.get("kind") and game_source:
            # A retired library claim rebound to the target's own source is game code.
            kind = "FUNCTION"
        if kind != "LIBRARY" and not game_source:
            raise ValueError("replacement is outside the target/shared source discovery roots")
        replacement_lines = {
            line for candidate, line in find_c_function_definitions(text) if candidate == name
        }
        if "#" in text and (
            len(replacement_lines) != 1 or not has_unique_source_definition(text, name)
        ):
            from rebrew.compiler.compile import preprocess_source
            from rebrew.compiler.overrides import resolve_compile_overrides

            config = cfg.root / "rebrew-project.toml"
            pin(source, text)
            if config.is_file():
                pin(config)
            toolchain, cflags = resolve_compile_overrides(
                cfg, source.parent, current.get("toolchain"), current.get("cflags"), module
            )
            source_lines: list[int] = []
            expanded = preprocess_source(
                cfg, source, cflags, toolchain=toolchain, source_lines=source_lines
            )
            active = [
                line
                for candidate, line in find_c_function_definitions(expanded)
                if candidate == name
            ]
            if len(active) != 1 or not has_unique_source_definition(expanded, name):
                raise ValueError(
                    f"target {module} must compile one unambiguous definition of {name!r}"
                )
            anchor_line = source_lines[active[0] - 1]
            if anchor_line not in replacement_lines:
                raise ValueError(f"cannot locate the target's definition of {name!r} in {source}")
            selection_digest = hashlib.sha256(
                expanded.encode("utf-8", errors="surrogateescape")
            ).hexdigest()
            text = expanded
        elif not has_unique_source_definition(text, name):
            raise ValueError("replacement must contain one unambiguous definition; select --name")
        signature = function_signatures(text).get(name)
        if not signature:
            raise ValueError(f"cannot read the replacement signature of {name!r}")
        pin(source, replacement_text)
        new_key = prototype_type_key(signature)
        root = cfg.root if kind == "LIBRARY" else metadata_dir
        identity = {
            "file": identity_file(source, root),
            "name": name,
            "symbol": symbol or derive_c_symbol(name, signature),
            "kind": kind,
        }
        local = any(item.static for item in definitions(ParsedSource.parse(text), name))
        if not local:
            symbol_index: dict[tuple[str, str], list[tuple[str, int, dict[str, Any]]]] | None = (
                _batch_cache.get("symbol_index") if _batch_cache is not None else None
            )
            if symbol_index is None:
                symbol_index = {}
                mod_key_cache: dict[str, str] = {}
                for (other_module, other_va), other in load_metadata(
                    metadata_dir, deepcopy=False, slim=True
                ).items():
                    if not other.get("file"):
                        continue
                    other_sym = other.get("symbol")
                    if not isinstance(other_sym, str):
                        continue
                    if other_module == module:
                        other_key = module_key
                    else:
                        other_key = mod_key_cache.get(other_module)
                        if other_key is None:
                            other_key = mod_key_cache[other_module] = preset_module_key(
                                other_module
                            )
                    symbol_index.setdefault((other_key, other_sym), []).append(
                        (other_module, other_va, other)
                    )
                if _batch_cache is not None:
                    _batch_cache["symbol_index"] = symbol_index
            # Several rows often share one TU; read and parse each conflicting
            # path once instead of once per matching metadata row.
            other_texts: dict[Path, str] = {}
            other_parsed: dict[Path, ParsedSource] = {}
            for other_module, other_va, other in symbol_index.get(
                (module_key, identity["symbol"]), ()
            ):
                if other_va == va:
                    continue
                other_root = cfg.root if other.get("kind") == "LIBRARY" else metadata_dir
                other_path = _resolve_cached(other_root / other["file"])
                if other_path == source:
                    if other.get("name") == name or other.get("symbol") == identity["symbol"]:
                        raise ValueError(
                            f"replacement definition already belongs to {other_module}.0x{other_va:x}"
                        )
                    continue
                other_text = other_texts.get(other_path)
                if other_text is None:
                    other_text, _ = read_source_text(other_path)
                    other_texts[other_path] = other_text
                    pin(other_path, other_text)
                parsed_other = other_parsed.get(other_path)
                if parsed_other is None:
                    parsed_other = other_parsed[other_path] = ParsedSource.parse(other_text)
                other_definitions = definitions(parsed_other, str(other.get("name") or ""))
                if not other_definitions or not all(item.static for item in other_definitions):
                    raise ValueError(
                        f"external symbol already belongs to {other_module}.0x{other_va:x}"
                    )
    old_name = str(current.get("name") or "")
    references = []
    check_proto = new_key is not None and identity is not None
    if old_name or check_proto:
        if discovered_sources is None:
            discovered_sources = list(iter_sources(cfg.reversed_dir, cfg))
            if _batch_cache is not None:
                _batch_cache["sources"] = discovered_sources
        sources = discovered_sources
        # A file bound only to another target declares that target's function; the
        # same placeholder name there is not this binding's caller. Only the
        # prototype check below reads it, and it runs for a replacement alone.
        foreign_paths: set[Path] = set()
        if check_proto:
            if _batch_cache is not None and "foreign_paths" in _batch_cache:
                foreign_paths = _batch_cache["foreign_paths"]
            else:
                _own, foreign = collect_target_sources(cfg, module, sources=sources)
                foreign_paths = {_resolve_cached(path) for path in foreign}
                if _batch_cache is not None:
                    _batch_cache["foreign_paths"] = foreign_paths
        # Build ASCII byte needles for fast prefiltering before decoding.
        needle_strs: list[str] = []
        if old_name:
            needle_strs.append(old_name)
        if check_proto and identity is not None:
            id_name_str = identity["name"]
            if id_name_str not in needle_strs:
                needle_strs.append(id_name_str)
        ascii_needles = (
            tuple(s.encode("ascii") for s in needle_strs)
            if needle_strs and all(s.isascii() for s in needle_strs)
            else ()
        )
        raw_cache: dict[Path, bytes] | None = (
            _batch_cache.setdefault("raw_bytes", {}) if _batch_cache is not None else None
        )
        for path in sources:
            # ``resolved_path`` memoizes on lstat; the prototype check is
            # the only consumer, so resolve only on the replacement path.
            resolved = _resolve_cached(path) if (check_proto or source is not None) else None
            # The replacement body was already read above; reuse it instead of
            # hitting the filesystem again for the same bytes.
            if source is not None and resolved == source:
                text = replacement_text
            else:
                if raw_cache is not None:
                    raw = raw_cache.get(path)
                    if raw is None:
                        raw = path.read_bytes()
                        raw_cache[path] = raw
                else:
                    raw = None
                text_opt = _read_text_if_any_needle(path, ascii_needles, raw=raw)
                if text_opt is None:
                    continue
                text = text_opt
            if (
                check_proto
                and identity is not None
                and resolved != source
                and resolved not in foreign_paths
            ):
                _refuse_conflicting_prototype(text, identity["name"], new_key, path, cfg)
            if not old_name or old_name not in text:
                continue
            parsed = ParsedSource.parse(text)
            sites = [site for site in occurrences(parsed, old_name) if site.role in ORDINARY_ROLES]
            if sites:
                pin(path, text)
                references.append(
                    {
                        "file": identity_file(path, cfg.root),
                        "lines": sorted({site.line for site in sites}),
                    }
                )
    if counterpart_va is not None:
        other = get_entry(metadata_dir, counterpart_va, module)
        if other.get("file"):
            root = cfg.root if other.get("kind") == "LIBRARY" else metadata_dir
            counterpart = _resolve_cached(root / other["file"])
            text, _ = read_source_text(counterpart)
            if str(other.get("name") or "") not in function_definition_hashes(text):
                raise ValueError("counterpart no longer has its recorded unique definition")
            pin(counterpart, text)

    def _apply_binding(
        *,
        dry: bool = False,
        cva: int | None = counterpart_va,
        exp_digest: str | None = None,
        exp_inputs: dict[Path, str] | None = None,
    ) -> dict[str, Any]:
        return change_source_binding(
            metadata_dir,
            module,
            va,
            reason=reason,
            identity=identity,
            counterpart_va=cva,
            dry_run=dry,
            expected_digest=exp_digest,
            expected_inputs=exp_inputs,
            project_root=cfg.root,
        )

    preview = _apply_binding(dry=True, exp_inputs=inputs)
    retarget_plan = None
    removed = None
    coordinated = None
    outputs: dict[Path, bytes] = {}
    watched: list[Path] = []
    paths: list[Path] = []
    if retarget_references:
        from rebrew.source.rename_ops import Selection, plan_rebound_references

        if identity is None or source is None:
            raise ValueError("retargeting requires a replacement definition")
        retarget_plan = plan_rebound_references(cfg, Selection("function", module, va), identity)
        for change in retarget_plan.files:
            if new_key is not None and not is_folded_suffix(change.path, ".rsp"):
                _refuse_conflicting_prototype(change.old_text, old_name, new_key, change.path, cfg)
        removed = _obsolete_body(cfg, va, current, source)
        if removed is not None:
            retarget_plan.files = [c for c in retarget_plan.files if c.path.absolute() != removed]
        outputs.update(
            (change.path.absolute(), change.new_text.encode(change.encoding))
            for change in retarget_plan.files
        )
    if anchor_line is not None and source is not None and name is not None:
        pending = outputs.get(source)
        text = pending.decode(replacement_encoding) if pending is not None else replacement_text
        anchored = _anchor_replacement(cfg, source, text, module, va, name, anchor_line)
        if anchored != text:
            outputs[source] = anchored.encode(replacement_encoding)
    file_changes = [
        {"file": identity_file(path, cfg.root), "action": "rewrite"} for path in outputs
    ]
    if retarget_plan is not None or outputs:
        from rebrew.metadata.coordinated import coordinated_inputs

        paths = list(outputs)
        if removed is not None:
            paths.append(removed)
            file_changes.append({"file": identity_file(removed, cfg.root), "action": "remove"})
        rename_inputs = {Path(p) for p in retarget_plan.input_hashes} if retarget_plan else set()
        watched = sorted(({*inputs} | rename_inputs) - set(paths))
        coordinated = coordinated_inputs(metadata_dir, paths, watched=watched)
        for path, pinned in inputs.items():
            if coordinated.get(str(path)) != pinned:
                raise ValueError(f"binding review input changed: {path}")
    digest_inputs = {str(path): digest for path, digest in inputs.items()}
    digest_inputs["metadata"] = preview["input_digest"]
    if selection_digest is not None:
        digest_inputs["selection"] = json.dumps([anchor_line, selection_digest])
    if coordinated is not None:
        digest_inputs["binding"] = json.dumps(
            {"identity": identity, "reason": reason}, sort_keys=True
        )
        digest_inputs["coordinated"] = json.dumps(coordinated, sort_keys=True)
        digest_inputs["file_changes"] = json.dumps(file_changes, sort_keys=True)
    if retarget_plan is not None:
        digest_inputs["retarget"] = retarget_plan.input_digest
    digest = hashlib.sha256(json.dumps(digest_inputs, sort_keys=True).encode("utf-8")).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("binding review inputs changed; review a new preview")
    if dry_run:
        result = preview
    elif coordinated is not None:
        from rebrew.metadata.coordinated import coordinated_transaction, path_identity_digest
        from rebrew.metadata.source_provenance import rename_source_provenance
        from rebrew.metadata.storage import input_digest, managed_metadata_filenames
        from rebrew.source.discovery import iter_sources_and_headers
        from rebrew.source.rename_ops import check_rename_inputs

        discovered = {resolved_path(p) for p in iter_sources_and_headers(cfg.reversed_dir, cfg)}
        expected_discovery = discovered - ({resolved_path(removed)} if removed else set())

        def validate() -> None:
            if retarget_plan is not None:
                check_rename_inputs(cfg, retarget_plan)

        def validate_after() -> None:
            for path in watched:
                if path.name in managed_metadata_filenames():
                    continue
                if input_digest(path) != coordinated.get(
                    str(resolved_path(path))
                ) or path_identity_digest(path) != coordinated.get(
                    "path-identity:" + str(path.absolute())
                ):
                    raise ValueError(f"binding input changed during publication: {path}")
            if {
                resolved_path(p) for p in iter_sources_and_headers(cfg.reversed_dir, cfg)
            } != expected_discovery:
                raise ValueError("binding source discovery changed during publication")

        with coordinated_transaction(
            metadata_dir,
            paths,
            expected_inputs=coordinated,
            watched=watched,
            validate=validate,
            validate_after=validate_after,
            allow_unconfigured=True,
            extra_suffixes=frozenset({".rsp"}),
        ) as staged:
            for path, content in outputs.items():
                staged.publish(path, content)
            result = _apply_binding(cva=None, exp_digest=preview["input_digest"])
            if retarget_plan is not None:
                rename_source_provenance(
                    metadata_dir,
                    {c.path: (c.old_text, c.new_text) for c in retarget_plan.files},
                    symbol_rename=(retarget_plan.old_name, retarget_plan.new_name),
                )
    else:
        result = _apply_binding(exp_digest=preview["input_digest"], exp_inputs=inputs)
    if not dry_run and _batch_cache is not None and "symbol_index" in _batch_cache:
        if counterpart_va is not None:
            _batch_cache.pop("symbol_index", None)
        else:
            sym_index = _batch_cache["symbol_index"]
            old_sym = current.get("symbol")
            if isinstance(old_sym, str):
                bucket = sym_index.get((module_key, old_sym))
                if bucket is not None:
                    sym_index[module_key, old_sym] = [
                        entry for entry in bucket if not (entry[0] == module and entry[1] == va)
                    ]
            if identity is not None and identity.get("file"):
                new_sym = identity.get("symbol")
                if isinstance(new_sym, str):
                    sym_index.setdefault((module_key, new_sym), []).append(
                        (module, va, dict(identity))
                    )
    return {
        **result,
        "input_digest": digest,
        "source_references": references,
        "references_rewritten": retarget_references,
        "file_changes": file_changes,
    }


def _print_binding(item: dict[str, Any]) -> None:
    """One retired or rebound function: what it was, what it is, and what names it."""
    va = f"0x{int(str(item['va']), 16):08x}"
    if error := item.get("error"):
        console.print(f"[red bold]error:[/red bold] {va}: {untrusted_ident(error)}")
        return
    previous, replacement = item.get("previous") or {}, item.get("replacement") or {}
    verb, done = ("retire", "Retired") if item["action"] == "retire" else ("rebind", "Rebound")
    lead = f"Dry run: would {verb}" if item.get("dry_run") else done
    console.print(f"{lead} {va} in {untrusted_ident(item['module'])}")

    def claim(row: dict[str, Any]) -> str:
        parts = [
            untrusted_ident(part)
            for part in (row.get("name") or row.get("symbol"), row.get("file"))
            if part
        ]
        if status := row.get("status"):
            parts.append(f"[{STATUS_COLORS.get(status, 'none')}]{untrusted_ident(status)}[/]")
        return ", ".join(parts) or "no source"

    rows = [("From", claim(previous)), ("To", claim(replacement) if replacement else "no source")]
    rows.append(("Reason", untrusted_ident(item.get("reason") or "")))
    for reference in item.get("source_references") or []:
        lines = reference["lines"]
        rows.append(
            (
                "Named in",
                f"{untrusted_ident(reference['file'])}, {agree(len(lines), 'line', 'lines')} "
                + ", ".join(str(line) for line in lines),
            )
        )
    rows += [
        (str(change["action"]).capitalize(), untrusted_ident(change["file"]))
        for change in item.get("file_changes") or []
    ]
    for label, text in rows:
        console.print(f"  [dim]{label:<8}[/dim]  {text}")


def _emit(result: dict[str, Any], json_output: bool) -> None:
    if json_output:
        json_print(result)
        return
    for item in result.get("items", [result]):
        _print_binding(item)
    if "items" in result:
        console.print(
            counted(result["total"], "binding") + ("" if result["applied"] else ", preview only")
        )
    if result.get("dry_run") or not result.get("applied", True):
        console.print(f"Input digest: {result['input_digest']}")


def _run_binding_command(
    va: str,
    *,
    target: str | None,
    json_output: bool,
    source: Path | None = None,
    name: str | None = None,
    symbol: str | None = None,
    counterpart: str | None = None,
    reason: str,
    dry_run: bool,
    expected_digest: str | None,
    retarget_references: bool = False,
) -> None:
    cfg = require_config(target=target, json_mode=json_output)
    try:
        result = _change(
            cfg,
            parse_va(va, json_mode=json_output),
            source=source,
            name=name,
            symbol=symbol,
            counterpart_va=parse_va(counterpart, json_mode=json_output) if counterpart else None,
            reason=reason,
            dry_run=dry_run,
            expected_digest=expected_digest,
            retarget_references=retarget_references,
        )
    except (OSError, ValueError, RenameError) as exc:
        error_exit(str(exc), json_mode=json_output)
    _emit(result, json_output)


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n  rebrew source binding retire 0x401000 --reason proof --dry-run"
    )
)
def retire(
    va: str = typer.Argument(..., help="Native function address"),
    reason: str = typer.Option(
        ..., "--reason", help="Reviewed evidence explaining the incorrect binding"
    ),
    counterpart: str | None = typer.Option(
        None, "--counterpart", help="Existing native counterpart; its binding/verdict is preserved"
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Retire an incorrect source claim without deleting its native row or evidence."""
    _run_binding_command(
        va,
        target=target,
        json_output=json_output,
        counterpart=counterpart,
        reason=reason,
        dry_run=dry_run,
        expected_digest=expected_digest,
    )


@app.command(
    epilog=(
        "[bold]Examples:[/bold]\n\n  rebrew source binding rebind 0x401000 src/f.c --reason proof"
    )
)
def rebind(
    va: str = typer.Argument(..., help="Native function address"),
    source: Path = typer.Argument(..., help="Source containing the replacement definition"),
    name: str | None = typer.Option(
        None, "--name", help="Replacement C definition (default: current or last retired name)"
    ),
    symbol: str | None = typer.Option(
        None, "--symbol", help="Native object symbol (default: derived from definition)"
    ),
    reason: str = typer.Option(
        ..., "--reason", help="Reviewed native evidence supporting this binding"
    ),
    retarget_references: bool = typer.Option(
        False,
        "--retarget-references",
        help="Retarget owned references and remove an unowned single-body file",
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Bind a unique definition; the replacement must earn its own comparison verdict."""
    _run_binding_command(
        va,
        target=target,
        json_output=json_output,
        source=source,
        name=name,
        symbol=symbol,
        reason=reason,
        dry_run=dry_run,
        expected_digest=expected_digest,
        retarget_references=retarget_references,
    )


@app.command(
    "rebind-batch",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source binding rebind-batch pairs.json --reason proof --dry-run",
)
def rebind_batch(
    plan_file: Path = typer.Argument(
        ..., help="JSON array of reviewed va, file, name and optional symbol"
    ),
    reason: str = typer.Option(..., "--reason", help="Reviewed evidence for the batch"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Review several rebinds for one target and apply each accepted plan in order."""
    from contextlib import nullcontext

    from rebrew.metadata.storage import metadata_write_lock
    from rebrew.utils import parse_int_literal

    cfg = require_config(target=target, json_mode=json_output)
    apply = not dry_run and expected_digest is not None
    items: list[dict[str, Any]] = []
    failed = False
    try:
        rows = json.loads(read_json_text(plan_file))
        if not isinstance(rows, list) or not rows:
            raise ValueError("binding plan must be a nonempty JSON array")

        class _Operation(TypedDict):
            va: int
            source: Path
            name: str
            symbol: str | None

        operations: list[_Operation] = []
        visited: set[int] = set()
        for row in rows:
            if not isinstance(row, dict) or not {"va", "file", "name"} <= row.keys():
                raise ValueError("each binding needs va, file and name")
            if set(row) - {"va", "file", "name", "symbol"} or not all(
                isinstance(value, str) and value for value in row.values()
            ):
                raise ValueError("binding fields must be nonempty strings")
            va = parse_int_literal(row["va"], base=16)
            if va in visited:
                raise ValueError(f"binding plan repeats {va:#x}")
            visited.add(va)
            operations.append(
                {
                    "va": va,
                    "source": cfg.root / row["file"],
                    "name": row["name"],
                    "symbol": row.get("symbol"),
                }
            )
        lock = (
            metadata_write_lock(cfg.metadata_dir, "rebrew-functions.toml")
            if apply
            else nullcontext()
        )

        preview_cache: dict[str, Any] = {}
        apply_cache: dict[str, Any] = {}

        def _run_op(op: _Operation, *, preview_only: bool) -> dict[str, Any]:
            return _change(
                cfg,
                **op,
                reason=reason,
                counterpart_va=None,
                dry_run=preview_only,
                expected_digest=None,
                _batch_cache=preview_cache if preview_only else apply_cache,
            )

        with lock:
            previews = [_run_op(op, preview_only=True) for op in operations]
            digest = hashlib.sha256(
                json.dumps(
                    [
                        cfg.target_name,
                        rows,
                        reason,
                        [preview["input_digest"] for preview in previews],
                    ],
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            if apply and expected_digest != digest:
                raise ValueError("binding review inputs changed; review a new preview")
            items = previews
            if apply:
                # Rebind holds metadata_write_lock and does not touch the binary
                # or rename/remove files; reuse safe caches from the preview pass.
                if "binary_pin" in preview_cache:
                    apply_cache["binary_pin"] = preview_cache["binary_pin"]
                if "resolved_by_path" in preview_cache:
                    apply_cache["resolved_by_path"] = preview_cache["resolved_by_path"]
                if "symbol_index" in preview_cache:
                    apply_cache["symbol_index"] = preview_cache["symbol_index"]
                items = []
                for operation in operations:
                    try:
                        items.append(_run_op(operation, preview_only=False))
                    except (OSError, ValueError, RenameError) as exc:
                        items.append({"va": f"{operation['va']:#x}", "error": str(exc)})
                        failed = True
                        break
    except (OSError, TypeError, ValueError, RenameError) as exc:
        error_exit(str(exc), json_mode=json_output)
    report = {"items": items, "total": len(items), "input_digest": digest, "applied": apply}
    _emit(report, json_output)
    if failed:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
