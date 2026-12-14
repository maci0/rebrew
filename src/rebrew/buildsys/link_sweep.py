"""rebrew build sweep-link-flags — find which LINK options reproduce the reference PE header.

Most PE header fields map 1:1 onto MSVC6 LINK options (``/BASE``, ``/ALIGN``,
``/SUBSYSTEM``, ``/STACK``, ``/HEAP`` — see :func:`rebrew.formats.pe_image.derive_link_options`).
For the residuals (e.g. FileAlignment, which VC6's ``/ALIGN`` does not raise
from its 0x200 default to the original's 0x1000) it is not obvious which
option, if any, reproduces them — or whether the field is linker-stamped and
only reachable by the post-link metadata fix.

This command answers that empirically: link the project's objects with each
candidate option set, diff the resulting header fields against the reference,
and report which fields each candidate fixes and which resist every candidate
(stamp-only → belongs in the final metadata fix).

Use the first sorted ``build/CMakeFiles/*/link.txt`` when no ``--link-cmd``
template is supplied. Redirect ``/out:`` and any ``/pdb:`` to scratch
outputs, and append the candidate options to the command. A ``--link-cmd``
template supplies ``{options}`` and ``{out}`` itself.

Usage:

    rebrew build sweep-link-flags --target server.dll
    rebrew build sweep-link-flags --target server.dll --link-cmd "link.exe @objs.rsp /out:{out} {options}"
    rebrew build sweep-link-flags --target server.dll --json
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import logging
lazy import subprocess
lazy import tempfile
lazy from pathlib import Path
lazy from string import Formatter
lazy from typing import Any

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.formats.pe_image import derive_link_options, parse_pe
lazy from rebrew.utils import (
    TerminalTable,
    link_command_template,
    remove_tree,
    run_process_group,
    safe_shlex_split,
    tail_text,
    truncate_text,
    untrusted_ident,
)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew build sweep-link-flags  # Sweep LINK options against the reference\n\n"
    "  # Use a custom link line\n"
    '  rebrew build sweep-link-flags --link-cmd "link /out:{out} {options}"\n\n'
    "  # Keep the candidate binaries for inspection\n"
    "  rebrew build sweep-link-flags --keep --json\n"
)


app = typer.Typer(
    help="Sweep LINK options to reproduce the reference PE header.",
    epilog=_EPILOG,
)


def _read_fields(path: Path, data: bytes | None = None) -> dict[str, int]:
    """Read comparable PE header fields (PE32 and PE32+) via LIEF.

    *data* supplies already-read bytes (the sweep's reference parse reads
    the file once); without it the file is parsed by path as before.
    """
    from rebrew.formats.binary_loader import lief

    pe = lief.PE.parse(data) if data is not None else lief.PE.parse(str(path))
    if pe is None:
        raise ValueError(f"not a PE binary: {path}")
    dos = pe.dos_header
    hdr = pe.header
    opt = pe.optional_header
    return {
        "e_lfanew": int(dos.addressof_new_exeheader),
        "Machine": int(getattr(hdr.machine, "value", hdr.machine)),
        "NumberOfSections": int(hdr.numberof_sections),
        # DWORD: mask a signed binding's high-bit stamp, like layout_map.
        "TimeDateStamp": int(hdr.time_date_stamps) & 0xFFFFFFFF,
        "Characteristics": int(hdr.characteristics),
        "Magic": int(getattr(opt.magic, "value", opt.magic)),
        "SizeOfCode": int(opt.sizeof_code),
        "SizeOfInitData": int(opt.sizeof_initialized_data),
        "SizeOfUninitData": int(opt.sizeof_uninitialized_data),
        "AddressOfEntryPoint": int(opt.addressof_entrypoint),
        "BaseOfCode": int(opt.baseof_code),
        "BaseOfData": int(getattr(opt, "baseof_data", 0)),
        "ImageBase": int(opt.imagebase),
        "SectionAlignment": int(opt.section_alignment),
        "FileAlignment": int(opt.file_alignment),
        "OSVersion": ((int(opt.major_operating_system_version) & 0xFF) << 8)
        | (int(opt.minor_operating_system_version) & 0xFF),
        "SubsystemVersion": ((int(opt.major_subsystem_version) & 0xFF) << 8)
        | (int(opt.minor_subsystem_version) & 0xFF),
        "SizeOfImage": int(opt.sizeof_image),
        "SizeOfHeaders": int(opt.sizeof_headers),
        "CheckSum": int(opt.checksum),
        "Subsystem": int(getattr(opt.subsystem, "value", opt.subsystem)),
        "DllCharacteristics": int(opt.dll_characteristics),
        "StackReserve": int(opt.sizeof_stack_reserve),
        "StackCommit": int(opt.sizeof_stack_commit),
        "HeapReserve": int(opt.sizeof_heap_reserve),
        "HeapCommit": int(opt.sizeof_heap_commit),
    }


def _discover_link_cmd() -> tuple[Path, str] | None:
    """Find (workdir, command) from a CMake ``link.txt``, or None."""
    hits = (
        sorted(Path("build/CMakeFiles").glob("*/link.txt"))
        if Path("build/CMakeFiles").is_dir()
        else []
    )
    if not hits:
        hits = sorted(Path("build").glob("CMakeFiles/*/link.txt"))
    if not hits:
        return None
    # surrogateescape matches the calibrate_bss reader: CMake link.txt bytes
    # in the host locale round-trip to the re-spawned command losslessly.
    txt = link_command_template(
        hits[0].read_text(encoding="utf-8", errors="surrogateescape").strip()
    )
    return Path("build"), txt


@dataclass(slots=True)
class _Candidate:
    name: str
    options: list[str]


def _candidates(pe: dict[str, Any]) -> list[_Candidate]:
    """Delta-derived base + explicit probes of the uncertain dimensions.

    The base only carries options the reference deviates from the VC6
    defaults on (see pe_image.derive_link_options).  The probes then vary
    one knob at a time — the alignment family in particular, since adding
    ``/ALIGN`` can *break* fields the plain default gets right (FileAlignment
    drops to 0x200, SizeOfHeaders shrinks).
    """
    opts, _ = derive_link_options(pe)

    def plus(*extra: str) -> list[str]:
        # Append, dropping any base option with the same /PREFIX: so a probe
        # cleanly replaces rather than duplicates.
        out = list(opts)
        for e in extra:
            prefix = e.split(":", 1)[0]
            out = [o for o in out if o.split(":", 1)[0] != prefix]
            out.append(e)
        return out

    return [
        _Candidate("base", opts),
        _Candidate("release", plus("/RELEASE")),
        _Candidate("align_0x1000", plus("/ALIGN:0x1000")),
        _Candidate("align_0x200", plus("/ALIGN:0x200")),
        _Candidate("align_0x10000", plus("/ALIGN:0x10000")),
        _Candidate("subsys_ver", plus("/SUBSYSTEM:WINDOWS,4.0")),
        _Candidate("merge_rdata", plus("/MERGE:.rdata=.data")),
    ]


def _validate_link_template(template: str) -> None:
    fields = {name for _, name, _, _ in Formatter().parse(template) if name is not None}
    if fields != {"options", "out"}:
        raise ValueError("--link-cmd must contain {options} and {out}, with no other placeholders")
    template.format(options="", out="output.dll")


@app.callback(invoke_without_command=True)
def main(
    link_cmd: str | None = typer.Option(
        None,
        "--link-cmd",
        help="Link command template with {options} and {out} placeholders "
        "(default: auto-discover build/CMakeFiles/*/link.txt)",
    ),
    cwd: Path | None = typer.Option(
        None, "--cwd", help="Working directory for the link command (default: the build dir)"
    ),
    keep: bool = typer.Option(False, "--keep", help="Keep scratch DLLs in the temp dir"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Link the project's objects with candidate option sets and diff headers."""
    if link_cmd:
        try:
            _validate_link_template(link_cmd)
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
    cfg = require_config(target, json_mode=json_output)
    if not cfg.target_binary.exists():
        error_exit(f"binary not found: {cfg.target_binary}", json_mode=json_output)

    if link_cmd:
        cmd_tpl, workdir = link_cmd, (cwd or Path())
    else:
        try:
            found = _discover_link_cmd()
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
        if found is None:
            error_exit(
                "no build/CMakeFiles/*/link.txt found — pass --link-cmd",
                json_mode=json_output,
            )
        workdir, cmd_tpl = found
        if cwd:
            workdir = cwd

    # One read serves both parses: parse_pe (candidates) and _read_fields
    # (reference fields) each handed LIEF the whole image again.
    ref_bytes = cfg.target_binary.read_bytes()
    _, _, _, pe = parse_pe(ref_bytes)
    try:
        ref = _read_fields(cfg.target_binary, ref_bytes)
    except TypeError:
        # A stub/monkeypatched _read_fields taking only the path.
        ref = _read_fields(cfg.target_binary)
    candidates = _candidates(pe)

    results: list[dict[str, Any]] = []
    # Per-run scratch dir with an unpredictable name: a fixed shared dir in
    # the system temp dir would let another local user pre-create/symlink the
    # DLL path (the linker follows it), clobber a concurrent sweep, and leak
    # partial DLLs from failed links forever.
    scratch_dir = Path(tempfile.mkdtemp(prefix="rebrew-linksweep-"))
    try:
        for cand in candidates:
            out = scratch_dir / f"{cand.name}.dll"
            # MSVC-quote *out* (list2cmdline) and parse with safe_shlex_split:
            # POSIX shlex.quote/split would eat backslashes in a Windows
            # link.txt template, and a POSIX-quoted scratch path re-splits
            # wrong under the MSVC split that template selects.
            cmd = cmd_tpl.format(
                options=" ".join(cand.options),
                out=subprocess.list2cmdline([str(out)]),
            )

            def _failed(err: str, _cand: Any = cand) -> dict[str, Any]:
                return {
                    "candidate": _cand.name,
                    "options": _cand.options,
                    "link_failed": True,
                    "stderr": err,
                }

            try:
                # Group kill: a wrapper's linker must not outlive a timeout.
                proc = run_process_group(
                    safe_shlex_split(cmd),
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=300,
                )
            except subprocess.TimeoutExpired:
                # Record hung links and continue the sweep.
                results.append(_failed(f"link timed out after 300s: {cmd}"))
                continue
            if not out.exists():
                results.append(_failed(tail_text(proc.stderr or "", 400)))
                continue
            try:
                fields = _read_fields(out)
            except (OSError, ValueError) as exc:
                # A garbage/partial DLL must not abort the whole sweep: the
                # link exited 0 but wrote no readable PE.  Record it as a
                # failed candidate so the remaining probes still run.
                results.append(_failed(f"unreadable candidate output: {exc}"))
                continue
            diffs = {k: (ref[k], fields[k]) for k in ref if ref[k] != fields.get(k)}
            if not keep:
                out.unlink(missing_ok=True)
            results.append(
                {
                    "candidate": cand.name,
                    "options": cand.options,
                    "link_failed": False,
                    "diff_count": len(diffs),
                    "diffs": diffs,
                }
            )

        linked_any = any(not result.get("link_failed") for result in results)
        if json_output:
            json_print(
                {
                    "reference": str(cfg.target_binary),
                    "scratch_dir": str(scratch_dir),
                    "results": results,
                }
            )
            if not linked_any:
                error_exit("no candidate linked", json_mode=True)
            return

        # render
        stamp_only = set(ref)
        for r in results:
            if r.get("link_failed"):
                continue
            stamp_only &= set(r["diffs"])
        table = TerminalTable(
            title="build sweep-link-flags — header fields differing from the reference"
        )
        table.add_column("candidate")
        table.add_column("diffs", justify="right")
        table.add_column("fields")
        for r in results:
            if r.get("link_failed"):
                table.add_row(
                    r["candidate"],
                    "LINK FAILED",
                    untrusted_ident(truncate_text(r.get("stderr") or "", 80)),
                )
                continue
            names = ", ".join(r["diffs"]) if r["diffs"] else "(none)"
            table.add_row(r["candidate"], str(r["diff_count"]), names)
        console.print(table)
        if not linked_any:
            # Every candidate failed to link; "differ in every candidate" would
            # wrongly blame all fields on the metadata/objects.
            console.print("\n[yellow]No candidate linked — field classification skipped.[/]")
            if keep:
                console.print(f"\n[dim]Scratch DLLs kept in: {scratch_dir}[/]")
            error_exit("no candidate linked", json_mode=json_output)
        # classify the stamp-only set: section-derived fields are fixed by the
        # *objects* (data-restore/BSS work), not by link options or header stamps.
        _SECTION_DERIVED = {
            "NumberOfSections",
            "SizeOfCode",
            "SizeOfInitData",
            "SizeOfUninitData",
            "AddressOfEntryPoint",
            "BaseOfCode",
            "BaseOfData",
            "SizeOfImage",
        }
        derived = sorted(stamp_only & _SECTION_DERIVED)
        stamped = sorted(stamp_only - _SECTION_DERIVED)
        if derived:
            console.print("\n[yellow]Section-derived fields (differ in every candidate):[/]")
            console.print("  " + ", ".join(derived))
            console.print("  → fixed by the object content (.data/BSS layout), not link options.")
        if stamped:
            console.print("\n[yellow]Link-stamped fields (differ in every candidate):[/]")
            console.print("  " + ", ".join(stamped))
            console.print("  → belong in the final metadata fix, not the link line.")
        if not stamp_only:
            console.print("\n[green]All compared fields reproduced by at least one candidate.[/]")
        if keep:
            console.print(f"\n[dim]Scratch DLLs kept in: {scratch_dir}[/]")
    finally:
        # Remove promptly: atexit-only cleanup left the tree for the whole
        # process lifetime and registered one callback per invocation.
        # A failed delete must be visible, not silent: ``ignore_errors=True``
        # would strand the scratch tree with no trace. Log and continue so
        # cleanup never masks the sweep's outcome.
        if not keep:
            try:
                remove_tree(scratch_dir)
            except OSError as exc:
                logging.getLogger(__name__).warning(
                    "could not remove link-sweep scratch dir %s (leaving for stale sweep): %s",
                    scratch_dir,
                    exc,
                )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
