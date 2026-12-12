"""Reproduce vendored source trees from pinned pristine files and ordered patches."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
lazy import shutil
lazy import subprocess
lazy import tomllib
lazy import unicodedata
lazy from tempfile import TemporaryDirectory
lazy from typing import Any

import typer

from rebrew.cli import EXIT_MISMATCH, RootOption, console, error_exit, json_print, require_root
from rebrew.errors import RebrewError
lazy from rebrew.utils import (
    argv_operand,
    atomic_write_bytes,
    file_lock,
    files_equal,
    read_toml_text,
    run_process_group,
    sha256_file,
)

#: Bounded wait for the ``patch`` subprocess: without it a hung ``patch`` (e.g.
#: waiting on stdin despite ``--batch``, or a wedged filesystem) hangs the
#: whole vendor sync indefinitely.  Sibling subprocess calls in this codebase
#: use 30–60 s bounds (``rebrew.formats.pdb._run_pdbutil`` 30 s, ``matcher.parsers``
#: objconv 60 s); a patch application is smaller work, so 60 s is generous.
_PATCH_TIMEOUT_S = 60

#: Serializes ``vendor_trees`` applies in-process; paired with the per-output
#: ``file_lock`` in :func:`vendor_trees` for cross-process runs. Two concurrent
#: applies otherwise snapshot the same extra files, double-unlink, and crash
#: mid-sync (``FileNotFoundError``), or prune a directory a peer is writing.
_VENDOR_SYNC_LOCK = threading.Lock()


class VendorError(RebrewError, ValueError):
    """A vendored tree does not match its manifest."""


@dataclass(frozen=True, slots=True)
class Manifest:
    """Pinned inputs and the complete file inventory for one generated tree."""

    path: Path
    root: Path
    name: str
    pristine: Path
    checksums: Path
    output: Path
    files: tuple[str, ...]
    patches: tuple[Path, ...]


def load_manifest(root: Path, path: Path) -> Manifest:
    """Load and validate a vendored-tree manifest under *root*.

    Every referenced path is resolved through ``_inside``, so a manifest entry
    cannot escape *root*; the file list must be non-empty and free of
    duplicates.  Raises :class:`VendorError` on any violation.
    """
    path = _inside(root, path)
    # read_toml_text (utf-8-sig): a BOM-prefixed manifest from a Windows
    # editor must parse; tomllib.load on bytes rejects the BOM.
    try:
        data = tomllib.loads(read_toml_text(path))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise VendorError(f"{path}: unparseable manifest: {exc}") from exc
    for key in ("name", "version", "url", "sha256", "pristine", "checksums", "output"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise VendorError(f"{path}: {key} must be a nonempty string")
    if len(data["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in data["sha256"]):
        raise VendorError(f"{path}: sha256 must be a lowercase SHA-256 digest")
    for key in ("files", "patches"):
        values = data.get(key)
        if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
            raise VendorError(f"{path}: {key} must be a list of relative paths")
        for value in values:
            _relative(value)
        if len(values) != len(set(values)):
            raise VendorError(f"{path}: {key} contains duplicate paths")
    if not data["files"]:
        raise VendorError(f"{path}: files must be nonempty")
    # files/patches are stored NFC-normalized (via _relative), matching
    # the checksum/inventory comparisons that normalize on read; storing
    # the raw strings would keep an NFD spelling distinct from the NFC
    # name the inventory walks off disk. The duplicate check above ran
    # on raw strings, so spellings that collapse under _relative
    # (`a//b`, `a/./b` -> `a/b`) must be re-checked here.
    files = tuple(_relative(value).as_posix() for value in data["files"])
    if len(files) != len(set(files)):
        raise VendorError(f"{path}: files contains duplicate paths")
    return Manifest(
        path=path,
        root=root,
        name=data["name"],
        pristine=_inside(root, _relative(data["pristine"])),
        checksums=_inside(root, _relative(data["checksums"])),
        output=_inside(root, _relative(data["output"])),
        files=files,
        patches=tuple(_inside(root, path.parent / value) for value in data["patches"]),
    )


def _relative(value: str) -> Path:
    # NFC at ingestion: a checksums/manifest file written on one OS
    # (NFC) must match the same name walked off disk on another (NFD,
    # macOS).  Path equality is code-point equality, so without this
    # ``café.c`` in decomposed form never matches its NFC checksum line.
    # Surrogateescape bytes (undecodable names) pass through normalize
    # unchanged, so they still compare byte-exact.
    value = unicodedata.normalize("NFC", value)
    path = Path(value)
    if not value or path.is_absolute() or ".." in path.parts or path == Path():
        raise VendorError(f"expected a nonempty relative path, got {value!r}")
    return path


def _inside(root: Path, path: Path) -> Path:
    candidate = root / path
    if not candidate.resolve().is_relative_to(root):
        raise VendorError(f"{candidate}: path escapes root {root}")
    for parent in (candidate, *candidate.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise VendorError(f"{candidate}: symlinks are not supported")
    return candidate


def _inside_walked(root: Path, path: Path) -> None:
    """`_inside` check for a path already known under *root* by `rglob`.

    `rglob` yields paths beneath *root* textually, so the containment half of
    `_inside` (a `resolve()` per file) is redundant on that walk; only the
    symlink rejection remains, which is the part `rglob` does not guarantee
    (a symlinked directory is descended into).
    """
    candidate = root / path
    for parent in (candidate, *candidate.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise VendorError(f"{candidate}: symlinks are not supported")


def verify_pristine(root: Path, manifest: Manifest) -> None:
    """Every listed file matches its hash and the pristine tree holds no other file."""
    listed: dict[Path, str] = {}
    for line in manifest.checksums.read_text(encoding="utf-8-sig").splitlines():
        digest, _, name = line.partition("  ")
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest) or not name:
            raise VendorError(f"{manifest.checksums}: malformed line {line!r}")
        candidate = _inside(root, _relative(name))
        if candidate in listed:
            raise VendorError(f"{manifest.checksums}: duplicate checksum for {name}")
        listed[candidate] = digest
    if not manifest.pristine.is_dir():
        raise VendorError(f"{manifest.pristine}: pristine directory is missing")
    # One walk: NFC comparison key -> actual on-disk path (only files), so
    # the digest check and the stray-file check share it instead of
    # re-stat-ing every walked path in each. A name walked off a
    # normalization-insensitive volume arrives NFD while the checksum
    # line is NFC; opening the NFC spelling is not required to find it
    # (Linux), so compare normalized and open the walked path.
    on_disk: dict[Path, Path] = {}
    for path in manifest.pristine.rglob("*"):
        _inside_walked(root, path)
        if path.is_file():
            on_disk[Path(unicodedata.normalize("NFC", str(path)))] = path
    errors = [
        f"{path.relative_to(root)}: sha256 differs from {manifest.checksums.relative_to(root)}"
        for path, digest in listed.items()
        if path.is_relative_to(manifest.pristine)
        and ((actual := on_disk.get(path)) is None or sha256_file(actual) != digest)
    ]
    errors += [
        f"{path.relative_to(root)}: not in {manifest.checksums.relative_to(root)}"
        for path in sorted(on_disk.values())
        if Path(unicodedata.normalize("NFC", str(path))) not in listed
    ]
    errors += [
        f"{manifest.name}: {name} is not a pinned pristine file"
        for name in manifest.files
        if manifest.pristine / _relative(name) not in listed
    ]
    if errors:
        raise VendorError("\n".join(errors))


def stage(manifest: Manifest, stage_root: Path) -> Path:
    """Copy the pristine files into a fresh stage directory and apply the patches."""
    target = stage_root
    target.mkdir()
    for name in manifest.files:
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(manifest.pristine / name, target / name)
    for patch in manifest.patches:
        # The stdlib has no unified-diff applier; GNU patch is the one dependency here.
        # run_process_group kills the whole group on timeout.
        try:
            result = run_process_group(
                [
                    "patch",
                    "-p1",
                    "--batch",
                    "--forward",
                    "--fuzz=0",
                    "--quiet",
                    "--no-backup-if-mismatch",
                    "--reject-file=-",
                    "-d",
                    str(target),
                    "-i",
                    argv_operand(patch),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_PATCH_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired as exc:
            raise VendorError(
                f"{patch.name} did not apply within {_PATCH_TIMEOUT_S} s (patch timed out): {exc}"
            ) from exc
        except FileNotFoundError as exc:
            raise VendorError(f"GNU patch not found on PATH: {exc}") from exc
        except OSError as exc:
            raise VendorError(f"{patch.name} could not be run: {exc}") from exc
        if result.returncode != 0:
            raise VendorError(f"{patch.name} does not apply:\n{result.stdout}{result.stderr}")
    resolved_target = target.resolve()
    produced: set[str] = set()
    for path in target.rglob("*"):
        _inside_walked(resolved_target, path)
        if path.is_file():
            produced.add(path.relative_to(target).as_posix())
    if produced != set(manifest.files):
        raise VendorError(f"{manifest.name}: patches must produce exactly the listed files")

    return target


def output_files(manifest: Manifest) -> set[str]:
    """Relative files currently present under the manifest's output tree."""
    if manifest.output.exists() and not manifest.output.is_dir():
        raise VendorError(f"{manifest.output}: output must be a directory")
    if not manifest.output.is_dir():
        return set()
    present: set[str] = set()
    for path in manifest.output.rglob("*"):
        _inside_walked(manifest.root, path)
        if path.is_file():
            present.add(path.relative_to(manifest.output).as_posix())
    return present


def check(manifest: Manifest, staged: Path) -> None:
    """Raise :class:`VendorError` unless the output tree equals *staged*.

    *staged* is a directory holding the pristine files with every patch
    applied; missing, extra, and differing output files are reported together.
    """
    present = output_files(manifest)
    errors = [
        f"{manifest.output.name}/{name}: missing" for name in manifest.files if name not in present
    ]
    errors += [
        f"{manifest.output.name}/{name}: not in {manifest.path.name}"
        for name in sorted(present - set(manifest.files))
    ]
    errors += [
        f"{manifest.output.name}/{name}: differs from pristine + patches"
        for name in manifest.files
        if name in present and not files_equal(manifest.output / name, staged / name)
    ]
    if errors:
        raise VendorError(
            "\n".join(errors) + "\nedit a patch, then run rebrew library vendor MANIFEST --apply"
        )


def sync(manifest: Manifest, staged: Path) -> None:
    """Make the output tree exactly the files in *staged*.

    Files no longer listed are removed, empty directories are pruned, and every
    expected file is written atomically from *staged*.
    """
    for name in sorted(output_files(manifest) - set(manifest.files)):
        # missing_ok: a peer that synced first already removed it; the lock in
        # ``vendor_trees`` serializes applies, this keeps a direct concurrent
        # ``sync`` caller from crashing on the double-unlink.
        (manifest.output / name).unlink(missing_ok=True)
    for directory in sorted(manifest.output.rglob("*"), reverse=True):
        if directory.is_dir() and not any(directory.iterdir()):
            try:
                directory.rmdir()
            except OSError:
                # A peer recreated an entry (or the dir vanished) mid-prune.
                continue
    for name in manifest.files:
        (manifest.output / name).parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(manifest.output / name, (staged / name).read_bytes())


def vendor_trees(root: Path, paths: list[Path], *, write: bool = False) -> list[dict[str, Any]]:
    """Validate and stage every manifest before checking or changing any output."""
    root = root.resolve()
    manifests = [load_manifest(root, path) for path in paths]
    inputs = [p for m in manifests for p in (m.pristine, m.path, m.checksums, *m.patches)]
    outputs = [m.output for m in manifests]
    input_set = set(inputs)
    output_counts: dict[Path, int] = {}
    for path in outputs:
        output_counts[path] = output_counts.get(path, 0) + 1
    for output in outputs:
        for other in inputs + outputs:
            if other == output and output_counts[other] == 1 and other not in input_set:
                continue
            if output.is_relative_to(other) or other.is_relative_to(output):
                raise VendorError(f"{output}: output overlaps another input or output {other}")
    with TemporaryDirectory(prefix="rebrew-vendor-") as directory:
        staged = []
        for index, manifest in enumerate(manifests):
            verify_pristine(root, manifest)
            output_files(manifest)
            staged.append(stage(manifest, Path(directory) / str(index)))
        for manifest, target in zip(manifests, staged, strict=True):
            if write:
                # One critical section per output tree across threads and
                # processes: snapshot-unlink-prune-write must not interleave
                # with a peer sync on the same output (same shape as the
                # signature install and toolchain vendor locks).
                with (
                    _VENDOR_SYNC_LOCK,
                    file_lock(manifest.output.parent / f".{manifest.output.name}.vendor-sync.lock"),
                ):
                    sync(manifest, target)
            else:
                check(manifest, target)
    return [
        {
            "name": m.name,
            "manifest": str(m.path),
            "output": str(m.output),
            "files": len(m.files),
            "patches": len(m.patches),
            "mode": "sync" if write else "check",
        }
        for m in manifests
    ]


app = typer.Typer(
    help="Check or regenerate vendored sources from pristine files plus ordered patches.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew library vendor references/vendor/zlib/vendor.toml\n\n"
        "  rebrew library vendor references/vendor/zlib/vendor.toml --apply\n"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    manifests: list[Path] = typer.Argument(..., help="Vendor TOML manifests (relative to root)"),
    apply: bool = typer.Option(False, "--apply", help="Regenerate the output trees"),
    root: Path | None = RootOption,
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Check pinned originals, apply patches without fuzz, then compare or sync output."""
    base = require_root(root, json_mode=json_output)
    try:
        result = vendor_trees(base, manifests, write=apply)
    except VendorError as exc:
        # Infrastructure errors (missing/unrunnable patch tool, timeout) and
        # input errors (bad manifest, escaping/symlinked path, missing
        # pristine tree, overlaps) exit EXIT_ERROR as stderr errors. Only a
        # check-mode outcome -- the output tree differs, or a patch cannot
        # apply while staging a check -- is EXIT_MISMATCH. With --apply a
        # failed patch produced no comparison, so it stays an error.
        message = str(exc)
        if (
            "not found" in message
            or "timed out" in message
            or "could not be run" in message
            or "path escapes root" in message
            or "symlinks are not supported" in message
            or "must be a" in message
            or "pristine directory is missing" in message
            or "output overlaps" in message
            or "output must be a directory" in message
            or "malformed line" in message
        ):
            error_exit(message, json_mode=json_output)
        if apply:
            error_exit(message, json_mode=json_output, kind="failure")
        error_exit(message, json_mode=json_output, code=EXIT_MISMATCH)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print({"libraries": result})
    else:
        for row in result:
            console.print(
                f"{row['name']}: {row['patches']} patches, {row['mode']} ok", markup=False
            )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
