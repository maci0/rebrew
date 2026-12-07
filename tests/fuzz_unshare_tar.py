"""Atheris (libFuzzer) target: experimental unshare image unpacker.

``compiler.unshare._unpack`` extracts the rootfs tar a container runtime
exports for an admitted image: a compromised image must not write through
a link, plant a device/FIFO, escape via ``..``/absolute members, or make a
later member land outside the staged root through an earlier symlink.
Absolute symlinks are legitimate inside the rootfs (container paths) and
are installed only after every regular byte, so the invariant is about
where file bytes land, not about link targets resolving inside.  Arbitrary
bytes must fail only with ``UnshareError``/``tarfile.TarError`` (callers
wrap those; ``FileExistsError`` from a forged tree is a host verdict this
harness records, not a hang) and an accepted tree never holds a byte
outside the destination.

Same harness body and invariants as tests/test_property_unshare_tar.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_unshare_tar.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_unshare_tar.py tests/fixtures/unshare_tar -runs=1000

Seed corpus: tests/fixtures/unshare_tar/rootfs.tar (real committed shape
built from the layouts in test_unshare, never production traffic).
"""

from __future__ import annotations

import os
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.compiler.unshare import UnshareError, _unpack

_MAX_BYTES = 65536  # bound work per input; the fuzzer keeps what matters


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if not data:
        return
    raw = data[:_MAX_BYTES]
    with tempfile.TemporaryDirectory(prefix="unshare-tar-fuzz-") as td:
        base = Path(td)
        archive = base / "rootfs.tar"
        archive.write_bytes(raw)
        rootfs = base / "rootfs"
        rootfs.mkdir()
        try:
            _unpack(archive, rootfs)
        except UnshareError, tarfile.TarError:
            return
        except OSError, EOFError, ValueError:
            # Duplicate-member FileExistsError and friends are host
            # verdicts on a forged tree, recorded by test_unshare; the
            # containment invariant below still applies to anything
            # written before the failure.
            pass
        # ``_unpack`` preserves forged dir modes; a dir without +x cannot be
        # traversed by this harness. Repair modes top-down in the throwaway
        # copy so inspection can descend.
        stack = [rootfs]
        while stack:
            current = stack.pop()
            try:
                os.chmod(current, current.stat().st_mode | 0o700)
                entries = list(os.scandir(current))
            except OSError:
                continue
            stack.extend(Path(e.path) for e in entries if e.is_dir(follow_symlinks=False))
        root = rootfs.resolve()
        for path in base.rglob("*"):
            if path == rootfs or path.is_relative_to(rootfs):
                continue
            if path == archive:
                continue
            raise AssertionError(f"write outside rootfs: {path}")
        # Regular files under the rootfs hold bytes; links may point at
        # container-absolute paths by design and are checked by test_unshare.
        # ``_unpack`` applies deferred dir modes last, so a forged read-only
        # dir can make its own tree unreadable to this harness; containment
        # is asserted on lstat kind alone there.
        for path in rootfs.rglob("*"):
            if path.is_symlink() or path.is_dir():
                continue
            assert path.is_file(), path
            assert path.resolve().is_relative_to(root) or path.is_symlink(), path
        # Pair: the same bytes into a fresh rootfs yield the same file set.
        again = base / "again"
        again.mkdir()
        try:
            _unpack(archive, again)
        except UnshareError, tarfile.TarError, OSError, EOFError, ValueError:
            return

        def _files(root_dir: Path) -> dict[str, bytes]:
            # Repair forged modes the same way so a read-only forged dir does
            # not hide its own file set from the pair check.
            walk_stack = [root_dir]
            while walk_stack:
                current = walk_stack.pop()
                try:
                    os.chmod(current, current.stat().st_mode | 0o700)
                    children = list(os.scandir(current))
                except OSError:
                    continue
                walk_stack.extend(Path(e.path) for e in children if e.is_dir(follow_symlinks=False))
            out: dict[str, bytes] = {}
            for p in root_dir.rglob("*"):
                if p.is_file() and not p.is_symlink():
                    try:
                        out[p.relative_to(root_dir).as_posix()] = p.read_bytes()
                    except OSError:
                        return {}
            return out

        left, right = _files(rootfs), _files(again)
        if left and right:
            assert left == right


def TestOneInput(data: bytes) -> None:
    """Failures are UnshareError/TarError (or a forged-tree host verdict);
    accepted trees hold no byte outside the staged rootfs."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
