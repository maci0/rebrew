"""generate_sbom.py – Emit a CycloneDX 1.5 SBOM from the committed uv.lock.

Offline: reads ``uv.lock`` and the version in ``src/rebrew/__init__.py``; no
network, advisory DB, or install, so scanners get a release inventory without
re-resolving PyPI. The rebrew purl is the GitHub repository
(``pkg:github/maci0/rebrew@v<version>``); index-fetched dependencies keep
``pkg:pypi``.

Every dependency has a CycloneDX ``scope``: ``required`` if reachable from
``[project].dependencies`` (all platforms; markers are ignored), ``optional``
if reachable only through dev groups or extras.

Every document passes ``validate_bom``; a near-empty inventory exits 1 rather
than writing a BOM a scanner reads as clean.

Licenses come from ``tools/licenses.py`` (each pinned artifact's declared
string); a component without a recorded grant fails the run, never a blank
field.

Usage:

    uv run --no-project --offline --managed-python --python 3.15.3 python tools/generate_sbom.py
    uv run --no-project --offline --managed-python --python 3.15.3 \\
        python tools/generate_sbom.py -o dist/rebrew.cdx.json
    make sbom

The timestamp comes from SOURCE_DATE_EPOCH (0 when unset/empty), never the
clock, so a lockfile always yields the same bytes.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, NamedTuple
lazy import argparse
lazy import json
lazy import tempfile
lazy import tomllib
lazy from collections.abc import Mapping
lazy from datetime import UTC, datetime
lazy from urllib.parse import quote

# `make sbom` runs this under `uv --no-project`, so the repo root is not on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

lazy from tools.licenses import PATH_OR_GIT_LICENSES, REGISTRY_LICENSES

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LOCK = _REPO_ROOT / "uv.lock"
_INIT = _REPO_ROOT / "src" / "rebrew" / "__init__.py"
_PYPROJECT = _REPO_ROOT / "pyproject.toml"
_VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE)

# A grant goes in ``expression`` when every id is a known SPDX id, else in
# ``name`` (trove text or prose as shipped); normalizing to an id upstream
# never wrote would make a license claim. The known-id set decides, not string
# shape: "BSD" (sympy) is a bare non-SPDX token. Unrecorded ids fall back to
# ``name``, which quotes rather than claims.
_SPDX_IDS = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "MIT",
        "MIT-0",
        "MPL-2.0",
        "NOASSERTION",
        "OLDAP-2.8",
        "PSF-2.0",
        "Zlib",
    }
)
_EXPRESSION_JOINER_RE = re.compile(r"(?<!\s)\s++(?:AND|OR|WITH)\s++")
_CANON_RE = re.compile(r"[-_.]+")
_LOCK_GIT_RE = re.compile(r'git = "([^"]+)"')
_LOCK_PATH_RE = re.compile(r'(?:directory|editable) = "([^"]+)"')
_LOCK_URL_RE = re.compile(r'url = "([^"]+)"')
_LOCK_DEP_RE = re.compile(r'\{\s*name = "([^"]+)"')
_LOCK_HASH_RE = re.compile(r'hash = "(sha256:[0-9a-f]+)"')
#: Strip version/extras/marker from a PEP 508 requirement string.
_SPEC_NAME_RE = re.compile(r"[<>=!~;\[ ]")


def _license_field(source_kind: str, name: str, version: str) -> dict[str, Any]:
    """The CycloneDX ``licenses`` entry for one locked distribution."""
    if source_kind == "registry":
        declared = REGISTRY_LICENSES.get(f"{name}=={version}")
    else:
        declared = PATH_OR_GIT_LICENSES.get(name)
    if declared is None:
        raise ValueError(
            f"no recorded license for {name}=={version} ({source_kind}): add the grant "
            f"it declares to tools/licenses.py, and NOTICE if it is not permissive"
        )
    tokens = _EXPRESSION_JOINER_RE.split(declared)
    if all(token in _SPDX_IDS for token in tokens):
        return {"expression": declared}
    return {"license": {"name": declared}}


# Distributions with obligations beyond the wheel's MIT grant (declarations in
# tools/licenses.py, redistribution in NOTICE): lmdb's OLDAP-2.8 requires
# attribution and marking modified distributions; psycopg declares
# LGPL-3.0-only.
#
# ``tests/test_packaging.py`` fails when the resolved environment holds a
# distribution in a family below that this table omits. Only the names matter;
# the emitted license comes from ``tools/licenses.py``.
_NOTICE_EXPRESSIONS = {
    "psycopg": "LGPL-3.0-only",
    "resembl": "GPL-3.0-only",
    "m2c": "GPL-3.0-only",
    "pyvex": "BSD-2-Clause AND GPL-2.0-or-later",
    "certifi": "MPL-2.0",
    "hypothesis": "MPL-2.0",
    "tqdm": "MPL-2.0 AND MIT",
    "lmdb": "OLDAP-2.8",
}
#: License families obliging consumers beyond the wheel's MIT grant (NOTICE
#: attribution, source availability, or reciprocal clauses). Only decides which
#: distributions the SBOM must name; the expression comes from
#: ``tools/licenses.py``. ``OLDAP`` (OpenLDAP Public License) is
#: attribution-only; the rest are reciprocal.
_NOTICE_FAMILIES = re.compile(r"AGPL|GPL|LGPL|MPL|CDDL|CECILL|EUPL|OSL|SSPL|OLDAP")


def canonicalize(name: str) -> str:
    """PEP 503 name normalization, so ``Tree_Sitter`` and ``tree-sitter`` agree."""
    return _CANON_RE.sub("-", name).lower()


def notice_grant_names_in_environment() -> list[tuple[str, str]]:
    """Installed distributions whose own license metadata is not plain permissive.

    ``uv.lock`` has no license field, so attributed expressions are audited
    against the resolved environment. Returns ``(canonical name, declared
    license)`` sorted by name; PEP 639 ``License-Expression`` beats the
    legacy ``License`` header. A test helper, not part of the offline
    ``build_bom``.
    """
    import importlib.metadata as importlib_metadata

    found: dict[str, str] = {}
    for dist in importlib_metadata.distributions():
        name = (dist.metadata["Name"] or "").strip()
        if not name:
            continue
        meta = dist.metadata
        declared = (meta.get("License-Expression") or meta.get("License") or "").strip()
        # A multi-line License header is the full licence text, not a field.
        if "\n" in declared or not _NOTICE_FAMILIES.search(declared):
            continue
        found[canonicalize(name)] = declared
    return sorted(found.items())


def _project_version() -> str:
    text = _INIT.read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    if match is None:
        raise SystemExit(f"no __version__ in {_INIT}")
    return match.group(1)


def _license_id(data: dict[str, Any]) -> str:
    """SPDX id from ``[project].license`` (PEP 639 string form)."""
    lic = data["project"]["license"]
    if not isinstance(lic, str) or not lic.strip():
        raise SystemExit("pyproject.toml [project].license must be an SPDX id string")
    return lic.strip()


# CycloneDX externalReference types per project URL (Homepage and Repository may share a URL).
_URL_REF_TYPES = (
    ("Repository", "vcs"),
    ("Homepage", "website"),
    ("Issues", "issue-tracker"),
    ("Changelog", "release-notes"),
    ("Security", "advisories"),
)


def _pyproject() -> dict[str, Any]:
    """Parsed ``pyproject.toml``; ``build_bom`` reads once and passes the table down."""
    return tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))


def _project_component(version: str, project: dict[str, Any] | None = None) -> dict[str, Any]:
    """The SBOM root component for this GitHub repository.

    Install is the README's git URL; release tags are ``v{version}``, so the
    purl is ``pkg:github/<owner>/<repo>@v<version>`` from
    ``project.urls.Repository``.
    """
    data = {"project": project} if project is not None else _pyproject()
    urls = data["project"]["urls"]
    repo = str(urls["Repository"]).rstrip("/")
    prefix = "https://github.com/"
    path = repo.removeprefix(prefix)
    if not repo.startswith(prefix) or path.count("/") != 1 or not path:
        raise SystemExit(f"project.urls.Repository is not a GitHub repo URL: {repo}")
    purl = f"pkg:github/{path}@v{version}"
    refs: list[dict[str, str]] = []
    for key, ref_type in _URL_REF_TYPES:
        url = urls.get(key)
        if isinstance(url, str) and url:
            refs.append({"type": ref_type, "url": url})
    return {
        "type": "library",
        "name": "rebrew",
        "version": version,
        "bom-ref": purl,
        "purl": purl,
        "licenses": [{"license": {"id": _license_id(data)}}],
        "externalReferences": refs,
    }


class _LockGraph(NamedTuple):
    """What one uv.lock parse yields: the components to emit, and the
    ``name -> resolved dependency names`` edges needed to tell a component the
    shipped install pulls in from one only a dev group or an extra does."""

    components: list[dict[str, Any]]
    edges: dict[str, frozenset[str]]


def _parse_lock(text: str) -> _LockGraph:
    """Parse uv.lock package stanzas into CycloneDX component dicts.

    Line-oriented, not ``tomllib``: only name, version, source kind, artifact
    hashes, and resolved ``dependencies`` are needed.
    """
    components: list[dict[str, Any]] = []
    edges: dict[str, frozenset[str]] = {}
    name: str | None = None
    version: str | None = None
    source_kind = "registry"
    source_extra = ""
    hashes: set[str] = set()
    edges_of: set[str] = set()
    in_deps = False

    def flush() -> None:
        nonlocal name, version, source_kind, source_extra, hashes, edges_of, in_deps
        try:
            in_deps = False
            if name is None or version is None or name == "rebrew":
                # The editable self-package is metadata.component, not a dependency.
                return
            edges[name] = frozenset(edges_of)
            # Refuse a hash-less registry or direct-URL artifact (unverifiable
            # downstream). Git/path sources are exempt: pinned by commit or path gate.
            if source_kind in {"registry", "url"} and not hashes:
                raise ValueError(
                    f"{name}=={version} ({source_kind}) carries no sha256 in the lock: "
                    "re-lock with `uv lock` so every artifact hash is recorded"
                )
            purl = _purl(name, version, source_kind, source_extra)
            component: dict[str, Any] = {
                "type": "library",
                "name": name,
                "version": version,
                "bom-ref": purl,
                "purl": purl,
            }
            if source_kind == "url":
                component["externalReferences"] = [{"type": "distribution", "url": source_extra}]
            if hashes:
                # Prefer a single sha256; CycloneDX accepts multiple.
                component["hashes"] = [
                    {"alg": "SHA-256", "content": h.removeprefix("sha256:")}
                    for h in sorted(hashes)
                    if h.startswith("sha256:")
                ]
            component["licenses"] = [_license_field(source_kind, name, version)]
            components.append(component)
        finally:
            name = version = None
            source_kind = "registry"
            source_extra = ""
            hashes = set()
            edges_of = set()

    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            flush()
            continue
        if line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
            continue
        if line.startswith("version = ") and version is None:
            version = line.split("=", 1)[1].strip().strip('"')
            continue
        if line.startswith("source = "):
            if "git =" in line:
                source_kind = "git"
                m = _LOCK_GIT_RE.search(line)
                source_extra = m.group(1) if m else ""
            elif "directory =" in line or "editable =" in line:
                source_kind = "path"
                m = _LOCK_PATH_RE.search(line)
                source_extra = m.group(1) if m else ""
            elif "url =" in line:
                source_kind = "url"
                m = _LOCK_URL_RE.search(line)
                source_extra = m.group(1) if m else ""
            else:
                source_kind = "registry"
                source_extra = ""
            continue
        if line == "dependencies = [":
            in_deps = True
            continue
        if line == "]":
            in_deps = False
            continue
        if in_deps:
            # Edge `{ name = "click"[, marker = "..."] }`; only the name matters.
            m = _LOCK_DEP_RE.match(line)
            if m:
                edges_of.add(canonicalize(m.group(1)))
            continue
        if "hash = " in line:
            m = _LOCK_HASH_RE.search(line)
            if m:
                hashes.add(m.group(1))
    flush()
    components.sort(key=lambda c: (canonicalize(c["name"]), c["version"], c.get("bom-ref", "")))
    return _LockGraph(components, edges)


def _runtime_closure(
    edges: Mapping[str, frozenset[str]], project: dict[str, Any] | None = None
) -> set[str]:
    """Canonical names reachable from the runtime requirements across platforms.

    Roots are pyproject's ``[project.dependencies]``, followed through the
    lock's resolved edges. Unreached entries came from dev groups, extras, or
    other non-shipping groups and get ``optional`` scope.

    Markers are not evaluated, so a Windows-only dependency of a required
    package (``colorama`` via ``click``) is ``required`` too: over-listing is
    the safe error.
    """
    roots: set[str] = set()
    table = project if project is not None else _pyproject()["project"]
    declared = table.get("dependencies")
    if not isinstance(declared, list):
        raise SystemExit("pyproject.toml [project].dependencies is missing or not a list")
    for spec in declared:
        # Strip version specifier, extras, and marker (PEP 508 string).
        roots.add(canonicalize(_SPEC_NAME_RE.split(spec, maxsplit=1)[0]))
    seen: set[str] = set()
    pending = sorted(roots)
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(sorted(edges.get(current, ())))
    return seen


def _purl(name: str, version: str, kind: str, extra: str) -> str:
    # Package URLs use underscores→hyphens for the PyPI namespace name form.
    dist = name.lower().replace("_", "-")
    if kind == "git":
        # Preserve the commit when uv embedded it after '#'.
        rev = ""
        if "#" in extra:
            rev = extra.rsplit("#", 1)[-1]
        base = extra.split("?", 1)[0].split("#", 1)[0]
        if rev:
            return f"pkg:generic/{dist}@{version}?vcs_url={base}&commit={rev}"
        return f"pkg:generic/{dist}@{version}?vcs_url={base}"
    if kind == "url":
        return f"pkg:generic/{dist}@{version}?download_url={quote(extra, safe='')}"
    if kind == "path":
        return f"pkg:generic/{dist}@{version}?file_name={extra}"
    return f"pkg:pypi/{dist}@{version}"


# An empty-but-valid BOM reads as clean to a scanner. Every document passes
# this, so `make sbom` and the package job share one contract.
MIN_COMPONENTS = 10

#: CycloneDX 1.5 scopes: ``required`` = runtime closure of
#: ``[project].dependencies``; ``optional`` = pulled in by dev groups, extras,
#: or other non-shipping groups. ``excluded`` is never emitted (nothing in the
#: lock is excluded from the distribution).
_SCOPES = frozenset({"required", "optional", "excluded"})


def validate_bom(bom: dict[str, Any]) -> None:
    """Raise ValueError unless ``bom`` is a scannable CycloneDX document.

    Checks format header, spec version, a non-trivial component list, a
    license on every component, a lock sha256 on every registry or
    direct-URL artifact, and a scope on every component with at least one
    ``required``. Structural only; field-level schema validation belongs to
    the CycloneDX validator.
    """
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError(f"bomFormat is {bom.get('bomFormat')!r}, expected 'CycloneDX'")
    if bom.get("specVersion") != "1.5":
        raise ValueError(f"specVersion is {bom.get('specVersion')!r}, expected '1.5'")
    if "component" not in bom.get("metadata", {}):
        raise ValueError("metadata.component is missing: the document describes no subject")
    components = bom.get("components")
    if not isinstance(components, list) or len(components) < MIN_COMPONENTS:
        found = len(components) if isinstance(components, list) else "absent"
        raise ValueError(
            f"components lists {found} entries, expected at least {MIN_COMPONENTS}: "
            f"the lock parsed short, so the inventory would read as complete"
        )
    unlicensed = sorted(c.get("name", "?") for c in components if not c.get("licenses"))
    if unlicensed:
        raise ValueError(f"components without a license: {unlicensed}")
    # URL-fetched (pkg:pypi, direct-URL) artifacts need a hash. Git (commit in
    # purl) and path (sibling checkout) components have none and are not gated.
    unhashed = sorted(
        c.get("name", "?")
        for c in components
        if not c.get("hashes")
        and (
            str(c.get("purl", "")).startswith("pkg:pypi/")
            or "?download_url=" in str(c.get("purl", ""))
        )
    )
    if unhashed:
        raise ValueError(f"components without a lock sha256 (unverifiable download): {unhashed}")
    unscoped = sorted(c.get("name", "?") for c in components if c.get("scope") not in _SCOPES)
    if unscoped:
        raise ValueError(f"components without a CycloneDX scope: {unscoped}")
    if not any(c.get("scope") == "required" for c in components):
        raise ValueError(
            "no component is scoped 'required': the runtime closure resolved empty, "
            "so every entry reads as an optional extra of nothing"
        )


def build_bom(
    lock_text: str, project_version: str, created_epoch: int | None = None
) -> dict[str, Any]:
    graph = _parse_lock(lock_text)
    project = _pyproject()["project"]
    closure = _runtime_closure(graph.edges, project=project)
    components = graph.components
    for component in components:
        component["scope"] = (
            "required" if canonicalize(str(component["name"])) in closure else "optional"
        )
    metadata: dict[str, Any] = {"component": _project_component(project_version, project=project)}
    if created_epoch is not None:
        # metadata.timestamp (RFC3339 UTC) from the caller's SOURCE_DATE_EPOCH,
        # so `make sbom` is byte-identical across machines and dates
        # (reproducible-builds.org). ``main`` bounds the epoch; a direct caller
        # passing a larger one gets ValueError, not a corrupt timestamp.
        if not 0 <= created_epoch <= 253402300799:  # 9999-12-31T23:59:59Z
            raise ValueError(
                f"created_epoch {created_epoch} is outside the 1970..9999 range "
                "a CycloneDX timestamp can name"
            )
        metadata["timestamp"] = datetime.fromtimestamp(created_epoch, UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write JSON here (default: stdout)",
    )
    parser.add_argument(
        "--lock",
        type=Path,
        default=_LOCK,
        help="Path to uv.lock (default: repo root)",
    )
    args = parser.parse_args(argv)
    if not args.lock.is_file():
        print(f"error: lockfile not found: {args.lock}", file=sys.stderr)
        return 1
    epoch_raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    # ASCII digits in datetime range only (see check_env_source_date_epoch):
    # ``isdigit`` admits non-ASCII digits ``int()`` rejects. The bound is the
    # value (253402300799 = 9999-12-31), not digit count: 12 digits reach
    # year 33658.
    #
    # Unset or empty defaults to 0, never the clock, so the BOM beside the
    # wheel/sdist is byte-identical per lockfile (as `make build` wires it; a
    # non-git tree passes an empty expansion, stripped above into this
    # default). A set-but-invalid value fails loud above.
    _significant = epoch_raw.lstrip("0") if epoch_raw.isascii() else ""
    if epoch_raw and not (
        epoch_raw.isascii()
        and epoch_raw.isdecimal()
        and len(_significant) <= 12
        and int(_significant or "0") <= 253402300799
    ):
        print(
            f"error: SOURCE_DATE_EPOCH must be unset or decimal UTC seconds "
            f"in 0..253402300799 (1970..9999), got {epoch_raw!r}",
            file=sys.stderr,
        )
        return 1
    try:
        bom = build_bom(
            args.lock.read_text(encoding="utf-8"),
            _project_version(),
            int(_significant or "0"),
        )
        validate_bom(bom)
    except ValueError as exc:
        print(f"error: generated SBOM is not scannable: {exc}", file=sys.stderr)
        return 1
    # ensure_ascii (the default, explicit): non-ASCII license text must
    # serialize identically under any locale/encoding.
    payload = json.dumps(bom, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
    if args.output is None:
        sys.stdout.write(payload)
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Atomic replace + mode on the new inode: an in-place write_text left a
        # torn SBOM on crash and kept a prior 0600 mode across umask 022 runs.
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as handle:
            temporary = Path(handle.name)
            try:
                handle.write(payload.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
                handle.close()
                temporary.chmod(0o644)
                temporary.replace(args.output)
            except BaseException:
                handle.close()
                temporary.unlink(missing_ok=True)
                raise
        print(f"wrote {args.output} ({len(bom['components'])} components)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
