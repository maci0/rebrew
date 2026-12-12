"""Run source operations against a retained target and return isolated proposals."""

lazy import base64
lazy import hashlib
lazy import os
lazy import shutil
lazy import tempfile
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.ops.compile_refusals import (
    follow_candidate_name,
    refuse_compiler_not_offered,
    remote_header_refusal,
    retained_compile_refusal,
)
lazy from rebrew.ops.core import (
    COMMAND_TIMEOUT_SECONDS,
    DATA_FIELD_OPTIONS,
    ENGINE_STATE_DIRS,
    INVALID_REQUEST,
    RENAME_KINDS,
    SEARCH_TIMEOUT_SECONDS,
    VARIANT_MAX_GENERATIONS,
    VARIANT_MAX_POPULATION,
    OpsError,
    ops_binding,
    run_rebrew,
)
lazy from rebrew.ops.staging import (
    confined_snapshot_config,
    retained_target_snapshot,
)

#: Operations ``rebrew.retained_source_operation`` runs, by request ``operation``.
OPERATIONS = frozenset({"data-set", "rename", "split", "merge", "variants", "decompme"})


def _declared_result(req: Any, root: Path, result: dict[str, Any], invalid: Any) -> dict[str, Any]:
    """*result* with the snapshot's paths as project paths, projected onto the
    operation's declaration (:data:`rebrew.ops.replies.RETAINED_RESULTS`).

    The commands name files by the proposal's scratch path, which never leaves
    the engine: ``split``'s ``source`` and ``output_dir``, ``merge``'s ``output``
    and the keys of ``rename``'s ``input_hashes``.
    """
    from rebrew.ops.replies import RETAINED_RESULTS, project

    def project_path(value: str) -> str:
        path = Path(value)
        if not path.is_absolute():
            return value
        # One resolve: the containment check and the relative spelling share it.
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            raise invalid("an operation result names a path outside the snapshot")
        return resolved.relative_to(root).as_posix()

    result = dict(result)
    if req.operation == "split":
        result["source"] = req.source
        if isinstance(result.get("output_dir"), str):
            result["output_dir"] = project_path(result["output_dir"])
    elif req.operation == "merge" and "output" in result:
        result["output"] = req.output
    elif req.operation == "rename" and isinstance(result.get("input_hashes"), dict):
        result["input_hashes"] = {
            project_path(name): digest for name, digest in result["input_hashes"].items()
        }
    key = req.operation
    if req.operation == "variants" and req.count_only:
        key = "variants-count"
    elif req.operation == "decompme" and req.dry_run:
        key = "decompme-dry-run"
    return project(result, RETAINED_RESULTS[key], f"rebrew.retained_source_operation {key}")


def snapshot_mutation(config: Any, req: Any) -> dict[str, Any]:
    """Execute one bounded operation without exposing the published worktree."""
    from rebrew.config import load_config
    from rebrew.utils import file_bytes_equal
    from rebrew.workspace import read_config, target_binary, targets_table

    def invalid(detail: str) -> OpsError:
        return OpsError(detail, code=INVALID_REQUEST, status=400)

    def digest_file(path: Path) -> str:
        with path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()

    def checked_path(root: Path, value: str, *, existing: bool = True) -> Path:
        from rebrew.utils import portable_path_parts

        if not portable_path_parts(value):
            raise invalid("invalid proposal path")
        path = root / value
        if path.resolve() != path:
            raise invalid("proposal path escapes the snapshot or follows a symlink")
        if existing and (value not in retained_paths or not path.is_file()):
            raise invalid("proposal source is not in the retained manifest")
        return path

    retained_paths = {entry.path for entry in req.files}
    if req.operation not in OPERATIONS:
        raise invalid("unknown retained source operation")
    va = 0 if req.va is None else req.va
    if va < 0 or req.size < 0:
        raise invalid("address and size must not be negative")
    if req.count_only and req.operation != "variants":
        raise invalid("count_only applies only to the variants operation")
    if req.operation == "variants":
        if req.generations < 1 or req.population < 1 or req.seed < 0:
            raise invalid("invalid variant search bounds")
        for name, cap, limit in (
            (
                "generations",
                "VARIANT_MAX_GENERATIONS",
                ops_binding("VARIANT_MAX_GENERATIONS", VARIANT_MAX_GENERATIONS),
            ),
            (
                "population",
                "VARIANT_MAX_POPULATION",
                ops_binding("VARIANT_MAX_POPULATION", VARIANT_MAX_POPULATION),
            ),
        ):
            if (value := getattr(req, name)) > limit:
                raise invalid(f"{name} must be at most {cap} ({limit}), got {value}")
    with (
        ops_binding("retained_target_snapshot", retained_target_snapshot)(
            config, req.files, req.rebrew_target, req.sha256, req.binary_key, req.binary_url
        ) as snapshot,
        tempfile.TemporaryDirectory(prefix="source-proposal-", dir=snapshot.parent) as temp,
    ):
        root = Path(temp).resolve()
        shutil.copytree(snapshot, root, dirs_exist_ok=True)
        selected = targets_table(read_config(root)).get(req.rebrew_target)
        if not isinstance(selected, dict):
            raise invalid("selected target is missing")
        binary = target_binary(root, selected)
        # One resolve: containment and the digest read share it.
        resolved_binary = binary.resolve() if binary is not None else None
        if resolved_binary is None or not resolved_binary.is_relative_to(root):
            raise invalid("target binary escapes the snapshot")
        binary = resolved_binary
        if digest_file(binary) != req.sha256:
            raise invalid("target binary changed")
        project = (root / "rebrew-project.toml").read_bytes()
        cfg = load_config(root, target=req.rebrew_target)
        ops_binding("confined_snapshot_config", confined_snapshot_config)(cfg, root)
        target = f"--target={req.rebrew_target}"
        dry = ["--dry-run"] if req.dry_run else []
        # An apply was asked for: split and merge confirm it in --json mode with --force.
        confirmed = dry or ["--force"]
        registry, renamed = "", None
        if req.operation in {"variants", "decompme"}:
            if req.size <= 0:
                raise invalid("a function extent is required")
            if req.operation == "variants" and "output/ga_runs/best.c" in retained_paths:
                raise invalid("variant output conflicts with a retained source file")
            source = checked_path(root, req.source)
            candidate = req.candidate.encode("utf-8")
            if (
                len(candidate) > 2_000_000
                or hashlib.sha256(candidate).hexdigest() != req.candidate_sha256
            ):
                raise invalid("candidate does not match its digest")
            # Atomic publish: an in-place write_bytes leaves a torn file for
            # a crash between truncate and close (same discipline as staging
            # and apply_candidate).
            from rebrew.utils import atomic_write_bytes

            atomic_write_bytes(source, candidate, durable=False)
            if req.operation == "variants":
                # A variant search compiles the snapshot: the gate every retained compile takes.
                refuse_compiler_not_offered(cfg)
                retained_compile_refusal(cfg, [source])
            else:
                remote_header_refusal(cfg, [source])
            registry, renamed = _follow_candidate_anchor(cfg, root, source, retained_paths, req, va)
            if req.operation == "variants":
                variant_dir = Path(tempfile.mkdtemp(prefix="variant-output-", dir=root))
                arguments = [
                    "match",
                    "run",
                    "--json",
                    f"--generations={req.generations}",
                    f"--pop-size={req.population}",
                    f"--seed={req.seed}",
                    f"--output={variant_dir}",
                    f"--va=0x{va:x}",
                    f"--size={req.size}",
                    *(["--count"] if req.count_only else []),
                    target,
                    "--",
                    str(source),
                ]
                result = run_rebrew(
                    arguments,
                    root,
                    ops_binding("SEARCH_TIMEOUT_SECONDS", SEARCH_TIMEOUT_SECONDS),
                    outcome_exit=True,
                )
            else:
                result = run_rebrew(
                    [
                        "export",
                        "decompme",
                        "--json",
                        *dry,
                        # A non-dry-run request is the caller's upload consent.
                        *(["--show-context"] if req.dry_run else ["--publish"]),
                        *(["--no-context"] if req.context_mode == "none" else []),
                        *(
                            [f"--context-sha256={req.context_sha256}"]
                            if req.context_mode == "project" and not req.dry_run
                            else []
                        ),
                        f"--va=0x{va:x}",
                        f"--size={req.size}",
                        target,
                        "--",
                        str(source),
                    ],
                    root,
                    ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
                )
            if (
                source.is_symlink()
                or not source.resolve().is_relative_to(root)
                or digest_file(source) != req.candidate_sha256
            ):
                raise invalid("candidate changed during execution")
            if req.operation == "variants" and "best_source_path" in result:
                from rebrew.utils import filename_component

                raw_path = result.pop("best_source_path")
                if not isinstance(raw_path, str):
                    raise invalid("variant result has an invalid source path")
                best = Path(raw_path)
                if not best.is_absolute():
                    best = root / best
                allowed = {variant_dir / "best.c"}
                symbol = result.get("symbol")
                if isinstance(symbol, str):
                    allowed.add(variant_dir / f"{filename_component(symbol)}.best.c")
                if (
                    best not in allowed
                    or best.resolve() != best
                    or not best.is_file()
                    or best.stat().st_size > 2_000_000
                ):
                    raise invalid("variant source is missing or escapes its output directory")
                data = best.read_bytes()
                try:
                    result["best_source"] = data.decode("utf-8")
                except UnicodeDecodeError:
                    raise invalid("variant source is not UTF-8") from None
                result["best_source_sha256"] = hashlib.sha256(data).hexdigest()
            if "source" in result:
                result["source"] = req.source
            if "source_file" in result:
                result["source_file"] = req.source
        elif req.operation == "data-set":
            options = [
                f"{option}=0x{va:x}={value}"
                for field, option in ops_binding("DATA_FIELD_OPTIONS", DATA_FIELD_OPTIONS).items()
                if (value := getattr(req, field))
            ]
            if req.size:
                options.append(f"--size=0x{va:x}={req.size}")
            if not options:
                raise invalid("data set requires at least one field")
            result = run_rebrew(
                ["data", "set", "--json", *options, *dry, target],
                root,
                ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
            )
        elif req.operation == "rename":
            selector = ops_binding("RENAME_KINDS", RENAME_KINDS).get(req.kind)
            if selector is None or not req.old_name or not req.new_name:
                raise invalid("invalid rename")
            result = run_rebrew(
                [
                    "source",
                    "rename",
                    "--json",
                    *selector,
                    *dry,
                    target,
                    "--",
                    req.old_name,
                    req.new_name,
                ],
                root,
                ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
            )
        elif req.operation == "split":
            source = checked_path(root, req.source)
            address = [f"--va=0x{va:x}"] if req.va is not None else []
            split = ["source", "split", "--json", *address]
            operands = [target, "--", str(source)]
            if not req.dry_run:
                # split's --force also overwrites existing outputs: refuse what the
                # preview refuses before confirming with it.
                run_rebrew(
                    [*split, "--dry-run", *operands],
                    root,
                    ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
                )
            result = run_rebrew(
                [*split, *confirmed, *operands],
                root,
                ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
            )
        else:
            if len(req.sources) < 2 or len(req.sources) > 1024:
                raise invalid("merge requires at least two bounded sources")
            sources = [str(checked_path(root, source)) for source in req.sources]
            output = checked_path(root, req.output, existing=False)
            if output.exists():
                raise invalid("merge output already exists")
            result = run_rebrew(
                [
                    "source",
                    "merge",
                    "--json",
                    f"--output={output}",
                    *confirmed,
                    target,
                    "--",
                    *sources,
                ],
                root,
                ops_binding("COMMAND_TIMEOUT_SECONDS", COMMAND_TIMEOUT_SECONDS),
            )
        if (
            binary.is_symlink()
            or not binary.resolve().is_relative_to(root)
            or digest_file(binary) != req.sha256
            or not file_bytes_equal(root / "rebrew-project.toml", project)
        ):
            raise invalid("target binary or project configuration changed")
        result = _declared_result(req, root, result, invalid)
        if req.operation in {"variants", "decompme"}:
            if renamed is not None and not file_bytes_equal(checked_path(root, registry), renamed):
                raise invalid("retained source changed during execution")
            _skip_paths = {req.source, registry}
            for entry in req.files:
                if entry.path in _skip_paths:
                    continue
                path = checked_path(root, entry.path)
                if (
                    path.is_symlink()
                    or path.stat().st_size != entry.size
                    or digest_file(path) != entry.digest
                ):
                    raise invalid("retained source changed during execution")
            return {"result": result}
        proposal: list[dict[str, Any]] = []
        total = 0
        for directory, dirs, files in os.walk(root, followlinks=False):
            # Engine state (caches, backups, run logs) is not part of a proposal.
            dirs[:] = [
                name
                for name in dirs
                if name not in ops_binding("ENGINE_STATE_DIRS", ENGINE_STATE_DIRS)
            ]
            for name in dirs:
                path = Path(directory) / name
                if path.is_symlink() or name in {".git", ".hg", ".jj"}:
                    raise invalid("proposal contains a control directory or symlink")
            for name in files:
                path = Path(directory) / name
                relative = path.relative_to(root).as_posix()
                if path.is_symlink() or not path.is_file() or name == ".gitattributes":
                    raise invalid("proposal contains a control file or symlink")
                if path == binary and relative not in retained_paths:
                    continue
                if path.stat().st_size > 1024 * 1024:
                    raise invalid("proposal exceeds source bounds")
                data = path.read_bytes()
                total += len(data)
                if len(data) > 1024 * 1024 or total > 32 * 1024 * 1024 or len(proposal) >= 1024:
                    raise invalid("proposal exceeds source bounds")
                proposal.append(
                    {
                        "path": relative,
                        "digest": hashlib.sha256(data).hexdigest(),
                        "size": len(data),
                        "content": base64.b64encode(data).decode("ascii"),
                    }
                )
        proposal.sort(key=lambda item: str(item["path"]))
        return {"result": result, "files": proposal}


def _follow_candidate_anchor(
    cfg: Any, root: Path, source: Path, staged: set[str], req: Any, va: int
) -> tuple[str, bytes | None]:
    """Let the staged registry follow the name the candidate's own anchor for ``va`` gives.

    A variant search or a decomp.me export scans the snapshot, which refuses an anchor naming the
    function other than the registry does; the candidate is written verbatim, so its anchor, when
    it has one, is the identity (``rebrew.ops.follow_candidate_name``).
    """
    from rebrew.config import address_comments_for_file, target_module
    from rebrew.metadata.anchors import parse_address_anchors
    from rebrew.metadata.bindings import derive_c_symbol

    syntax = address_comments_for_file(source, module=target_module(cfg), project_root=root)
    anchors = [
        a for a in parse_address_anchors(req.candidate, syntax=syntax) if a.va == va and a.name
    ]
    if len(anchors) != 1:
        return "", None
    (anchor,) = anchors
    return follow_candidate_name(
        cfg,
        root,
        staged,
        anchor.module,
        va,
        anchor.name,
        derive_c_symbol(anchor.name, anchor.prototype),
    )
