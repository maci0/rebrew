"""Redundant CFLAGS analysis (W029).

Finds preset/function CFLAGS that restate a default or an inherited value and
can be dropped from the metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import (
    atomic_write_text,
    console,
    error_text,
    preset_module_key,
    read_toml_text,
    untrusted_ident,
)


def cflags_key(cflags: str) -> frozenset[str]:
    """Normalize a CFLAGS string for redundancy comparison (W029).

    Flag ORDER carries no meaning for MSVC (/O2 /Gd == /Gd /O2), so compare
    as token sets — a lower-level entry only counts as redundant when its
    whole flag set is what the higher level would already supply.
    """
    return frozenset(cflags.split())


def codegen_cflags_key(cflags: str) -> frozenset[str]:
    """The flags that decide emitted code — order-insensitive, no defines.

    ``/D`` is a compilation input, not an optimization decision, and this
    project's metadata carries ``/DREBREW_ALLOW_NAKED`` on some functions of a
    file and not others (the guard travels with the file, and the shipped build
    compiles neither).  A define alone therefore cannot make a translation unit
    ambiguous; a different ``/O``/``/G`` set can.
    """
    return frozenset(t for t in cflags_key(cflags) if not t.startswith(("/D", "-D")))


@dataclass(frozen=True, slots=True)
class RedundantPreset:
    """A ``compiler.cflags_presets.<MODULE>`` entry that only repeats project cflags."""

    module: str
    cflags: str
    inherited: str

    def message(self) -> str:
        """Human-readable W029 text for this preset."""
        return f"cflags_presets.{self.module} = '{self.cflags}' (= project cflags)"


@dataclass(frozen=True, slots=True)
class RedundantFunctionCflags:
    """A per-function ``cflags`` entry that only repeats the inherited ladder."""

    module: str
    va: int
    cflags: str
    inherited: str

    def message(self) -> str:
        """Human-readable W029 text for this function."""
        return (
            f"{self.module} 0x{self.va:x}: cflags '{self.cflags}' (= inherited '{self.inherited}')"
        )


def check_redundant_cflags(
    cfg: ProjectConfig | None,
    preloaded_metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> tuple[list[RedundantPreset], list[RedundantFunctionCflags]]:
    """Collect redundant cflags entries for W029 (module presets + per-function).

    Returns ``(preset_redundant, function_redundant)`` as structured hits so
    ``--fix`` can drop them without parsing warning text.  Pure metadata +
    config logic — no .c file I/O.  Order-invariant flag comparison via
    ``cflags_key``.

    The level ladder is: per-function cflags (rebrew-functions.toml) →
    module preset (``compiler.cflags_presets.<MODULE>``) → project
    ``compiler.cflags``.
    """
    if cfg is None:
        return [], []
    from rebrew.compiler.overrides import resolve_cflags
    from rebrew.metadata.functions import load_metadata as _load_meta

    project_cflags = str(getattr(cfg, "cflags", "") or "")
    project_key = cflags_key(project_cflags)
    presets: dict[str, str] = getattr(cfg, "cflags_presets", {}) or {}

    preset_redundant: list[RedundantPreset] = []
    for mod, preset_cflags in sorted(presets.items()):
        if project_key and cflags_key(str(preset_cflags)) == project_key:
            preset_redundant.append(
                RedundantPreset(
                    module=str(mod), cflags=str(preset_cflags), inherited=project_cflags
                )
            )

    metadata = (
        preloaded_metadata if preloaded_metadata is not None else _load_meta(cfg.metadata_dir)
    )
    fn_candidates: list[tuple[str, int, str]] = []
    append_cand = fn_candidates.append
    for (module, va), meta in metadata.items():
        raw_cflags = meta.get("cflags")
        if not raw_cflags:
            continue
        fn_cflags = (raw_cflags if type(raw_cflags) is str else str(raw_cflags)).strip()
        if fn_cflags:
            append_cand((module, va, fn_cflags))
    if not fn_candidates:
        return preset_redundant, []
    fn_candidates.sort(key=lambda item: item[1])
    inherited_by_module: dict[str, tuple[str, frozenset[str]]] = {}
    key_cache: dict[str, frozenset[str]] = {}
    fn_redundant: list[RedundantFunctionCflags] = []
    for module, va, fn_cflags in fn_candidates:
        cached = inherited_by_module.get(module)
        if cached is None:
            inherited = resolve_cflags(cfg, None, module)
            cached = (inherited, cflags_key(inherited))
            inherited_by_module[module] = cached
        inherited, inherited_key = cached
        fn_key = key_cache.get(fn_cflags)
        if fn_key is None:
            fn_key = cflags_key(fn_cflags)
            key_cache[fn_cflags] = fn_key
        if fn_key == inherited_key:
            fn_redundant.append(
                RedundantFunctionCflags(module=module, va=va, cflags=fn_cflags, inherited=inherited)
            )
    return preset_redundant, fn_redundant


def drop_redundant_presets(
    cfg: ProjectConfig, hits: list[RedundantPreset], *, dry_run: bool
) -> int:
    """Remove W029-redundant ``cflags_presets`` keys from ``rebrew-project.toml``.

    Only drops a module's keys when the remaining fallback is still project
    cflags (so a target override that merely undoes a different global
    preset is left alone).  A global key also stays while another target
    inherits it under different cflags.  Returns the number of modules dropped.  Missing
    or unreadable project TOML is a no-op (tests mock config without a file).
    """
    if not hits:
        return 0
    if not (Path(cfg.root) / "rebrew-project.toml").exists():
        return 0
    import tomlkit

    from rebrew.config import project_toml_lock

    # Read and write under the same lock to preserve concurrent edits to
    # other keys in the project config.
    with project_toml_lock(cfg.root) as toml_path:
        try:
            doc = tomlkit.parse(read_toml_text(toml_path))
        except (OSError, ValueError) as exc:
            console.print(
                f"[yellow]warning:[/yellow] could not update {untrusted_ident(toml_path)}: {error_text(untrusted_ident(exc))}"
            )
            return 0

        def _find(table: Any, mod_upper: str) -> tuple[Any, Any]:
            if table is None:
                return None, None
            presets = table.get("cflags_presets")
            if presets is None:
                return None, None
            for key in list(presets.keys()):
                if preset_module_key(str(key)) == mod_upper:
                    return presets, key
            return None, None

        def _drop(presets: Any, key: Any, table: Any) -> None:
            del presets[key]
            if not presets:
                del table["cflags_presets"]

        target_compiler: Any = None
        target_name = str(getattr(cfg, "target_name", "") or "")
        targets = doc.get("targets") or {}
        if target_name and target_name in targets:
            tgt = targets[target_name]
            target_compiler = tgt.get("compiler") if tgt is not None else None
        global_compiler = doc.get("compiler")

        def _global_needed_elsewhere(mod_upper: str, expected: frozenset[str]) -> bool:
            # Another target without its own preset for the module inherits the
            # global one; its own cflags differ, so dropping it changes that build.
            for name, other in targets.items():
                if name == target_name or other is None:
                    continue
                other_compiler = other.get("compiler") or {}
                if _find(other_compiler, mod_upper)[1] is not None:
                    continue
                cflags = other_compiler.get("cflags", (global_compiler or {}).get("cflags", ""))
                if cflags_key(str(cflags)) != expected:
                    return True
            return False

        dropped = 0
        for hit in hits:
            expected = cflags_key(hit.cflags)
            mod = preset_module_key(hit.module)
            t_presets, t_key = _find(target_compiler, mod)
            g_presets, g_key = _find(global_compiler, mod)
            t_val = cflags_key(str(t_presets[t_key])) if t_key is not None else None
            g_val = cflags_key(str(g_presets[g_key])) if g_key is not None else None
            remaining = None
            if t_val is not None and t_val != expected:
                remaining = t_val
            elif g_val is not None and g_val != expected:
                remaining = g_val
            if remaining is not None:
                continue
            changed = False
            if t_key is not None and t_val == expected:
                _drop(t_presets, t_key, target_compiler)
                changed = True
            if (
                g_key is not None
                and g_val == expected
                and not _global_needed_elsewhere(mod, expected)
            ):
                _drop(g_presets, g_key, global_compiler)
                changed = True
            if changed:
                dropped += 1

        if dropped and not dry_run:
            atomic_write_text(toml_path, tomlkit.dumps(doc), encoding="utf-8")
    return dropped
