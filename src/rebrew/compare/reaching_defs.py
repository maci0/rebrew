"""Trace the first aligned mismatch through each function's own instruction bytes."""

from __future__ import annotations

lazy from typing import Any

lazy import capstone

lazy from rebrew.angr_analysis import import_angr
lazy from rebrew.binary.analysis import resolve_capstone

_SCOPE = (
    "Static instruction dependencies within each function. Return observations use EAX/RAX. "
    "Offsets are function-relative. Object relocations are unlinked. Memory aliasing, "
    "indirect control flow and call effects can be incomplete."
)


def explain_mismatch(
    target: bytes,
    compiled: bytes,
    va: int,
    cs_arch: str | int,
    cs_mode: str | int,
    sites: dict[str, int],
) -> dict[str, Any]:
    """Report upstream instruction offsets and downstream return-register or store uses."""
    if not sites:
        return {"scope": "No differing instruction to trace."}
    _mode = resolve_capstone(cs_mode)
    arch = (
        "x86" if _mode == capstone.CS_MODE_32 else "amd64" if _mode == capstone.CS_MODE_64 else None
    )
    if resolve_capstone(cs_arch) != capstone.CS_ARCH_X86 or arch is None:
        return {"scope": "Reaching definitions support x86-32 and x86-64."}
    try:
        angr = import_angr()
    except ImportError:
        return {"scope": "Reaching definitions require the optional rebrew[prove] dependencies."}

    result: dict[str, Any] = {"scope": _SCOPE}
    for side, data in (("target", target), ("compiled", compiled)):
        site = sites.get(side)
        if site is None:
            result[side] = {"reason": "No aligned instruction on this side."}
            continue
        try:
            project = angr.load_shellcode(data, arch, load_address=va)
            result[side] = _trace(project, va, site, len(data))
        except Exception as exc:  # A failed optional analysis preserves the byte diagnosis.
            result[side] = {"reason": f"Reaching definitions unavailable: {exc}"}
    return result


def _trace(project: Any, base: int, site: int, size: int) -> dict[str, Any]:
    from angr.knowledge_plugins.key_definitions.atoms import MemoryLocation
    from angr.knowledge_plugins.key_definitions.constants import OP_BEFORE

    cfg = project.analyses.CFGFast(
        normalize=True,
        function_starts=[base],
        regions=[(base, base + size)],
        start_at_entry=False,
        force_complete_scan=False,
        resolve_indirect_jumps=False,
        data_references=False,
    )
    func = cfg.kb.functions.function(addr=base)
    if func is None:
        return {"reason": "Function entry was not recovered."}
    instructions = {
        insn.address: insn
        for block in func.blocks
        for insn in block.capstone.insns
        if base <= insn.address < base + size
    }
    if site not in instructions:
        return {"reason": "Mismatch is outside the recovered function graph."}
    returns = [addr for addr, insn in instructions.items() if insn.mnemonic == "ret"]
    rd = project.analyses.ReachingDefinitions(
        func,
        observation_points=[("insn", addr, OP_BEFORE) for addr in returns],
        track_tmps=True,
        track_liveness=False,
        dep_graph=True,
    )
    reg = project.arch.ret_offset
    width = project.arch.bytes
    return_defs = {
        addr: obs.get_register_definitions(reg, width)
        for addr in returns
        if (obs := rd.observed_results.get(("insn", addr, OP_BEFORE))) is not None
    }
    inputs = rd.all_uses.get_uses_by_insaddr(site) | return_defs.get(site, set())
    graph = rd.dep_graph
    origins = {node.codeloc.ins_addr for node in [*inputs, *graph.find_all_predecessors(inputs)]}
    outputs = {node for node in graph.graph if node.codeloc.ins_addr == site}
    affected = outputs.union(graph.find_all_successors(outputs))
    stores = {
        node.codeloc.ins_addr
        for node in affected
        if isinstance(node.atom, MemoryLocation) and node.codeloc.ins_addr in instructions
    }
    effects = dict.fromkeys(stores, "memory write")
    for addr, definitions in return_defs.items():
        if affected.intersection(definitions):
            effects[addr] = project.arch.translate_register_name(reg, width) + " at return"

    def row(addr: int) -> dict[str, Any]:
        insn = instructions[addr]
        return {"offset": addr - base, "instruction": f"{insn.mnemonic} {insn.op_str}".rstrip()}

    return {
        **row(site),
        "origins": [row(addr) for addr in sorted(origins.intersection(instructions) - {site})],
        "effects": [{**row(addr), "kind": effects[addr]} for addr in sorted(effects)],
    }
