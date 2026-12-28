"""Structured compile-and-compare verdict types and status classification."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Self, cast, get_args
lazy import logging
lazy import math
lazy from collections.abc import Mapping
lazy from pathlib import Path

from rebrew.errors import RebrewError
from rebrew.workspace.status import MATCHED_STATUSES
lazy from rebrew.metadata.functions import canonical_status
lazy from rebrew.utils import byte_size, numpy_module, read_source_text

#: Status strings :class:`CompareResult` may carry.  Superset of the
#: annotation vocabulary; includes machine outcomes (``COMPILE_ERROR``,
#: ``SIZE_MISMATCH``, …) that ``rebrew test`` / ``rebrew verify`` persist.
CompareStatus = Literal[
    "STUB",
    "EXACT",
    "RELOC",
    "PROVEN",
    "NEAR_MATCHING",
    "SKIP",
    "SIZE_MISMATCH",
    "COMPILE_ERROR",
    "EXTRACT_ERROR",
    "MISSING_SIZE",
    "MISSING_FILE",
    "INVALID_VA",
    "INTERNAL_ERROR",
    "NOT_RUN",
]

#: The same vocabulary at runtime, for validating a status that arrived as
#: data (:meth:`CompareResult.from_dict` on a foreign payload).
_COMPARE_STATUS_VALUES: frozenset[str] = frozenset(get_args(CompareStatus))


class CompareResultError(RebrewError, ValueError):
    """A :class:`CompareResult` was built with self-contradictory fields.

    Only :meth:`CompareResult.__post_init__` raises it: ``matched=True``
    alongside a status that is not a byte match (or the reverse) is a
    programming error in whoever constructed the result.  Carries both
    offending fields so a caller can branch on the data instead of parsing
    the message.  It keeps the ``ValueError`` base, so a pre-existing
    ``except ValueError`` around result construction still works.
    """

    def __init__(
        self,
        message: str,
        *,
        matched: bool = False,
        status: CompareStatus = "INTERNAL_ERROR",
    ) -> None:
        super().__init__(message)
        self.matched = matched
        self.status = status

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "matched", "status")


@dataclass(slots=True)
class CompareResult:
    """Result of a compile-and-compare operation.

    Returned by :func:`compile_and_compare` and consumed by both
    ``rebrew test`` and ``rebrew verify`` so that status/delta/match_percent
    classification is done in one place rather than duplicated.
    """

    matched: bool
    status: CompareStatus
    match_percent: float
    delta: int
    obj_bytes: bytes | None
    reloc_offsets: list[int] | None
    message: str = ""
    inv_reloc_offsets: list[int] = field(default_factory=list)
    full_obj_size: int | None = None
    full_obj_bytes: bytes | None = None
    #: Matching bytes in the compared region. ``None`` when classification never reached a byte compare.
    match_count: int | None = None
    #: Number of differing disassembly lines between the compiled and target bytes (``None`` when not computed).
    diff_lines: int | None = None
    #: Normalized instruction alignment as a percent; never a byte verdict.
    similarity: float | None = None
    #: Matching pairs, instruction counts, hunks, and unit-interval similarity.
    alignment: dict[str, int | float] | None = None
    #: Byte-weighted, register- and relocation-aware alignment percent; never a byte verdict.
    graded_similarity: float | None = None
    #: Basic-block shape percent (block count, edge count, block-size histogram); diagnostic only.
    cfg_similarity: float | None = None
    #: Pair counts per graded level and relocation operand counts behind ``graded_similarity``.
    graded: dict[str, Any] | None = None
    #: Number of register-encoding-only differing instructions (``None`` on non-x86-32 targets).
    reg_delta: int | None = None
    #: True when the byte delta is entirely register allocation.
    effective_match: bool = False
    #: SHA-256 of the supplied compile context, or ``None`` when compiled bare.
    context_hash: str | None = None
    #: The structured failure behind a ``NOT_RUN``, ``COMPILE_ERROR`` or ``EXTRACT_ERROR`` verdict.
    error: RebrewError | None = None
    #: Operand diagnostics when the target enables known-binding checks.
    relocation_bindings: list[dict[str, Any]] | None = None
    #: Remote compile metadata when a remote backend produced ``obj_bytes``.
    remote_compile: dict[str, Any] | None = None
    #: Instruction-level comparison when requested and not byte-identical.
    instructions: dict[str, Any] | None = None
    #: 32-bit self-relocation field offsets inside the compiled function section.
    self_relocations: dict[int, int] = field(default_factory=dict)
    #: Relocation symbol names keyed by field start offset.
    reloc_symbols: dict[int, str] = field(default_factory=dict)
    #: ``(kind, VA)`` each resolved x86 relocation field references, keyed by field offset.
    #: Input to ``graded_similarity``; not serialized.
    reloc_referents: dict[int, tuple[str, int]] = field(default_factory=dict)
    #: Digest of typed relocation records in the compiled function, when available.
    object_relocation_sha256: str | None = None

    def __post_init__(self) -> None:
        """Reject a ``matched`` flag that contradicts ``status``."""
        if self.matched != (self.status in _BYTE_MATCH_STATUSES):
            raise CompareResultError(
                f"CompareResult matched={self.matched} contradicts status={self.status!r}",
                matched=self.matched,
                status=self.status,
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize comparison result to a JSON-safe dictionary."""
        out: dict[str, Any] = {
            "matched": self.matched,
            "status": self.status,
            "match_percent": self.match_percent,
            "match_count": self.match_count,
            "delta": self.delta,
            "message": self.message,
            "reloc_offsets": list(self.reloc_offsets) if self.reloc_offsets is not None else None,
            "inv_reloc_offsets": list(self.inv_reloc_offsets),
            "full_obj_size": self.full_obj_size,
            "diff_lines": self.diff_lines,
            "similarity": self.similarity,
            "alignment": self.alignment,
            **(
                {"graded_similarity": self.graded_similarity}
                if self.graded_similarity is not None
                else {}
            ),
            **({"cfg_similarity": self.cfg_similarity} if self.cfg_similarity is not None else {}),
            **({"graded": self.graded} if self.graded is not None else {}),
            "reg_delta": self.reg_delta,
            "effective_match": self.effective_match,
            "context_hash": self.context_hash,
            "error": self.error.to_dict() if self.error is not None else None,
        }
        if self.relocation_bindings is not None:
            out["relocation_bindings"] = self.relocation_bindings
        if self.remote_compile is not None:
            out["remote_compile"] = self.remote_compile
        if self.instructions is not None:
            out["instructions"] = self.instructions
        # Object evidence the other verdict writers already emit (see
        # verify/test.py's ``object_evidence``: relocation_sha256,
        # relocation_symbols, self_relocations). Keys are int offsets,
        # so they travel as ``[offset, name]`` / ``[offset, target]``
        # pairs sorted by offset: JSON object keys would stringify
        # them and lose the int type ``from_dict`` restores.
        if self.object_relocation_sha256 is not None:
            out["object_relocation_sha256"] = self.object_relocation_sha256
        if self.reloc_symbols:
            out["reloc_symbols"] = [[off, name] for off, name in sorted(self.reloc_symbols.items())]
        if self.self_relocations:
            out["self_relocations"] = [
                [off, target] for off, target in sorted(self.self_relocations.items())
            ]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Construct a :class:`CompareResult` from a dictionary (e.g. from :meth:`to_dict`)."""
        valid_fields = (
            _COMPARE_RESULT_FIELDS if cls is CompareResult else frozenset(cls.__dataclass_fields__)
        )
        if type(data) is dict and data.keys() <= valid_fields:
            kwargs = data.copy()
        else:
            kwargs = {k: v for k, v in data.items() if k in valid_fields}
        kwargs.setdefault("obj_bytes", None)
        kwargs.setdefault("reloc_offsets", None)
        kwargs.setdefault("message", "")
        status = kwargs.get("status")
        if status not in _COMPARE_STATUS_VALUES:
            raise CompareResultError(
                f"CompareResult.from_dict got status {status!r}, "
                f"expected one of {', '.join(sorted(_COMPARE_STATUS_VALUES))}",
                matched=bool(kwargs.get("matched")),
                status="INTERNAL_ERROR",
            )
        # ``to_dict`` writes the int-keyed relocation tables as sorted
        # ``[offset, value]`` pairs (a JSON object would stringify the
        # keys); a payload that kept them as an object is read back the
        # same way. Anything else is a corrupt payload, not an empty table.
        # Narrowed by the _COMPARE_STATUS_VALUES membership check above;
        # The type checker cannot narrow ``in frozenset[str]`` to the Literal.
        assert isinstance(status, str)
        status_hint = cast("CompareStatus", status)
        if "self_relocations" in kwargs or "reloc_symbols" in kwargs:
            for field_name in ("self_relocations", "reloc_symbols"):
                raw_table = kwargs.get(field_name)
                if raw_table is None:
                    continue
                table: dict[Any, Any] = {}
                if isinstance(raw_table, (list, tuple)):
                    for item in raw_table:
                        if not isinstance(item, (list, tuple)) or len(item) != 2:
                            raise CompareResultError(
                                f"CompareResult.from_dict got {field_name} pair {item!r}, "
                                "expected [offset, value]",
                                matched=bool(kwargs.get("matched")),
                                status=status_hint,
                            )
                        offset, value = item
                        if type(offset) is not int and (
                            isinstance(offset, bool) or not isinstance(offset, int)
                        ):
                            raise CompareResultError(
                                f"CompareResult.from_dict got {field_name} offset {offset!r}, "
                                "expected an int",
                                matched=bool(kwargs.get("matched")),
                                status=status_hint,
                            )
                        table[offset] = value
                elif type(raw_table) is dict or isinstance(raw_table, Mapping):
                    for offset, value in raw_table.items():
                        if type(offset) is not int and (
                            isinstance(offset, bool) or not isinstance(offset, int)
                        ):
                            raise CompareResultError(
                                f"CompareResult.from_dict got {field_name} offset {offset!r}, "
                                "expected an int",
                                matched=bool(kwargs.get("matched")),
                                status=status_hint,
                            )
                        table[offset] = value
                else:
                    raise CompareResultError(
                        f"CompareResult.from_dict got {field_name} {raw_table!r}, "
                        "expected a list of [offset, value] pairs",
                        matched=bool(kwargs.get("matched")),
                        status=status_hint,
                    )
                kwargs[field_name] = table
        raw_error = kwargs.get("error")
        if raw_error is not None:
            if type(raw_error) is dict or isinstance(raw_error, Mapping):
                kwargs["error"] = RebrewError.from_dict(raw_error)
            else:
                raise CompareResultError(
                    f"CompareResult.from_dict got error {raw_error!r}, "
                    "expected None or a serialized error mapping",
                    matched=bool(kwargs.get("matched")),
                    status=status_hint,
                )
        try:
            return cls(**kwargs)
        except TypeError as exc:
            raise CompareResultError(
                f"CompareResult.from_dict cannot build a result: {exc}",
                matched=bool(kwargs.get("matched")),
                status=status_hint,
            ) from exc


#: Cached field-name set for :meth:`CompareResult.from_dict`.
_COMPARE_RESULT_FIELDS: frozenset[str] = frozenset(CompareResult.__dataclass_fields__)


#: Compare statuses that mean the compiled bytes equal the target (after
#: reloc masking).  PROVEN is not a byte match and never sets ``matched``.
_BYTE_MATCH_STATUSES: frozenset[CompareStatus] = frozenset(
    status for status in get_args(CompareStatus) if status in MATCHED_STATUSES
)

#: Positional byte agreement from which ``rebrew todo`` ranks a proof higher.
#: It decides no status: one inserted instruction shifts every later byte.
NEAR_MATCH_THRESHOLD = 0.60
#: Exact threshold as a fraction: 0.60 in binary floating point is not
#: 3/5, and ``match_count / total`` can round up to it from just below
#: (59999999999999997/10**17 is exactly 0.6 as a float). Compare
#: cross-multiplied integers.
NEAR_MATCH_NUM = 3
NEAR_MATCH_DEN = 5

#: Message prefix a compare step writes before classification decides the status.
UNCLASSIFIED_DIFF = "NEAR_MATCHING/STUB"


#: A body this small against a target more than twice as large is an unimplemented skeleton stub.
_STUB_BODY_MAX_BYTES = 8

#: The last place, in percent, that ``floored_match_percent`` keeps (six decimals).
_FLOORED_PERCENT_STEP = 1e-6


def not_run_cause(message: str) -> str:
    """Why nothing was compiled, for a line that already names NOT_RUN.

    A toolchain error names its toolchain, so the kind in brackets goes too.
    """
    return message.removeprefix("not run").lstrip(": ").removeprefix("(toolchain): ")


def service_unavailable(error: RebrewError | None) -> bool:
    """Whether *error* is a remote compile that gave no verdict on the source.

    Every :class:`~rebrew.compiler.recompile_client.RecompileError` is one: the
    toolchain's verdict is a ``RecompileResult`` with ``ok`` false
    (``toolchain_failure``), never an error.  An error is the service, the jobs
    owner's mediator or the client refusing or failing the compile (capacity, a
    timeout, a runner unavailable, a 4xx such as a 429 or a spent job budget, a
    5xx, a reply it cannot read), a request that could not be sent (headers a
    bundle cannot ship, a flag over the service's bound), an unreachable host,
    or a ``deadline`` that left no time to send it.  A
    :class:`~rebrew.compiler.toolchain.CompilerNotOffered` is one too: the compile
    was refused before anything ran.

    Lives here, not in ``rebrew.compiler.compile``: this module is the leaf
    ``compile`` re-exports, so defining the predicate above it forced a
    function-local import back up into the compile stack.
    """
    if error is None:
        return False
    from rebrew.compiler.recompile_client import RecompileError
    from rebrew.compiler.toolchain import CompilerNotOffered

    return isinstance(error, (RecompileError, CompilerNotOffered))


def matched_byte_count(
    match_percent: float | None,
    *,
    matched: bool,
    compared_len: int,
    total: int,
    match_count: int | None = None,
) -> int:
    """Reconstruct matching bytes from ``match_percent``, or pass through *match_count*."""
    if matched:
        return total
    if match_count is not None:
        return match_count
    if compared_len <= 0 or match_percent is None or isinstance(match_percent, bool):
        return 0
    if isinstance(match_percent, float) and not math.isfinite(match_percent):
        return 0
    # Compare in the input type: a float past 100 (corrupt cache) used to
    # skip the int-only gates, and ``percent / 100 * compared_len`` then
    # overflowed to inf (``1e308`` of ``10**10`` bytes) so ``math.floor``
    # raised. Same gate for int and float.
    try:
        if match_percent >= 100:
            return compared_len
        if match_percent <= 0:
            return 0
    except TypeError:
        return 0
    # ``match_percent`` came from ``count / total * 100`` in float, or from
    # ``floored_match_percent``, which sits up to one six-decimal step below
    # it, so the product can land below the integer it encodes (1/3 of 3
    # reconstructs as 0.99999999). Nudge by that step in bytes plus a
    # relative epsilon, capped below half a byte so only that error is
    # absorbed: uncapped, at >= 1e12 compared bytes the relative term alone
    # exceeds one byte and floors a just-below-100% share up to a phantom
    # full-length match. A true fraction (94.5% of 10) still floors.
    try:
        exact = match_percent / 100.0 * compared_len
        step = compared_len * _FLOORED_PERCENT_STEP / 100.0
        exact += min(0.25, step + max(1e-9, abs(exact) * 1e-12))
    except OverflowError:
        # ``compared_len`` past float range (``50%`` of ``10**400``): scale
        # in six-decimal percent units so a report never crashes.
        try:
            units = math.floor(float(match_percent) * 1_000_000)
        except OverflowError:
            return compared_len
        if units <= 0:
            return 0
        if units >= 100_000_000:
            return compared_len
        return max(0, min(compared_len, (compared_len * units) // 100_000_000))
    if not math.isfinite(exact):
        return compared_len
    return max(0, min(compared_len, math.floor(exact)))


def floored_match_percent(matching: int, total: int) -> float:
    """``100 * matching / total`` floored to 6dp in integers; 0.0 when empty.

    Float ``matching / total * 100`` rounds a share one byte short of
    whole up to ``100.0`` past 2**53 (``(2**54 - 1) / 2**54 * 100``),
    and ``matched_byte_count`` then credits the missing byte back.
    Integer scaling keeps an imperfect share below 100.0 at any
    magnitude; six places match the floored-score convention elsewhere.
    """
    if total <= 0 or matching <= 0:
        return 0.0
    if matching >= total:
        return 100.0
    return (matching * 100_000_000 // total) / 1_000_000


def comparison_counts(cmp: CompareResult, target_size: int) -> tuple[int, int, int]:
    """``(obj_size, total, match_count)`` of *cmp* against *target_size* target bytes."""
    obj_bytes = cmp.obj_bytes or b""
    obj_size = cmp.full_obj_size if cmp.full_obj_size is not None else len(obj_bytes)
    total = max(target_size, obj_size) if (obj_bytes or target_size) else 0
    match_count = matched_byte_count(
        cmp.match_percent,
        matched=cmp.matched,
        compared_len=len(obj_bytes),
        total=total,
        match_count=cmp.match_count,
    )
    return obj_size, total, match_count


_INLINE_ASM = re.compile(r"\b(?:__asm|_asm|__emit)\b")


def clears_blocker(status: str, source: Path) -> bool:
    """True when a promotion to *status* should clear the function's BLOCKER."""
    if not is_matched(status):
        return False
    try:
        text, _encoding = read_source_text(source)
    except OSError as exc:
        logging.getLogger(__name__).warning(
            "Could not read %s to decide whether BLOCKER still documents "
            "inline asm; leaving the blocker in place: %s",
            source,
            exc,
        )
        return False
    return _INLINE_ASM.search(text) is None


def is_matched(status: str) -> bool:
    """True when *status* is byte-matched (EXACT or RELOC; PROVEN is not)."""
    if status in MATCHED_STATUSES:
        return True
    return canonical_status(status) in MATCHED_STATUSES


def classify_match_status(
    matched: bool,
    total: int,
    *,
    relocs: list[int] | tuple[()] = (),
) -> CompareStatus:
    """Status of a compared body whose length equals the target's *total* bytes.

    The number of agreeing bytes does not decide it: one inserted instruction
    shifts every later byte, so a written body can agree in few positions. STUB
    means a placeholder; here only an empty comparison returns it.
    """
    if matched:
        return "RELOC" if relocs else "EXACT"
    return "NEAR_MATCHING" if total > 0 else "STUB"


#: Below this compared length the one-shot big-int XOR beats NumPy
#: setup (measured crossover ~600 bytes at typical reloc density).
_COUNT_MISMATCH_NP_THRESHOLD = 512
_ZERO4 = b"\x00\x00\x00\x00"


def _count_compare_mismatches(
    target_bytes: bytes,
    obj_bytes: bytes,
    relocs: list[int],
) -> tuple[int, int]:
    """Return ``(mismatches, cmp_len)`` with each reloc's 4-byte span masked.

    A mismatch is a nonzero byte in the XOR of the two buffers, so the
    XOR lane computes a single big-int XOR, zeroes any 4-byte reloc spans
    in place, and counts zero bytes in C. Below
    :data:`_COUNT_MISMATCH_NP_THRESHOLD` that lane runs directly; above it
    the shared :func:`rebrew.utils.numpy_module` probe's NumPy lane runs
    when numpy is present, else the same XOR lane (same contract as
    ``ne_compare`` / fingerprints, so tests can force each lane through
    the probe).
    """
    t_len = len(target_bytes)
    o_len = len(obj_bytes)
    cmp_len = min(t_len, o_len)
    if cmp_len == 0:
        return 0, 0
    if cmp_len >= _COUNT_MISMATCH_NP_THRESHOLD:
        np = numpy_module()
        if np is not None:
            t_arr = np.frombuffer(target_bytes, dtype=np.uint8, count=cmp_len)
            o_arr = np.frombuffer(obj_bytes, dtype=np.uint8, count=cmp_len)
            diff_mask = t_arr != o_arr
            if relocs:
                if len(relocs) <= 8:
                    for r in relocs:
                        if 0 <= r < cmp_len:
                            diff_mask[r : r + 4] = False
                else:
                    r_arr = np.asarray(relocs, dtype=np.intp)
                    r_arr = r_arr[(r_arr >= 0) & (r_arr < cmp_len)]
                    if r_arr.size:
                        last = cmp_len - 1
                        diff_mask[r_arr] = False
                        diff_mask[np.minimum(r_arr + 1, last)] = False
                        diff_mask[np.minimum(r_arr + 2, last)] = False
                        diff_mask[np.minimum(r_arr + 3, last)] = False
            return int(np.count_nonzero(diff_mask)), cmp_len
    t_seg = target_bytes if t_len == cmp_len else memoryview(target_bytes)[:cmp_len]
    o_seg = obj_bytes if o_len == cmp_len else memoryview(obj_bytes)[:cmp_len]
    xor = int.from_bytes(t_seg, "little") ^ int.from_bytes(o_seg, "little")
    if xor == 0:
        return 0, cmp_len
    if not relocs:
        return cmp_len - xor.to_bytes(cmp_len, "little").count(0), cmp_len
    diff = bytearray(xor.to_bytes(cmp_len, "little"))
    full_limit = cmp_len - 4
    for r in relocs:
        if 0 <= r <= full_limit:
            diff[r : r + 4] = _ZERO4
        elif 0 <= r < cmp_len:
            diff[r:cmp_len] = bytes(cmp_len - r)
    return cmp_len - diff.count(0), cmp_len


def _fail_compare_result(
    status: CompareStatus,
    message: str,
    *,
    obj: bytes | None = None,
    reloc_list: list[int] | None = None,
    err: RebrewError | None = None,
) -> CompareResult:
    """Build a non-matched failure verdict with zero match counts."""
    return CompareResult(
        matched=False,
        status=status,
        match_percent=0.0,
        delta=0,
        obj_bytes=obj,
        reloc_offsets=reloc_list,
        message=message,
        match_count=0,
        error=err,
    )


def classify_compare_result(
    matched: bool,
    msg: str,
    target_bytes: bytes | None,
    obj_bytes: bytes | None,
    reloc_offsets: list[int] | None,
    inv_reloc_offsets: list[int] | None = None,
    *,
    size_mismatch: bool = False,
    size_delta: int = 0,
    full_obj_size: int | None = None,
    full_obj_bytes: bytes | None = None,
    full_target_size: int | None = None,
    error: RebrewError | None = None,
) -> CompareResult:
    """Classify a raw compile-and-compare outcome into a :class:`CompareResult`.

    A structured *error* decides the infrastructure branch first: a
    :class:`~rebrew.compiler.toolchain.CompilerNotOffered` or other unavailable
    compile, and any :class:`~rebrew.compiler.toolchain.ToolchainError`, become
    ``NOT_RUN`` (no compiler verdict on the source). ``COMPILE_ERROR`` in *msg*
    without that structured error is the compiler rejecting the source.
    Matched and near-match byte paths follow when those do not apply:
    unequal lengths are ``SIZE_MISMATCH``, or ``STUB`` for a minimal placeholder
    body; equal lengths are ``NEAR_MATCHING`` however few bytes agree.
    """
    inv = inv_reloc_offsets or []
    relocs = reloc_offsets or []

    if matched:
        n = len(target_bytes) if target_bytes is not None else 0
        return CompareResult(
            matched=True,
            status=classify_match_status(True, n, relocs=relocs),
            match_percent=100.0,
            delta=0,
            obj_bytes=obj_bytes,
            reloc_offsets=relocs,
            message=msg,
            inv_reloc_offsets=inv,
            match_count=n,
            full_obj_size=full_obj_size,
            full_obj_bytes=full_obj_bytes,
        )

    if error is not None:
        if service_unavailable(error):
            from rebrew.compiler.toolchain import CompilerNotOffered

            why = "" if isinstance(error, CompilerNotOffered) else " (service unavailable)"
            return _fail_compare_result("NOT_RUN", f"not run{why}: {error}", err=error)

        from rebrew.compiler.toolchain import ToolchainError

        if isinstance(error, ToolchainError):
            return _fail_compare_result("NOT_RUN", f"not run (toolchain): {error}", err=error)
    if msg and "EXTRACT_ERROR" in msg:
        return _fail_compare_result("EXTRACT_ERROR", msg, err=error)
    if obj_bytes is None or (msg and "COMPILE_ERROR" in msg):
        return _fail_compare_result("COMPILE_ERROR", msg, err=error)
    if msg and "MISSING" in msg:
        return _fail_compare_result(
            "MISSING_SIZE" if "SIZE" in msg else "MISSING_FILE",
            msg,
            obj=obj_bytes,
            reloc_list=relocs,
            err=None,
        )

    match_percent = 0.0
    delta = 0
    matching_bytes = 0
    # obj_bytes is non-None past the COMPILE_ERROR return above; the joint
    # guard keeps the type checker and a defensive caller aligned.
    if target_bytes is not None and obj_bytes is not None:
        target_len = len(target_bytes)
        mismatches, cmp_len = _count_compare_mismatches(target_bytes, obj_bytes, relocs)
        matching_bytes = cmp_len - mismatches
        match_percent = floored_match_percent(matching_bytes, target_len)
        # size_delta is the pre-truncation length diff callers pass for a
        # SIZE_MISMATCH; the abs() term covers untruncated calls. Count the
        # length diff once: max, not sum, or a truncated 10B-vs-5B compare
        # charged the 5 missing bytes twice (delta 11 for 1 diff + 5 missing).
        delta = max(abs(target_len - len(obj_bytes)), size_delta) + mismatches

    if (
        size_mismatch
        or (msg and "SIZE_MISMATCH" in msg)
        or len(target_bytes or b"") != len(obj_bytes)
    ):
        orig_cand = full_obj_size if full_obj_size is not None else len(obj_bytes or b"")
        orig_tgt = full_target_size if full_target_size is not None else len(target_bytes or b"")
        status: CompareStatus
        if obj_bytes is not None and orig_cand <= _STUB_BODY_MAX_BYTES and orig_tgt > orig_cand * 2:
            status = "STUB"
            msg = f"Built {byte_size(orig_cand)}, target {byte_size(orig_tgt)}"
        else:
            status = "SIZE_MISMATCH"
    else:
        status = classify_match_status(False, len(obj_bytes))
        if status == "NEAR_MATCHING" and msg and not msg.startswith("NEAR_MATCHING"):
            msg = f"{msg} - run 'rebrew match flags <file>' to try flag variants"
    if msg.startswith(UNCLASSIFIED_DIFF):
        msg = status + msg.removeprefix(UNCLASSIFIED_DIFF)

    return CompareResult(
        matched=False,
        status=status,
        match_percent=match_percent,
        delta=delta,
        obj_bytes=obj_bytes,
        reloc_offsets=relocs,
        message=msg,
        inv_reloc_offsets=inv,
        match_count=matching_bytes,
        full_obj_size=full_obj_size,
        full_obj_bytes=full_obj_bytes,
    )
