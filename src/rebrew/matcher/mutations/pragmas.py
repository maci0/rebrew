"""pragmas.py — identifier-level `#pragma` mutation operators.

MSVC6 codegen-control pragmas (optimize/intrinsic/check_stack/auto_inline)
inserted or removed around a function to shift register allocation and
inlining decisions.
"""

from __future__ import annotations

import re
lazy import random

#: ``#pragma optimize`` letters (MSVC 6+): a = assume no aliasing, g = global
#: optimizations, s/t = favor size/speed, y = frame-pointer omission; empty
#: turns everything off (or, with on, resets to the /O baseline).
# ``\r?`` before ``$``: under MULTILINE on CRLF sources ``$`` sits between
# ``\r`` and ``\n`` and ``[ \t]*`` cannot consume the CR (same trap as
# ``cross_import._MARKER_RE``). Without it add/remove pragma ops miss an
# existing wrapper and double-insert or leave stale lines.
_OPTIMIZE_PRAGMA_RE = re.compile(
    r'^[ \t]*#pragma[ \t]+optimize\(\s*"[agsty]*"\s*,\s*(?:on|off)\s*\)[ \t]*\r?$', re.MULTILINE
)

#: MSVC library functions with intrinsic forms that change codegen when
#: inlined (memcpy → rep movs, memset → rep stos, strlen → repne scasb …).
_INTRINSIC_PRAGMA_SET = (
    "memcmp",
    "memcpy",
    "memset",
    "strcmp",
    "strcpy",
    "strlen",
    "abs",
    "labs",
    "fabs",
)

_INTRINSIC_PRAGMA_LINE = f"#pragma intrinsic({', '.join(_INTRINSIC_PRAGMA_SET)})\n"

_INTRINSIC_PRAGMA_RE = re.compile(r"^[ \t]*#pragma[ \t]+intrinsic\([^)]*\)[ \t]*\r?$", re.MULTILINE)

_CHECK_STACK_PRAGMA_RE = re.compile(
    r"^[ \t]*#pragma[ \t]+check_stack\(\s*off\s*\)[ \t]*\r?$", re.MULTILINE
)


def mut_add_optimize_pragma(s: str, rng: random.Random) -> str | None:
    """Wrap the function in ``#pragma optimize("X", on|off)`` … ``("", on)``.

    ``#pragma optimize("", off)`` is the classic binary-matching lever: it
    disables all of a/g/s/t/y, forcing the unoptimized full-stack-frame layout
    (complete prologue, every local on the stack) that many original builds
    exhibit.  The other letters target one aspect each: ``"a"`` on drops the
    aliasing assumption, which lets the scheduler move a load across a store to
    the same object and is the only lever for a transposed field read/write
    pair; ``"y"`` off keeps the frame pointer, ``"g"`` off disables global
    optimizations, ``"s"``/``"t"`` on favor size/speed.  The closing
    ``("", on)`` resets to the /O-specified baseline.  No-op when a wrapper is
    already present.
    """
    if "#pragma" in s and _OPTIMIZE_PRAGMA_RE.search(s):
        return None
    letter = rng.choice(("", "y", "g", "s", "t", "a"))
    mode = "on" if letter in ("s", "t", "a") else "off"
    return f'#pragma optimize("{letter}", {mode})\n{s}\n#pragma optimize("", on)\n'


def mut_remove_optimize_pragma(s: str, _rng: random.Random) -> str | None:
    """Strip an existing ``#pragma optimize(...)`` wrapper (opening + reset)."""
    if "#pragma" not in s or not _OPTIMIZE_PRAGMA_RE.search(s):
        return None
    return _OPTIMIZE_PRAGMA_RE.sub("", s) or None


def mut_add_intrinsic_pragma(s: str, _rng: random.Random) -> str | None:
    """Insert ``#pragma intrinsic(<crt fns>)`` before the function.

    With /Oi (included in /O2, /Ox, /O1) the listed library calls become
    inline instructions (memcpy → rep movs, memset → rep stos, strlen →
    repne scasb …) — a codegen lever for functions whose original was
    compiled with intrinsics.  Harmless for functions that call none of
    them.  No-op when already present.
    """
    if "#pragma" in s and _INTRINSIC_PRAGMA_RE.search(s):
        return None
    return f"{_INTRINSIC_PRAGMA_LINE}{s}\n"


def mut_remove_intrinsic_pragma(s: str, _rng: random.Random) -> str | None:
    """Strip an existing ``#pragma intrinsic(...)`` line."""
    if "#pragma" not in s or not _INTRINSIC_PRAGMA_RE.search(s):
        return None
    return _INTRINSIC_PRAGMA_RE.sub("", s) or None


#: The identity marker. A directive between it and the definition hides the
#: function from the anchor scan, so pragma mutations insert *before* the
#: anchor, not at file top.
_ADDRESS_ANCHOR_RE = re.compile(
    r"^(?P<indent>[ \t]*)/\*[ \t]*ADDRESS:[^*]*\*/[ \t]*\r?$", re.MULTILINE
)


def _before_anchor(source: str, inserted: str) -> str:
    """*source* with *inserted* placed before the first ADDRESS anchor line.

    The anchor parser binds each ADDRESS comment to the next declaration,
    skipping blank lines only; a directive between the anchor and its definition
    leaves a dangling anchor and the mutation becomes unmeasurable. Pragma
    levers therefore go above the anchor block (directives before the comment
    are irrelevant to the binding), or at the top when the file has no anchor.
    """
    if "ADDRESS:" not in source:
        return inserted + source
    first = _ADDRESS_ANCHOR_RE.search(source)
    if first is None:
        return inserted + source
    return source[: first.start()] + inserted + source[first.start() :]


def mut_toggle_check_stack_pragma(s: str, _rng: random.Random) -> str | None:
    """Toggle ``#pragma check_stack(off)`` — suppresses /Gs stack probes.

    A target function with a large stack frame compiled WITHOUT probes needs
    the pragma; one with probes (or a small frame) does not.
    """
    if "#pragma" in s and _CHECK_STACK_PRAGMA_RE.search(s):
        return _CHECK_STACK_PRAGMA_RE.sub("", s) or None
    return _before_anchor(s, "#pragma check_stack(off)\n") + "\n"


_AUTO_INLINE_PRAGMA_RE = re.compile(
    r"^[ \t]*#pragma[ \t]+auto_inline\(\s*(?:on|off)\s*\)[ \t]*\r?$", re.MULTILINE
)


def mut_add_auto_inline_pragma(s: str, _rng: random.Random) -> str | None:
    """Wrap the function in ``#pragma auto_inline(off)`` … ``#pragma auto_inline(on)``.

    ``auto_inline(off)`` stops MSVC from automatically inlining functions
    **defined after the pragma** into their callers.  In the usual
    single-function compile the target has no callers, so the lever only
    bites when the same TU defines helper stubs the function calls (the
    classic DllMain shape: an entry point plus ``sub_XXXX`` shims) —
    without it MSVC inlines the helpers into the target, with it the
    calls stay ``call`` instructions.  The closing ``auto_inline(on)``
    restores auto-inlining for any following code.  No-op when a wrapper
    is already present.
    """
    if "#pragma" in s and _AUTO_INLINE_PRAGMA_RE.search(s):
        return None
    return _before_anchor(s, "#pragma auto_inline(off)\n") + "\n#pragma auto_inline(on)\n"


def mut_remove_auto_inline_pragma(s: str, _rng: random.Random) -> str | None:
    """Strip an existing ``#pragma auto_inline(...)`` wrapper (open + close)."""
    if "#pragma" not in s or not _AUTO_INLINE_PRAGMA_RE.search(s):
        return None
    return _AUTO_INLINE_PRAGMA_RE.sub("", s) or None
