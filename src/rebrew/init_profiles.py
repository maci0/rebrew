"""init_profiles.py — declarative data and profile policy for rebrew init.

Holds the new-project template, the per-profile compiler defaults, the
per-profile constraint blocks, and the family tables, plus the two merge
helpers that extend the packaged tables from the toolchain registry.  init.py
keeps the interactive wizard and the CLI and imports everything here.
"""

import re
import textwrap
import threading

DEFAULT_REBREW_TOML = """# rebrew project configuration
# This file defines the target binaries, source layout, compiler, and
# architecture so that every tool reads from a single source of truth.
#
# Multiple targets are supported.  Tools use project.default_target
# unless --target <name> is passed.

# ---------------------------------------------------------------------------
# Project-level settings
# ---------------------------------------------------------------------------

[project]
name = "{project_name}"
default_target = "{target_name}"   # target used when --target is not passed
jobs = {default_jobs}              # default parallelism for verify/batch/GA
# output_dir = "output"            # GA run output
# shared_dir = "src/shared"        # sources scanned for every target; "" disables

# Optional style rules for `rebrew lint` (W024-W027). All default to off;
# an unknown enum value fails at load (`lint_enum`).
# [project.lint]
# naming_convention = "snake_case" # snake_case | camelCase | none
# brace_style = "same_line"        # same_line | new_line | none
# indent_style = "spaces"          # spaces | tabs | none
# max_line_length = 200

# ---------------------------------------------------------------------------
# Target definitions
# ---------------------------------------------------------------------------

[targets."{target_name}"]
binary = "original/{binary_name}"
format = "__TARGET_FORMAT__"               # pe | elf | macho | ne | mz
arch = "__TARGET_ARCH__"               # any ARCH_PRESETS key: xtensa, x86_16, x86_32, x86_64, arm32, arm32-thumb, thumb, arm64, mips32, mips64, ppc32, ppc64, sh2, alpha, alpha64, ia64
reversed_dir = "src/{target_name}"   # directory containing reversed .c files
bin_dir = "bin/{target_name}"        # directory for extracted .bin files
source_ext = ".c"                      # source file extension (.c, .cpp, etc.)
module = "{module}"                  # metadata module (optional /* ADDRESS: SERVER 0x... */)
# ignored_symbols = []              # symbols to skip (ASM builtins etc.)

# Per-target cflags presets, keyed by module name, under the target's
# [compiler] sub-table (a bare [targets."…".cflags_presets] is misplaced).
# [targets."{target_name}".compiler.cflags_presets]
# GAME = "/O2 /Gd"

# Per-target compiler override (optional; falls back to global [compiler]).
# This is where a second toolchain goes: one [targets."…".compiler] table per
# target, not a [compiler.profiles.*] table, which the loader rejects as an
# unrecognized key.  Windows/DOS toolchains run ONLY through their docker
# image; leave the command/runner empty (the profile drives the image).  E.g.:
# [targets."{target_name}".compiler]
# profile = "msvc-6.0-sp6"

# ---------------------------------------------------------------------------
# Global compiler settings, shared across all targets
# ---------------------------------------------------------------------------

[compiler]
profile = "{compiler_profile}"
runner = "__COMPILER_RUNNER__"
command = "{compiler_command}"
includes = "{compiler_includes}"
libs = "{compiler_libs}"
cflags = "{cflags}"
base_cflags = "{base_cflags}"       # always-on flags prepended to every compile
timeout = {compile_timeout}          # compile subprocess timeout (seconds)

[compiler.cflags_presets]
GAME = "{cflags}"

# Optional LLM seeding for `rebrew match run --seed-llm`. Prefer env vars for the
# key so it is never committed: REBREW_LLM_ENDPOINT / REBREW_LLM_API_KEY.
# Optional model pin: REBREW_LLM_MODEL or [llm] model (default gpt-4o-mini-2024-07-18).
# Process call ceiling: REBREW_LLM_MAX_REQUESTS (default 32) stops --watch burn.
# [llm]
# endpoint = "https://api.example.com/v1"
# model = "gpt-4o-mini-2024-07-18"
# api_key = ""   # leave empty; set REBREW_LLM_API_KEY instead

# Per-directory overrides: rebrew-libraries.toml at a library root can
# declare toolchain + flags for a whole subtree; per-function TOOLCHAIN/CFLAGS
# metadata wins.  See the rebrew repo's docs/TOOLCHAIN.md.

# Compile-cache store. `backend` is any registered rebrew.cache_backends
# member; an unknown name fails at load rather than at the first compile.
# size_limit_mib is per-project (0 = the packaged 500 MiB default).
# [cache]
# backend = "diskcache"
# size_limit_mib = 500

# PE header values for byte-identical reconstruction; `rebrew build round-trip
# --fix-headers` patches them in. stack_commit must not exceed stack_reserve.
# [link]
# stack_reserve = 0x100000
# stack_commit = 0x1000
# tsaware = false
# linker_version = "6.0"
# os_version = "4.0"
# subsystem_version = "4.0"
"""


def _docker_profile(command: str, *, arch: str) -> dict[str, str]:
    """Docker-only profile: no runner/includes/libs (image supplies them)."""
    return {
        "runner": "",
        "command": command,
        "includes": "",
        "libs": "",
        "cflags": "-O2",
        "base_cflags": "",
        "format": "elf",
        "arch": arch,
        "lang": "C99",
    }


COMPILER_DEFAULTS: dict[str, dict[str, str]] = {
    "msvc-4.0": {
        "runner": "wine",
        "command": "wine tools/MSVC400/bin/cl.exe",
        "includes": "tools/MSVC400/include",
        "libs": "tools/MSVC400/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-4.2": {
        "runner": "wine",
        "command": "wine toolchain/msvc/4.2-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/4.2-win32/source/include",
        "libs": "toolchain/msvc/4.2-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-5.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/5.0-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/5.0-win32/source/include",
        "libs": "toolchain/msvc/5.0-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-win32/source/VC98/Bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-win32/source/VC98/Include",
        "libs": "toolchain/msvc/6.0-win32/source/VC98/Lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    # The "7.0-win32" dir/image holds the VC 7.0 RTM compiler (cl 13.00.9466),
    # the same source and Vc7/ layout as msvc-7.0-rtm; VC 7.1 is msvc-7.1.
    "msvc-7.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/7.0-win32/source/Vc7/bin/cl.exe",
        "includes": "toolchain/msvc/7.0-win32/source/Vc7/include",
        "libs": "toolchain/msvc/7.0-win32/source/Vc7/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-7.0-rtm": {
        "runner": "wine",
        "command": "wine toolchain/msvc/7.0-rtm-win32/source/Vc7/bin/cl.exe",
        "includes": "toolchain/msvc/7.0-rtm-win32/source/Vc7/include",
        "libs": "toolchain/msvc/7.0-rtm-win32/source/Vc7/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-7.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/7.0-sp1-win32/source/Vc7/bin/cl.exe",
        "includes": "toolchain/msvc/7.0-sp1-win32/source/Vc7/include",
        "libs": "toolchain/msvc/7.0-sp1-win32/source/Vc7/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-7.1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/7.1-win32/source/Vc7/bin/cl.exe",
        "includes": "toolchain/msvc/7.1-win32/source/Vc7/include",
        "libs": "toolchain/msvc/7.1-win32/source/Vc7/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-7.1-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/7.1-sp1-win32/source/Vc7/bin/cl.exe",
        "includes": "toolchain/msvc/7.1-sp1-win32/source/Vc7/include",
        "libs": "toolchain/msvc/7.1-sp1-win32/source/Vc7/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-8.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/8.0-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/8.0-win32/source/VC/include",
        "libs": "toolchain/msvc/8.0-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-8.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/8.0-sp1-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/8.0-sp1-win32/source/VC/include",
        "libs": "toolchain/msvc/8.0-sp1-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-9.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/9.0-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/9.0-win32/source/VC/include",
        "libs": "toolchain/msvc/9.0-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-10.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/10.0-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/10.0-win32/source/VC/include",
        "libs": "toolchain/msvc/10.0-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-10.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/10.0-sp1-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/10.0-sp1-win32/source/VC/include",
        "libs": "toolchain/msvc/10.0-sp1-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-2.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/2.0-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/2.0-win32/source/include",
        "libs": "toolchain/msvc/2.0-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-2.1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/2.1-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/2.1-win32/source/include",
        "libs": "toolchain/msvc/2.1-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-4.1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/4.1-win32/source/bin/CL.EXE",
        "includes": "toolchain/msvc/4.1-win32/source/include",
        "libs": "toolchain/msvc/4.1-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-5.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/5.0-sp1-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/5.0-sp1-win32/source/include",
        "libs": "toolchain/msvc/5.0-sp1-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-5.0-sp2": {
        "runner": "wine",
        "command": "wine toolchain/msvc/5.0-sp2-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/5.0-sp2-win32/source/include",
        "libs": "toolchain/msvc/5.0-sp2-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-5.0-sp3": {
        "runner": "wine",
        "command": "wine toolchain/msvc/5.0-sp3-win32/source/bin/cl.exe",
        "includes": "toolchain/msvc/5.0-sp3-win32/source/include",
        "libs": "toolchain/msvc/5.0-sp3-win32/source/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp1-win32/source/VC98/bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp1-win32/source/VC98/include",
        "libs": "toolchain/msvc/6.0-sp1-win32/source/VC98/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp2": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp2-win32/source/VC98/bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp2-win32/source/VC98/include",
        "libs": "toolchain/msvc/6.0-sp2-win32/source/VC98/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp3": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp3-win32/source/Bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp3-win32/source/Include",
        "libs": "",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp4": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp4-win32/source/VC98/bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp4-win32/source/VC98/include",
        "libs": "toolchain/msvc/6.0-sp4-win32/source/VC98/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp5": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp5-win32/source/VC98/Bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp5-win32/source/VC98/Include",
        "libs": "toolchain/msvc/6.0-sp5-win32/source/VC98/Lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp5-pp": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Include",
        "libs": "toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-6.0-sp6": {
        "runner": "wine",
        "command": "wine toolchain/msvc/6.0-sp6-win32/source/Bin/CL.EXE",
        "includes": "toolchain/msvc/6.0-sp6-win32/source/Include",
        "libs": "",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-9.0-sp1": {
        "runner": "wine",
        "command": "wine toolchain/msvc/9.0-sp1-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/9.0-sp1-win32/source/VC/include",
        "libs": "toolchain/msvc/9.0-sp1-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-11.0": {
        "runner": "wine",
        "command": "wine toolchain/msvc/11.0-win32/source/VC/bin/cl.exe",
        "includes": "toolchain/msvc/11.0-win32/source/VC/include",
        "libs": "toolchain/msvc/11.0-win32/source/VC/lib",
        "cflags": "/O2 /Gd",
        "base_cflags": "/nologo /c /MT",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-1.5": {
        "runner": "",
        "command": "toolchain/msvc/1.5-win16/source/BIN/CL.EXE",
        "includes": "toolchain/msvc/1.5-win16/source/INCLUDE",
        "libs": "toolchain/msvc/1.5-win16/source/LIB",
        "cflags": "/O1",
        "base_cflags": "/nologo /c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "msvc-1.0": {
        "runner": "",
        "command": "toolchain/msvc/1.0-win16/source/BIN/CL.EXE",
        "includes": "toolchain/msvc/1.0-win16/source/INCLUDE",
        "libs": "toolchain/msvc/1.0-win16/source/LIB",
        "cflags": "/O1",
        "base_cflags": "/nologo /c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "clang-18.1.8": _docker_profile("clang", arch="x86_64"),
    "clang-16.0.4": _docker_profile("clang", arch="x86_64"),
    "gcc-14.2.0": _docker_profile("gcc", arch="x86_64"),
    "gcc-12.3.0": _docker_profile("gcc", arch="x86_64"),
    "mingw-16.2.0": {**_docker_profile("i686-w64-mingw32-gcc", arch="x86_32"), "format": "pe"},
    "mingw-14.2.0": {**_docker_profile("i686-w64-mingw32-gcc", arch="x86_32"), "format": "pe"},
    "watcom-2.0-win32": {
        "runner": "",
        "command": "toolchain/watcom/2.0-win32/source/binl/wcc386",
        "includes": "toolchain/watcom/2.0-win32/source/h",
        "libs": "toolchain/watcom/2.0-win32/source/lib386",
        "cflags": "-zq -ot",
        "base_cflags": "",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "msvc-1.52": {
        "runner": "",
        "command": "toolchain/msvc/1.52-win16/source/BIN/CL.EXE",
        "includes": "toolchain/msvc/1.52-win16/source/INCLUDE",
        "libs": "toolchain/msvc/1.52-win16/source/LIB",
        "cflags": "/O1",
        "base_cflags": "/nologo /c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "borland-2.0": {
        "runner": "",
        "command": "toolchain/borland/2.0-win16/source/BIN/TCC.EXE",
        "includes": "toolchain/borland/2.0-win16/source/INCLUDE",
        "libs": "toolchain/borland/2.0-win16/source/LIB",
        "cflags": "",
        "base_cflags": "-c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "borland-3.1": {
        "runner": "",
        "command": "toolchain/borland/3.1-win16/source/BIN/TCC.EXE",
        "includes": "toolchain/borland/3.1-win16/source/INCLUDE",
        "libs": "toolchain/borland/3.1-win16/source/LIB",
        "cflags": "",
        "base_cflags": "-c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "borland-5.5": {
        "runner": "wine",
        "command": "wine toolchain/borland/5.5-win32/source/Bin/bcc32.exe",
        "includes": "toolchain/borland/5.5-win32/source/Include",
        "libs": "toolchain/borland/5.5-win32/source/Lib",
        "cflags": "-O2",
        "base_cflags": "-c",
        "format": "pe",
        "arch": "x86_32",
        "lang": "C89",
    },
    "delphi-1.0": {
        # Docker-only (rebrew/delphi:1.0-win16); the image check blanks
        # command/includes/libs and compile_ne stages DCC.CFG. Verdicts
        # compare the target spans of the whole-program build
        # (rebrew.compiler.delphi_compare), not per-function objects.
        "runner": "",
        "command": "",
        "includes": "",
        "libs": "",
        "cflags": "",
        "base_cflags": "",
        "format": "ne",
        "arch": "x86_16",
        "lang": "Object Pascal",
    },
    "watcom-2.0-win16": {
        "runner": "",
        "command": "toolchain/watcom/2.0-win32/source/binl/wcc",
        "includes": "toolchain/watcom/2.0-win32/source/h",
        "libs": "toolchain/watcom/2.0-win32/source/lib386",
        "cflags": "-bt=dos",
        "base_cflags": "-c",
        "format": "pe",
        "arch": "x86_16",
        "lang": "C89",
    },
    "ido-5.3": {
        "runner": "",
        "command": "",
        "includes": "",
        "libs": "",
        "cflags": "-O2",
        "base_cflags": "",
        "format": "elf",
        "arch": "mips32",
        "lang": "C89",
    },
    "ido-7.1": {
        "runner": "",
        "command": "",
        "includes": "",
        "libs": "",
        "cflags": "-O2",
        "base_cflags": "",
        "format": "elf",
        "arch": "mips32",
        "lang": "C89",
    },
}


def withdrawn_profile_reason(profile: str) -> str | None:
    """The registry's withdrawal reason for *profile*, or ``None`` when offered."""
    from rebrew.compiler.toolchain import TOOLCHAINS

    spec = TOOLCHAINS.get(profile)
    return spec.withdrawn or None if spec is not None else None


_profile_defaults_cache: tuple[object, dict[str, dict[str, str]]] | None = None
#: Serializes :func:`profile_defaults`' merge so concurrent first calls
#: (verify/GA workers, dashboard threads) publish one copy per registry
#: generation. The cache is shared read-only; callers get inner-dict copies.
_profile_defaults_lock = threading.Lock()


def _profile_defaults_cached() -> dict[str, dict[str, str]]:
    """Shared read-only defaults mapping for the current ``TOOLCHAINS`` generation."""
    global _profile_defaults_cache
    from rebrew.compiler.toolchain import TOOLCHAINS

    # Lock-free fast path: the pair is one tuple (no torn read), and a stale
    # TOOLCHAINS generation only costs a correct re-merge.
    cached = _profile_defaults_cache
    if cached is not None and cached[0] is TOOLCHAINS:
        return cached[1]
    with _profile_defaults_lock:
        cached = _profile_defaults_cache
        if cached is not None and cached[0] is TOOLCHAINS:
            return cached[1]
        # Copy inner dicts: a shallow ``dict(COMPILER_DEFAULTS)`` would share
        # those entries with the module table, so a later in-place edit of a
        # packaged default would poison every cached lookup.
        merged = {name: dict(entry) for name, entry in COMPILER_DEFAULTS.items()}
        for name, spec in TOOLCHAINS.items():
            if name in merged:
                continue
            posix = spec.flags_style == "posix"
            merged[name] = {
                "runner": "",
                "command": spec.binary if spec.image is None else "",
                "includes": "",
                "libs": "",
                "cflags": "-O2" if posix else "/O2 /Gd",
                "base_cflags": "" if posix else "/nologo /c",
                "format": "elf" if posix and spec.image is None else "pe",
                "arch": "x86_16" if spec.bits == 16 else "x86_32",
                "lang": "C99" if posix and not name.startswith("borland-") else "C89",
            }
        _profile_defaults_cache = (TOOLCHAINS, merged)
        return merged


def profile_defaults() -> dict[str, dict[str, str]]:
    """Defaults for every known profile: :data:`COMPILER_DEFAULTS` merged
    with registry-derived entries.

    Any ``TOOLCHAINS`` name without a hand-written entry (a plugin
    toolchain, or a future packaged profile) is synthesized from its spec
    (flags style drives cflags, ``bits = 16`` drives the arch), so every
    ``toolchain list`` name is accepted by ``init``/``cfg target set-compiler``.
    The binary is detection-corrected at write time when it is in place, so
    the synthesized format/arch only matter for empty projects.

    The merge runs once per toolchain-registry generation (keyed by the
    registry mapping's identity): 358 specs were re-synthesized on every
    lookup, and wizard/init paths call this several times per command.
    Callers that mutate the result would poison later callers, so each
    call returns fresh inner dicts.
    """
    return {name: dict(entry) for name, entry in _profile_defaults_cached().items()}


#: The arch the toolchain manifest names for each detected binary arch.
_MANIFEST_ARCHES = {
    "x86_16": "x86_16",
    "x86_32": "x86",
    "x86_64": "x86_64",
    "arm32": "arm",
    "arm64": "aarch64",
    "mips32": "mips",
    "mips64": "mips",
    "ppc32": "powerpc",
    "sh2": "sh2",
}
#: The binary formats of each manifest platform that does not link ELF.
_PLATFORM_FORMATS = {
    "macos": ("macho",),
    "msdos": ("mz", "ne"),
    "win16": ("mz", "ne"),
    "win32": ("pe",),
    "x360": ("pe",),
}


def profiles_for_binary(binary_format: str, arch: str) -> list[str]:
    """Offered profiles that build *arch* code for a *binary_format* binary.

    The target comes from the vendored toolchain manifest: the format in
    :func:`profile_defaults` is a placeholder for most profiles. A plugin
    toolchain has no manifest row, so only its bitness is checked.
    """
    from rebrew.compiler.toolchain import TOOLCHAINS
    from rebrew.compiler.toolchain_data import manifest_entry

    fitting = []
    for name in sorted(_profile_defaults_cached()):
        if withdrawn_profile_reason(name):
            continue
        entry = manifest_entry(name)
        if entry is None:
            spec = TOOLCHAINS.get(name)
            fits = spec is not None and (spec.bits == 16) == (arch == "x86_16")
        else:
            formats = _PLATFORM_FORMATS.get(entry["platform"], ("elf",))
            fits = entry["arch"] == _MANIFEST_ARCHES.get(arch) and binary_format in formats
        if fits:
            fitting.append(name)
    return fitting


def _version_order(name: str) -> list[tuple[int, str]]:
    """Sort key that puts ``msvc-6.0`` before ``msvc-10.0``."""
    return [(int(part), "") if part.isdigit() else (-1, part) for part in re.split(r"(\d+)", name)]


def profile_families_text(
    names: list[str], *, limit: int | None = None, width: int | None = None
) -> str:
    """One indented entry per compiler family in *names*, at most *limit* names each.

    *width* wraps an entry with its later lines set in further.
    """
    groups: dict[str, list[str]] = {}
    for name in sorted(names, key=_version_order):
        groups.setdefault(name.split("-", 1)[0], []).append(name)
    lines = []
    for family, members in sorted(groups.items()):
        shown = members if limit is None else members[:limit]
        more = len(members) - len(shown)
        line = f"  {family}: " + ", ".join(shown) + (f" and {more} more" if more else "")
        lines += _wrapped(line, width, indent=4)
    return "\n".join(lines)


def _wrapped(line: str, width: int | None, *, indent: int = 0) -> list[str]:
    if width is None:
        return [line]
    # A profile name has hyphens but must stay whole to be typed back.
    return textwrap.wrap(
        line, width, subsequent_indent=" " * indent, break_on_hyphens=False, break_long_words=False
    )


def profile_hint(answer: str, *, names: list[str] | None = None, width: int | None = None) -> str:
    """Profiles to try after an unknown compiler-profile answer.

    A prefix (``gcc``, ``msvc-6``) lists that family. A near miss
    (``msvc6``) lists the closest names. Anything else names the command that
    lists every profile, or lists the profiles that can build the binary when
    *names* gives them.
    """
    import difflib

    listed = names is not None
    names = sorted(names or _profile_defaults_cached())
    typed = answer.strip().lower()
    prefix = [name for name in names if typed and name.startswith(typed)]
    if prefix:
        prefix.sort(key=_version_order)
        return "\n".join(_wrapped("Matching profiles: " + ", ".join(prefix) + ".", width))
    close = difflib.get_close_matches(typed, names, n=8, cutoff=0.5)
    if close:
        return "\n".join(_wrapped("Closest profiles: " + ", ".join(close) + ".", width))
    if not listed:
        return "Run 'rebrew toolchain list' to see all."
    return "Known profiles:\n" + profile_families_text(names, width=width)


MSVC_CONSTRAINTS = """- **C89 only**: no `for(int i=...)`, declare all variables at block top
- **Comments in code**: use `/* */` (C89). Do not add a `// FUNCTION:` line; identity is a `MODULE.0xVA` row
- **Symbol decoration**: `_func` for `__cdecl`, `_func@N` for `__stdcall`
- **No `/GS`** (buffer security), no `__declspec(noinline)`
- **Execution**: CL.EXE/LINK.EXE use the pinned toolchain image via the configured docker, podman or experimental unshare backend; no host wine/wibo fallback"""

MSVC7_CONSTRAINTS = """- **C89 only**: no `for(int i=...)`, declare all variables at block top; `//` comments OK
- **Symbol decoration**: `_func` for `__cdecl`, `_func@N` for `__stdcall`
- **Buffer security**: off unless the build passed `/GS`, which has no off switch; no floating point model switch
- **Execution**: CL.EXE/LINK.EXE use the pinned toolchain image via the configured docker, podman or experimental unshare backend; no host wine/wibo fallback"""

MSVC8_CONSTRAINTS = """- **C89 only**: no `for(int i=...)`, declare all variables at block top; `//` comments OK
- **Symbol decoration**: `_func` for `__cdecl`, `_func@N` for `__stdcall`
- **Buffer security**: `/GS` is on by default; `/GS-` turns it off. `/fp:*` sets the floating point model
- **Execution**: CL.EXE/LINK.EXE use the pinned toolchain image via the configured docker, podman or experimental unshare backend; no host wine/wibo fallback"""

#: MSVC product versions whose constraint block is MSVC7_CONSTRAINTS (from
#: 8.0 on, MSVC8_CONSTRAINTS; before 7.0, MSVC_CONSTRAINTS).
MSVC7_FIRST, MSVC8_FIRST = 7, 8
#: ``msvc-ppc-<compiler version>`` profiles name the compiler, which is the
#: product version plus this (compiler 14.00 is product 8.0).
MSVC_COMPILER_PRODUCT_OFFSET = 6

GCC_CONSTRAINTS = """- **C99/C11**: standard modern C
- **Symbol decoration**: no leading underscore on Linux
- **ELF format**: use `objdump` / `readelf` for inspection"""

BORLAND_CONSTRAINTS = """- **C89-compatible C**: declare variables at block top; do not assume modern C syntax
- **Object format**: Borland OMF objects; honor the configured MZ, NE or PE target image format
- **ABI**: derive integer/pointer widths, symbol decoration and calling conventions from the configured target and compiled/native evidence
- **Options**: use the Borland flag dialect, not MSVC switches or GCC-only options
- **Execution**: use the pinned Borland toolchain image; no host wine/wibo fallback"""

DELPHI16_CONSTRAINTS = """- **Object Pascal**: Delphi 1.0 compiles Pascal, not C; there is no C source to write
- **Whole-program build**: `rebrew build delphi PROGRAM.DPR` runs DCC inside the Docker image; no host DOSBox fallback
- **Comparison scope**: `rebrew binary ne-compare` separates exact file/segment agreement from content overlap. Per-function verdicts compare the target span against the same segment and offset in a whole-program build; there is no per-function COFF object
- **Forms**: `rebrew binary forms` decodes supported Delphi 1 streams and verifies exact re-encoding; event names are evidence, not recovered bodies
- **Public API**: `rebrew.compiler.delphi16.compile_ne` preserves source bytes, current sibling units, switches and a same-invocation map"""


#: Packaged compiler family per profile for init's alignment warning
#: ("unknown" never warns); :func:`profile_families` extends it from the
#: registry to cover every `toolchain list` name.
PROFILE_FAMILIES: dict[str, frozenset[str]] = {
    "msvc-4.0": frozenset({"msvc"}),
    "msvc-4.2": frozenset({"msvc"}),
    "msvc-5.0": frozenset({"msvc"}),
    "msvc-6.0": frozenset({"msvc"}),
    "msvc-6.0-sp1": frozenset({"msvc"}),
    "msvc-6.0-sp2": frozenset({"msvc"}),
    "msvc-6.0-sp3": frozenset({"msvc"}),
    "msvc-6.0-sp4": frozenset({"msvc"}),
    "msvc-6.0-sp5": frozenset({"msvc"}),
    "msvc-6.0-sp5-pp": frozenset({"msvc"}),
    "msvc-6.0-sp6": frozenset({"msvc"}),
    "msvc-9.0-sp1": frozenset({"msvc"}),
    "msvc-11.0": frozenset({"msvc"}),
    "msvc-7.0": frozenset({"msvc"}),
    "msvc-1.52": frozenset({"msvc"}),
    "msvc-1.5": frozenset({"msvc"}),
    "msvc-1.0": frozenset({"msvc"}),
    "borland-5.5": frozenset({"borlandc"}),
    "borland-3.1": frozenset({"borlandc"}),
    "borland-2.0": frozenset({"borlandc"}),
    "delphi-1.0": frozenset({"delphi"}),
    "watcom-2.0-win16": frozenset({"watcom"}),
    "watcom-2.0-win32": frozenset({"watcom"}),
    "mingw-16.2.0": frozenset({"zig", "clang", "mingw"}),
    "mingw-14.2.0": frozenset({"zig", "clang", "mingw"}),
    "gcc-14.2.0": frozenset({"gcc", "clang", "icc"}),
    "gcc-12.3.0": frozenset({"gcc", "clang", "icc"}),
    "clang-18.1.8": frozenset({"gcc", "clang", "icc"}),
    "clang-16.0.4": frozenset({"gcc", "clang", "icc"}),
    "ido-5.3": frozenset({"ido"}),
    "ido-7.1": frozenset({"ido"}),
}


_profile_families_cache: tuple[object, object, dict[str, frozenset[str]]] | None = None
_profile_families_lock = threading.Lock()


def profile_families() -> dict[str, frozenset[str]]:
    """Expected detection families per profile: the packaged table plus the
    registry.

    Any ``TOOLCHAINS`` name missing from :data:`PROFILE_FAMILIES` (a plugin
    toolchain, or a future packaged profile) joins with the detection
    families its name is compatible with (inverted
    ``detection_tables().profile_compat``) plus its own spec family: an
    uncovered profile otherwise skips the alignment warning entirely, silently
    onboarding the wrong compiler.
    """
    global _profile_families_cache
    # One reference per registry: `from ... import TOOLCHAINS` would pin a
    # generation and pair it with the compat table of another.
    from rebrew import toolchain_detect
    from rebrew.compiler.toolchain import registry_snapshot

    toolchains, _origins = registry_snapshot()
    tables_ref = toolchain_detect.DETECTION_TABLES
    cached = _profile_families_cache
    if cached is not None and cached[0] is toolchains and cached[1] is tables_ref:
        return dict(cached[2])
    with _profile_families_lock:
        cached = _profile_families_cache
        if cached is not None and cached[0] is toolchains and cached[1] is tables_ref:
            return dict(cached[2])
        compat = toolchain_detect.detection_tables().profile_compat
        merged = dict(PROFILE_FAMILIES)
        compat_of: dict[str, set[str]] = {}
        for family, profiles in compat.items():
            if not profiles:
                continue
            for p in profiles:
                compat_of.setdefault(p, set()).add(family)
        for name, spec in toolchains.items():
            if name in merged:
                continue
            compat_fams = compat_of.get(name)
            merged[name] = (
                frozenset((*compat_fams, spec.family)) if compat_fams else frozenset((spec.family,))
            )
        _profile_families_cache = (toolchains, tables_ref, merged)
        return dict(merged)


#: Opposite profile to suggest when the detection contradicts the choice.
FAMILY_COUNTERPART: dict[str, str] = {
    "zig": "mingw-16.2.0",
    "clang": "mingw-16.2.0",
    "mingw": "mingw-16.2.0",
    "msvc": "msvc-6.0",
    "watcom": "watcom-2.0-win32",
    "borlandc": "borland-5.5",
    "delphi": "delphi-1.0",
    "symantec": "borland-5.5",  # Digital Mars, closest free match
    "zortech": "borland-5.5",
}
