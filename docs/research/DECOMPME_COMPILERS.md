# decomp.me compiler fleet

Rebrew profiles and codegen probes for the decomp.me fleet, captured from the
decompme GitHub org on 2026-08-24 and probed in rounds 26 and 27. Supports
[codegen/RULES.md](../codegen/RULES.md) (J2, A2) and the per-version files.
Profile names follow the current [toolchain registry](../TOOLCHAIN.md).

## 1. Where the definitions live

On 2026-08-24 `https://decomp.me/api/*` returned a Cloudflare 403 challenge
and `api.decomp.me` did not resolve, so the compiler list came from the
`decompme` GitHub org:

- `decompme/compilers`: the fleet. `compilers/values.yaml` holds the
  definitions (234 entries, 226 distinct IDs in the snapshot; some IDs have
  several host-architecture entries).
- `decompme/decomp.me`: the site (Django backend, Next.js frontend).
  Routes mount at `/api/` from `site/backend/coreapp/urls.py`: `compilers`,
  `compiler`, `platform`, `library`, `search`, `stats`, `user`,
  `users/<slug>`, `healthz`, plus the section 4 scratch routes. Compiler
  objects: `site/backend/coreapp/compilers.py`. Display names:
  `site/frontend/src/lib/i18n/locales/en/compilers.json`.

## 2. Images

decomp.me, like rebrew, runs every compiler in Docker, but splits image
contents differently.

`template.py` (Jinja2) generates one Dockerfile per compiler from
`values.yaml` and the per-platform templates (`templates/win32/msvc.j2`,
`templates/common/default.j2`, `templates/ps1/psyq.j2`); generated files say
"Do not edit manually". Multi-stage build: an `alpine` stage downloads the
compiler tarball (for example `msvc6.0.tar.gz` from the OmniBlade/decomp.me releases)
and extracts it to `/compilers/<platform>/<id>`; a `scratch` `release` stage
copies only `/compilers`. The published image is a bare compiler tree with no
runtime; a GitHub Action pushes each to ghcr.io.

| | decomp.me | rebrew |
|---|---|---|
| Image contents | bare compiler tree (scratch stage) | compiler plus wine or DOSBox, baked in |
| win32 compilers run under | wibo, on the sandbox side (`WATCOM_CC = ${WIBO} wcc386.exe …`) | wine, inside the image entrypoint |
| Registry | ghcr.io | locally built `rebrew/msvc:*` |

Both mount the compiler dir as a drive (`Z:` on decomp.me). Rebrew mounts the
workdir and passes per-version `/I` include paths.

Watcom invocation (`compilers.py`): `wcc386.exe` under wibo with
`-zq -i="Z:${COMPILER_DIR}/h" -i="Z:${COMPILER_DIR}/h/nt"`: the compiler tree
is `Z:`, include paths explicit.

MSVC tarball sources: `OmniBlade/decomp.me` releases (`msvcwin9x/`),
`roblabla/MSVC-7.0-Portable`, `widberg/msvc8.0`: the same `cl` binaries the
rebrew probes use, so versions both fleets cover add no new compiler binary.

The fleets are independent builds of the same upstream binaries (archaic-msvc,
OmniBlade releases). Rebrew pins sources, sha256-checked at image build;
decomp.me pulls its own registry images. Nothing syncs them automatically.

## 3. ID mapping

Platforms in `values.yaml`: `win32`, `msdos`, `n64`, `gba`, `gc_wii`, `ps1`,
`ps2`, `n3ds`, `nds`, `android_x86`, `macosx`, `dreamcast`, `common`, and
others. The non-x86 set (MWCC/Metrowerks, ARM, console GCCs for
PS1/PS2/N64/GBA/NDS/3DS, clang 3.9-9.0, PPC MSVC) is outside the corpus.

| decomp.me id | Display name | Rebrew |
|---|---|---|
| `msvc4.0` | Microsoft Visual C/C++ 4.0 | `msvc-4.0` (outside the byte corpus) |
| `msvc4.1` | 4.1 | `msvc-4.1`. VC 4.1 and 2.0 agree on the early probe but differ on Probe29 `_bitf_get`. |
| `msvc4.2` | 4.2 | `msvc-4.2` (outside the byte corpus) |
| `msvc6.0` | 6.0 | `msvc-6.0` RTM, C1 build 8168 |
| `msvc6.3` | 6.0 SP3 | `msvc-6.0-sp3`, C1 build 8447 |
| `msvc6.4` | 6.0 SP4 | `msvc-6.0-sp4`, C1 build 8966 |
| `msvc6.5` | 6.0 SP5 | `msvc-6.0-sp5`, C1 build 8966 |
| `msvc6.5pp` | 6.0 SP5 w/ Processor Pack | `msvc-6.0-sp5-pp`. See below |
| `msvc6.6` | 6.0 SP6 | `msvc-6.0-sp6`, C1 build 9782 |
| `msvc7.0` | 7.0 .NET 2002 | `msvc-7.0`, `msvc-7.0-rtm` |
| `msvc7.1` | 7.1 .NET 2003 | `msvc-7.1` |
| `msvc8.0` | 8.0 | `msvc-8.0` RTM |
| `msvc8.0p` | 8.0 (Patched) | `msvc-8.0-portable` |
| `bcc2.0` / `bcc3.1` | Turbo C 2.0 / 3.1 | `borland-2.0-decompme`, `borland-3.1-decompme` |
| `wcc10.0a`, `wcc10.5`, `wcc10.5a`, `wcc10.6`, `wcc11.0` | Commercial Watcom | `watcom-10.0a`, `watcom-10.5`, `watcom-10.5a`, `watcom-10.6`, `watcom-11.0` |

Driver build: 12.00.8168 through SP3, 12.00.8804 from SP4. C1: 8168 RTM
through SP2, 8447 SP3, 8966 SP4 and SP5, 9782 SP6. The corpus measured SP1-SP6
codegen as byte-identical (rule J2); they differ in CRT and headers, not
instruction selection. Rebrew's SP rows are the codegen equivalent of those
IDs. Exception: the 7.0 SP1 memset shapes, an MSVC service pack, not a
decomp.me ID.

Rebrew profiles absent from the capture include MSVC 2.0, 5.0, 9.0, 10.0,
11.0, 12.0 Update 4, the 16-bit MSVC 1.0/1.5/1.52 line, Delphi 1.0, and MinGW
GCC. (Toolchain detection fingerprints Zig binaries, but no Zig compiler
profile is packaged.) decomp.me hosts MSVC up to 8.0 only.

### `msvc6.5pp` (Processor Pack)

`msvc6.5pp.tar.gz` is a separate tarball in the same OmniBlade release set;
the Processor Pack was Microsoft's free VC 6.0 add-on. Rebrew ships it as
`msvc-6.0-sp5-pp` (`rebrew/msvc:6.0-sp5-pp-win32`), built from
`archaic-msvc/msvc600_sp5_vcpp`. The pack replaces the code generator
(`c2.dll` 13.00.9044.0), adds MASM 6.15 (`ml.exe`), and installs
MMX/SSE/SSE2 intrinsic headers. See
[TOOLCHAIN.md](../TOOLCHAIN.md) ("VC6 + Processor Pack (msvc-6.0-sp5-pp)").

`cl.exe` stays 12.00.8804. `/O2` and `/O2 /G6` codegen matches stock SP5
byte for byte on the probe shapes, so the pack adds no corpus rows (rule J2,
[msvc-6.md](../codegen/msvc/msvc-6.md)). `/arch:SSE` and `/G7` fail with D4002;
`/G5`, `/G6`, `/QIfist` are accepted. SSE/SSE2 code comes from the pack's
intrinsics or from `.asm` via the shipped MASM. The `13.10.xxxx` compiler line
is VC 7.1, not this pack; SP6 removes the pack.

### `msvc8.0p` (patched 8.0)

A patched snapshot of VC 8.0 (VS2005, cl 14.00.50727) from `widberg/msvc8.0`:
`values.yaml` pins `msvc8.0` to commit
`d6c4aa208c8345c78a9f68ba6ef911ee94c6a6e1` and `msvc8.0p` to
`52c8293f8b8d6441c594cf096542290c17a4d70e`. Both are
`MSVCCompiler(id=…, cc=CL_WIN)` in `compilers.py`; only the packaged binaries
differ.

Probed codegen is ordinary VC 8 (FP reload dance `d9 5c 24 04 …`, `add eax,1`
for increment): no new corpus rows against rebrew's 8.0 RTM/SP1 ([msvc-8.md](../codegen/msvc/msvc-8.md), rule J2). Rebrew's
`msvc-8.0-portable` image uses the same patched commit.

### Commercial Watcom 10.x / 11.0

Rebrew lists each commercial version above plus a `-cxx` variant. The probes
ran the decomp.me tarballs under wibo (decomp.me's runner) and folded 35 rows
into the corpus under `watcom/<ver>` at `-otexan`
([open-watcom.md](../codegen/watcom/open-watcom.md), rule A2):

- `wcc386` lacks the `__fastcall` keyword (an Open Watcom keyword). The
  4-register convention is `#pragma aux parm [eax] [edx] [ebx] [ecx]`; the
  wrapper loads eax, edx, ebx, ecx (4th argument in ecx, not the stack),
  confirming Agner Fog table 5.
- 10.0a, 10.5, 10.5a, 10.6 are byte-identical across the probe set. 11.0 loads
  the `idiv` divisor into ecx (`b9 0a … f7 f9`) where 10.x uses ebx
  (`bb 0a … f7 fb`), and `idx7` swaps register roles.
- Division by 10: `cdq; idiv` signed, `xor edx,edx; div` unsigned. 32-bit FP
  functions clean their own stack (`ret 0x10` on a two-double function).
- 34 of the 35 commercial Watcom rows have no exact byte match outside that
  group; Watcom 11.0 `udiv10_` matches Open Watcom 2.0.
- The 10.5 tarball's 16-bit `wcc.exe` is a `binnt/wcc.exe` launcher stub
  referencing a missing `binw/wcc.exe`; the 16-bit commercial line needs
  other release tarballs.

## 4. Scratch API

decomp.me stores matching records as scratches, not under `/api/snippets`.
A scratch holds a user's `source_code`, `compiler` id, `compiler_flags`,
`platform`, `target_assembly`, and `score` / `max_score`.

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/scratch` | GET | list scratches (filterable, cursor-paginated) |
| `/api/scratch/<slug>` | GET | one scratch (full source, flags, score) |
| `/api/scratch/<slug>/compile` | POST | compile a scratch again |
| `/api/scratch` | POST | create a scratch |
| `/api/scratch-count` | GET | total count |

Filters (`filters/scratch.py`): `platform` (for example `win32`), `compiler`
(for example `msvc6.0`), `preset`, `has_owner`. Pagination (`pagination.py`) is
cursor-based: `page_size`, then the envelope's `next` field. Fields
(`models/scratch.py`): `slug`, `name`, `description`, `creation_time`,
`last_updated`, `compiler`, `platform`, `compiler_flags`, `diff_flags`,
`preset`, `target_assembly`, `source_code`, `score`, `max_score`, `family`,
`parent`, `owner`.

The local capture script walked the x86 compiler IDs, requested
`/api/scratch?platform=win32&compiler=<id>&page_size=50`, stored each page as
`snippets-x86/<id>_pN.json`, followed `next`, and flattened the pages into
`snippets-x86/all_snippets.json`. One page by hand:

```bash
curl -s -A "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0" \
  "https://decomp.me/api/scratch?platform=win32&compiler=msvc6.0&page_size=50"
```

The 2026-08-24 capture got the same 403 from `/api/scratch`,
`/api/scratch-count`, `/api/compilers`, and `/api/platform` with a browser
User-Agent. The capture notes list alternative routes:

1. A `cf_clearance` cookie from a real browser:
   `COOKIE='cf_clearance=…' ./scrape_snippets.sh`.
2. A self-hosted instance: `docker compose up` the scraped `site/` tree and
   point `BASE` at it; it also serves the DB seed. Use this for a large scrape.
3. Egress the challenge does not block. Unstable.

The script stops at the first 403 per compiler.

The live API was blocked as of the 2026-08-24 run, and no `snippets-x86/`
capture is committed. The x86-compatible snippets shipped in the repo source
are the frontend scratch-state fixtures and the backend tests' portable C. The
full corpus is in the database and needs one of the routes above.
