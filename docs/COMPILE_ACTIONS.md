# Compile actions

A build launcher can offer Rebrew's compiles to its own workers or cache. It
sets `REBREW_ACTION_SOCKET` for the command it wraps. Rebrew then describes each
eligible compile completely and asks the launcher (the *accelerator*) to run it.
The project configuration does not change, and `unshare` stays the backend: it
runs every compile that is not offered, is declined, or does not come back as a
complete success.

Version 1 is a draft until a release contains it.

## What is offered

An action is offered when all of these hold:

- The backend is `unshare` and the profile is a 32-bit MSVC image profile.
- The compile comes from the CMake driver (`rebrew build driver cl`) or from a
  local compile of `verify`, `test` or another command, single or batched.
- No cache answered first. Accepted objects enter the same caches as native ones.
- The command has `/c` and only flags that cannot read or write an undeclared
  file. `/Zi`, `/ZI`, `/Gm`, `/Gi`, `/Y*`, listings, preprocessing and unknown
  flags stay native, as does a CMake compile with a response file.
- The include scan accounts for every file. Computed includes, `#import`,
  `include_alias`, symlinked inputs and headers found only in an unsearched part
  of the image stay native.

LINK, LIB, RC and Borland tools are never offered.

## Transport

`REBREW_ACTION_SOCKET` is the absolute path of a `SOCK_STREAM` Unix socket owned
by the same user (checked with `SO_PEERCRED`). Each action uses one connection:
one request line, one response line, both JSON in UTF-8 ending in a newline.
A request is at most 4 MiB, a response 64 MiB.

Rebrew connects within 1 second, then waits for the response up to the action's
timeout. It closes the connection when it stops waiting or is interrupted: treat
end of file as cancellation. Decline at once when no worker is free. The native
run starts only after the decline, with its full timeout.

Concurrency is that of the build: one connection per compile in progress. A
connection that closes without a request means the compile was not eligible.

## Request

```json
{
  "protocol": "rebrew-compile-action",
  "version": 1,
  "toolchain": "msvc-6.0-sp5",
  "image": "sha256:<64 hex>",
  "runner": "wine",
  "argv": ["/usr/bin/wine", "/opt/msvc6.0-sp5/VC98/Bin/CL.EXE", "/c", "..."],
  "env": {"HOME": "/home/rebrew", "INCLUDE": "Z:\\opt\\...", "...": "..."},
  "cwd": "/home/dev/project/build",
  "project_root": "/home/dev/project",
  "timeout_ms": 3600000,
  "inputs": {
    "/home/dev/project/a.c": {
      "host": "/home/dev/project/a.c", "sha256": "<64 hex>", "size": 120
    }
  },
  "directories": ["/home/dev/project/build", "/home/dev/project/include"],
  "outputs": ["/home/dev/project/build/a.obj"]
}
```

| Field | Meaning |
|---|---|
| `toolchain` | Profile name, for logs and image lookup |
| `image` | Immutable ID of the image that must run the action |
| `runner` | PE loader: `wine`, `wibo` or `zine`. `argv` and `env` already select it |
| `argv` | Exact guest command, starting with an absolute executable |
| `env` | Complete guest environment, image variables included |
| `cwd` | Guest working directory: `/work` for `verify` and `test`, the CMake build directory for the driver |
| `project_root` | CMake driver only: guest path of the one writable mount, the project at its own path. `cwd` and every path in `inputs`, `directories` and `outputs` are at or below it. Do not infer or rewrite it: CL records these paths. Absent for `/work` actions |
| `inputs` | Guest path to host path, SHA-256 and size. One host file can have several guest paths |
| `directories` | Guest directories that must exist, empty or not |
| `outputs` | Guest paths the compile writes, each `.obj` |

`inputs` lists every project file the compile can read, and the image supplies
the rest. Read `host` while the request is open and check its digest. Do not
search for further files: a path absent from `inputs` and the image must be
absent in the guest.

Ignore unknown request fields. An incompatible change raises `version`.

## Running an action

Use the isolation of the `unshare` backend: the image's root, no network, UID
1000, a private Wine prefix at `/opt/wineprefix`, private `/home/rebrew` and
`/tmp`, and nothing from the host but the inputs. Place inputs and output
directories at their guest paths. CL records these paths in objects, so do not
remap them.

## Response

Decline:

```json
{"version": 1, "decision": "local", "reason": "no free worker"}
```

Result:

```json
{
  "version": 1,
  "decision": "executed",
  "image": "sha256:<the requested image>",
  "exit_code": 0,
  "stdout": "a.c\r\n",
  "stderr": "",
  "outputs": {
    "/home/dev/project/build/a.obj": {"data": "<base64>", "sha256": "<64 hex>"}
  }
}
```

`stdout` and `stderr` are the tool's own streams, kept separate and unedited,
decoded as UTF-8 with replacement. Rebrew uses a result only if `exit_code` is 0,
`image` matches, `outputs` holds exactly the declared paths with nonempty data
and matching digests, and the inputs have not changed. It then writes the objects
and prints the streams as for a native run.

Send a failed compile's result or a decline; Rebrew treats them alike and
compiles again natively, so error text and exit status always come from the
native run. The logger `rebrew.compiler.action` records the reason at debug level.

## Worker command

`rebrew toolchain execute-action` runs one action on a machine that has Rebrew
and the prepared image. A launcher can start it on a worker of its choice. It
reads one request line from stdin and writes one response line to stdout, then
exits 0 for either decision. A failed compile is `executed` with its exit code.

The request is the one above, except that each input carries its bytes in place
of a host path:

```json
"inputs": {"/work/a.c": {"sha256": "<64 hex>", "size": 120, "data": "<base64>"}}
```

The command declines an action unless all of these hold:

- `cwd` is `/work` without a `project_root`, or a declared directory at or below
  `project_root` with every other path. The root must not exist in the image,
  pass through one of its links or overlap a path the sandbox provides.
- `toolchain` is a 32-bit MSVC image profile whose recorded image is `image`.
  Prepare it beforehand; the command never fetches one.
- `runner`, the start of `argv` and every `env` entry equal what this Rebrew
  would use, so client and worker need the same profile definition and settings.
- The arguments are compile-only and `outputs` are the objects they name, for a
  `/work` action directly in `/work`. A response file must be an input in `/work`
  with one unquoted argument per line; a project action has none.
- Every input matches its size and digest.

A project is written to a private directory of the worker and appears at
`project_root` only inside the sandbox; nothing at that path on the worker is
created or read. In a `/work` action, inputs outside `/work`, such as shared
headers, are mounted read-only at their guest paths; such a mount point must not
exist in the image or overlap a path the sandbox provides.

| Limit | Value |
|---|---|
| Request line | 32 MiB |
| Inputs | 1 to 4096, each 8 MiB decoded |
| Directories | 4096 |
| Outputs | 1 to 64, 40 MiB decoded in total |
| `argv` | 2 to 4096 items of 32768 characters |
| `env` | 64 entries of 32768 characters |
| Guest path | 4096 characters, 255 bytes per component, without `\`, `:` or `,` |
| Mounts outside `/work` | 64 |
| `timeout_ms` | 1 to 3600000, applied in whole seconds |

To cancel, send SIGTERM or SIGHUP or close the reader of its stdout. The command
stops the compile, removes its scratch directory and exits with 128 plus the
signal number. Closing stdin after the request does not cancel.

## Trust

The accelerator is trusted like the compiler: Rebrew cannot tell a wrong object
from a right one, and accepted objects enter the compile cache and `verify`
verdicts. Host paths and the digests of project files are visible to it, and it
can read the listed files. Whether it sends them to another machine is its own
policy.

The worker command trusts its caller to choose what is compiled, and limits what
a request can reach: the sandbox sees the image and the request's own files, has
no network, and cannot select another image, program or environment.
