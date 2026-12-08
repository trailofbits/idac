# idac

[![version](https://img.shields.io/pypi/v/idac?color=blue)](https://pypi.org/project/idac/)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![status](https://img.shields.io/badge/status-alpha-orange)

The IDA Pro CLI built for agents and humans, powered by
[`ida-nexus`](https://github.com/HexRaysSA/ida-nexus). Run
`idac decompile "sub_08041337"` from any shell or agent against either a live IDA
session or a headless database.

> `idac` is in early alpha and actively developed. It is already useful day to day, but the CLI surface may still change between releases.

## Contents

- [Why idac](#why-idac)
- [Demo](#demo)
- [Quick start](#quick-start)
- [Requirements](#requirements)
- [Upgrading from 0.19](#upgrading-from-019)
- [How it works](#how-it-works)
- [Persistent Linux sessions](#persistent-linux-sessions)
- [Usage](#usage)
- [Highlights](#highlights)
- [Agent plugin](#agent-plugin)
- [Development](#development)
- [Credits](#credits)

## Why idac

- **Shell-native** — compose with pipes, `xargs`, `jq`, and your agent's existing
  tool-use loop. The CLI connects through Nexus; no separate MCP server is required.
- **Structured output** — use `-j` for JSON results.
- **Safe mutations** — supported mutations offer `preview`, which applies the change,
  captures the before/after, and restores it with IDA undo or an operation-specific rollback. Dry-run retypes,
  prototype changes, and other preview-capable edits before committing them.
- **Built for batches** — recover an entire class hierarchy, retype a hundred locals, or decompile every `Handler_*` in one invocation against a shared context.
- **Live or headless** — the same commands work against a running IDA GUI session,
  a saved `.i64`, or a binary that IDA can open. Select a path with `-c`, an exact
  running instance with `--instance`, or omit both when exactly one instance is ready.

## Demo

Run this from a regular shell against the fixture committed in this repo. Agents
using a per-command sandbox should first follow [Persistent Linux sessions](#persistent-linux-sessions):

```bash
idac decompilemany "CreateHandler_" --out-dir decomp/ \
  -c fixtures/idb/handler_hierarchy.i64
```

Every matching function is decompiled into its own `.c` file (named `<symbol>_0x<address>`) alongside a `manifest.json` index:

```
decomp/
├── CreateHandler_Text_0x100000588.c
├── CreateHandler_Stream_0x100000608.c
├── CreateHandler_Pack_0x100000688.c
└── manifest.json
```

The `.c` files hold the real Hex-Rays pseudocode:

```c
Handler *__cdecl CreateHandler_Text()
{
  Handler_Text *v1; // [xsp+8h] [xbp-18h]

  v1 = (Handler_Text *)operator new(0x38u);
  Handler_Text::Handler_Text(v1);
  return v1;
}
```

`manifest.json` records the exact address, symbol, and artifact paths for each function (abridged to one of three entries):

```json
{
  "ok": true,
  "pattern": "CreateHandler_",
  "out_dir": "decomp",
  "functions_total": 3,
  "functions_succeeded": 3,
  "functions_failed": 0,
  "functions": [
    {
      "identifier": "CreateHandler_Text",
      "name": "CreateHandler_Text",
      "address": "0x100000588",
      "ok": true,
      "chars": 175,
      "artifact_path": "decomp/CreateHandler_Text_0x100000588.c",
      "artifact_stem": "CreateHandler_Text_0x100000588",
      "artifacts": { "decompile": "decomp/CreateHandler_Text_0x100000588.c" }
    }
  ]
}
```

The same command works against a live GUI session — drop `-c` when it is the only
READY Nexus instance.

## Quick start

Install the CLI from [PyPI](https://pypi.org/project/idac/). For live desktop work,
install the matching GUI integration:

```bash
uv tool install idac         # installs the `idac` command on your PATH
idac setup gui               # GUI plugin matching the installed ida-nexus client
idac doctor                  # report local versions and check the IDA environment
```

Restart IDA or load the installed Nexus component, then rerun `idac doctor` and
`idac targets list --json`. Headless work does not require the GUI component.
From a regular shell, select an existing database or binary with `-c` to start a
managed worker. For Linux agents with per-command sandboxes, follow
[Persistent Linux sessions](#persistent-linux-sessions) before any database read or edit.

`ida-hcli>=0.29.0` is an `idac` runtime dependency. Setup and diagnostics
run it through `idac`'s Python environment; they do not require `uvx` or a
separately installed HCLI executable. Runtime dependencies use minimum versions;
`uv.lock` records the resolved versions for reproducible development installs.
`setup gui` selects the release matching the installed Nexus client and lets the
installer resolve ida-domain within the declared requirement.

To install the latest development version straight from git instead:

```bash
uv tool install git+https://github.com/trailofbits/idac.git
```

Talk to a live GUI session:

```bash
idac targets list --json
idac decompile "sub_08041337"
idac decompile "sub_08041337" --f5        # force a fresh Hex-Rays pass
idac decompile "sub_08041337" --instance "<record-id>"
```

Work headless against an existing database from a regular shell:

```bash
idac database show -c sample.i64
idac decompile "ExampleClass::method_1" -c sample.i64
```

To run from a checkout without installing globally, use `uv run idac --help`.
On Linux and Apple Silicon macOS, run the packaged CLI with `nix run . -- --help` or
check your configured IDA installation with `nix run . -- doctor`. The Nix package
uses the Python dependencies recorded in `uv.lock`.

## Requirements

- **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/).
- **IDA Pro 9.4+** with the **Hex-Rays decompiler** for `decompile`, `ctree`,
  and class recovery.
- A valid IDA license and an IDA Python environment on Python 3.11 or newer.
- `ida-nexus>=0.14.2` and `ida-domain>=0.6.0`, installed as dependencies of `idac`.
  Install the matching GUI component with
  `idac setup gui` when using a live GUI.
- Linux for persistent shared sessions opened with `idac database open`.

Run `idac doctor` to report CLI package versions, check the configured IDA version
through HCLI without starting IDA, and check the installed GUI
component, Nexus discovery, and the runtime inside every ready IDA instance.
When Codex or Claude is on `PATH`, it also compares installed `idac` Agent Plugin
versions with the CLI version and warns if they differ. Each optional agent check
has a two-second default timeout; `--timeout` overrides it.
Remote runtimes must satisfy the package requirements, and Nexus enforces protocol
compatibility. `idac` does not fall back to another backend.

## Upgrading from 0.19

The rewrite requires Python 3.11+ and IDA Pro 9.4+. Install the matching Nexus GUI
component with `idac setup gui` for live desktop work.

If uv's `exclude-newer` policy makes `ida-nexus>=0.14.2` unavailable, installation
fails during dependency resolution. Use a policy cutoff that admits the required
Nexus release before upgrading; the resolver cannot satisfy this dependency with
an older release.

Update existing commands and scripts as follows:

| Previous usage | Current usage |
|----------------|---------------|
| `-c db:sample.i64` | `-c sample.i64`; existing binary paths work too |
| `-c pid:1234`, `-c module:NAME`, or a bare module selector | `--instance RECORD_ID` from `idac targets list --json` |
| An `.idb` database | Convert it to `.i64` in IDA first |
| `misc plugin install` | `setup gui`, followed by restarting IDA or loading the Nexus component |
| `misc skill install` | Install the [Agent Plugin](#agent-plugin) through your client's marketplace |
| `idac docs` | Subcommand `--help` and `--full-help` |
| `targets cleanup` | Use `database close --instance RECORD_ID` for a persistent database opened by idac |
| `database save DESTINATION` | `database save` checkpoints the selected database; it accepts no destination path |
| `py exec --persist` | Combine dependent Python work in one invocation; each execution has a fresh namespace |

`targets list --json` returns Nexus records with `record_id`, `state`, `detail`,
`backend`, `pid`, `idb_path`, `exe_path`, `managed`, and `started_at`. Databases opened
with `database open` also report `session_status` and, when present, `session_error`.
Update scripts that read the old target fields. Omitted selectors require exactly one READY
instance, including managed headless workers. `-c` can attach to a matching GUI
database, so it does not guarantee headless execution.

Put target and timeout options on `batch` and `preview`, not on their child
commands. Successful headless mutations save automatically; batches keep earlier
successful changes even if a later step fails. GUI saves remain explicit. See
[How it works](#how-it-works) and [batch usage](#run-an-ordered-mutation-pass-with-batch)
for execution and journal behavior.

## How it works

Every IDA operation goes through the public ida-nexus Python API. `-c/--context PATH`
opens or attaches to an `.i64` or input binary. Nexus prefers a matching live GUI
database, reuses a matching managed worker, or starts a headless worker. Use
`--instance RECORD_ID` to attach to one exact record from `idac targets list`.

With neither selector, `idac` proceeds only when discovery finds exactly one READY
instance. Ambiguous, missing, blocked, disconnected, timed-out, or version-mismatched
targets fail explicitly. An operation is never retried on a different instance.

Headless opens wait for auto-analysis, and successful headless mutations save
automatically. Live GUI commands use the current analysis state and leave saving
explicit. Persistent Linux sessions support worker reuse across commands and agents.

Use `idac targets list --json` to inspect discovery records and `idac doctor` to
diagnose the local and remote runtime stack.

## Persistent Linux sessions

Keep `idac database open PATH --json` running as a foreground tool session, use
its record with `--instance`, and finish with `idac database close --instance RECORD_ID`.
The owner needs access to the IDA license. Use the same writable Nexus state directory
for the owner and every client (`IDA_NEXUS_STATE_DIR`).
The owner also closes automatically after five idle minutes (`--idle-timeout SECONDS`).
Active commands prevent expiry and renew the timer when they finish.
Forced termination of the tool session can bypass database cleanup.
If discovery reports `recovery_required`, close the exact record with
`idac database close --instance RECORD_ID --discard` before reopening it.

When upgrading from 0.20.0, close any remaining hosted sessions with the
[legacy host migration helper](plugins/idac/skills/idac/references/targets-and-backends.md#upgrading-hosted-sessions-from-0200)
before reopening their databases.

## Usage

Use `idac <command> --help` for one subcommand and `idac --full-help` for the complete CLI surface.

Spell long options in full. Use `--` before a positional value that starts with
a dash, for example `idac function list -- -helper`.

### Output

Most read commands default to `--format text`. Use `--format json` (or `-j`) or `--format jsonl` when parsing, and `-o/--out <path>` for large results. With `--out`, `stdout` stays empty and a short `stderr` summary reports the artifact path and result counts. Matching is case-sensitive by default; `--regex` treats the filter as a regular expression and `-i` makes it case-insensitive. `search bytes` and `search strings` require both `--timeout` and `--segment`.

## Highlights

### Preview a mutation before committing

`preview` is a wrapper that runs the real mutation and restores it with IDA undo or an operation-specific rollback, returning the before/after so you (or an agent) can verify the change first:

```bash
idac preview -o "/tmp/preview.json" \
  function prototype set "sub_08041337" \
  --decl "int __fastcall sub_08041337(void *ctx, const unsigned char *buf, unsigned int len)"
```

The wrapper owns the preview artifact. A wrapped command cannot set `--out`,
`--out-file`, or `--out-dir`; put `--out` on `preview` itself. Output paths are
also rejected when they alias the selected binary/database or any command input.
Put `-c`, `--instance`, and `--timeout` on the wrapper too; child commands cannot
override them.

Unfiltered type, struct, and enum lists can use the preview or batch wrapper's
`--out` to preserve their full results. File output checks use the selected
Nexus database and input paths, including GUI databases saved under another name.

### Recover C++ class hierarchies

Walk vtables, flattened layouts, and inheritance straight from the database:

```bash
idac type class list
idac type class hierarchy "ExampleClass"
idac type class show "ExampleDerived"          # flattened object layout
idac type class vtable "ExampleDerived" --runtime
```

### Decompile a whole family in one pass

Select by name filter or by reading exact identifiers from a file; emit one combined file or one `.c` per function plus a `manifest.json`:

```bash
idac decompilemany "Handler_" --out-dir "decomp/" -c sample.i64
idac decompilemany "Handler_.*" --regex --out-dir "decomp/" --disasm --ctree

printf '%s\n' main sub_401000 0x401234 > funcs.txt
idac decompilemany --functions-file "funcs.txt" --out-dir "decomp-exact/"
# Or use --out-file for one combined text file without a manifest.
```

Pass `--f5` after type or prototype changes so each function reflects the latest state. With `--out-dir`, the manifest records each function's `name`, exact `address`, and artifact paths. The manifest and every generated artifact must resolve to distinct output paths.

If you also write the command summary with `--out`, choose a different path from
the combined pseudocode file or any generated directory artifact.

For prototype edits that must retain the existing calling convention, use
`function prototype set --preserve-cc`. This preserves IDA's stored convention
when the declaration parser would otherwise normalize it. For `__usercall` and
`__userpurge`, it also preserves explicit argument locations by parameter position
and the return location. These custom-convention edits require the same parameter
count and parameter/return type sizes; supply explicit locations without the flag
when changing those. `type check` validates
dependent declarations together in a temporary type library, without importing
or replacing database types. Type imports preserve `#pragma` directives, including
structure packing, while removing comments, includes, and include guards. Changing
an existing local type requires `type declare --replace`; identical declarations
and references to existing types can be imported without it. A refused replacement
restores the entire import, including any new types declared in the same header.
`misc rename` is batch-safe, so related renames, prototype edits, comments, and
readbacks can share one Nexus session.

### Run an ordered mutation pass with batch

Run many subcommands against one shared context, leaving behind a stable ordered log. Batch files use one subcommand per line (drop the leading `idac`) and inherit the target (`-c` or `--instance`) and `--timeout` from the `batch` call. Child commands cannot set their own target or timeout because the wrapper owns one Nexus session for the entire run:

```bash
idac batch "recovery.idac" --out "/tmp/recovery_batch.json"
idac batch "recovery.idac" --lint --out "/tmp/recovery_batch_lint.json"
```

```text
# recovery.idac — run after support types exist locally
type check --decl-file "recovered_classes.h"
type declare --replace --decl-file "recovered_classes.h"
function prototype check "0x100000000" --decl "int __fastcall ExampleClass__parseHeader(ExampleClass *__hidden this, const unsigned __int8 *buf, unsigned int len)"
function prototype set "0x100000000" --decl "int __fastcall ExampleClass__parseHeader(ExampleClass *__hidden this, const unsigned __int8 *buf, unsigned int len)"
misc reanalyze "0x100000000"
function locals rename "0x100000000" 5 --new-name header_size
function locals rename "0x100000000" 6 --new-name record_type
```

Mutating batches require `--out` so the result log is preserved before any change runs. `batch --lint` parses child commands, resolves relative input paths, rejects unsupported batch commands, and warns on risky local selectors before execution. Lint reads regular files so it can check inputs without waiting for pipe writers. Setup commands are intentionally rejected from `batch`; `misc reanalyze` is batch-safe and belongs between type/prototype changes and local cleanup.

Batch parses the entire file before opening a target or writing its journal.
If any line has invalid syntax, both lint and execution report the affected line
numbers on stderr and stop. Once execution starts, `--fail-fast` controls
whether a failed command stops later lines.
Before dispatching the first command, `batch` writes a `pending` journal and checkpoints it after every line. It closes the shared Nexus session before replacing that journal with a terminal `ok`, `failed`, or `interrupted` record. Cancellation stops later commands. The journal identifies the interrupted stage and reports persistence as `unconfirmed` if session close failed. Ctrl-C returns 130. If publishing the terminal journal raises an I/O error or is interrupted, the batch tries once to record that failure. Only the journal write is repeated. If that write also fails, the CLI reports that the journal may be stale. A directory sync can fail after a terminal record has already become visible.

Mutating child commands use the wrapper artifact for their mutation log. Read-only children may also write a separate artifact with `--out`.

Child output paths cannot replace existing input files referenced by any batch
line. A read-only child can generate a new file for a later child to consume when
that file did not exist before the batch started. On subsequent runs, remove that
generated file or choose a new path before regenerating it.

Use `--fail-fast` when later steps depend on earlier ones or local selectors must
stop on the first miss. A batch does not roll back earlier successful mutations;
headless checkpoints survive a later failure or interruption.

### Address locals three ways

`function locals update/rename/retype` share one selector model — local name, numeric index, or canonical `local_id`. Prefer `--index` or `--local-id` for longer passes and after reanalysis, since names drift:

```bash
idac function locals rename "sub_08041337" "v12" --new-name "value_maybe"
idac function locals rename "sub_08041337" --index 3 --new-name "value_maybe"
idac function locals retype "sub_08041337" --local-id "stack(16)@0x100000460" --type "unsigned int"
idac function locals apply "sub_08041337" --json-file "locals-plan.json"
```

Read the canonical `local_id` with `idac function locals list --json`. Use `update` when one local needs both a better name and type in one pass, and `apply` when several locals in one function should be applied from one fresh locals snapshot.

### Escape hatch: raw IDAPython

When no first-class command fits, drop to IDAPython against the same target:

```bash
idac py exec --code "result = {'entry': hex(ida_ida.inf_get_start_ea())}"
```

Each execution uses a fresh namespace; `--persist` is no longer available. Use
`--script PATH` or `--stdin` for multiline code, and keep dependent work in one
invocation. Script contents are read locally and execute inside IDA with the local
filename as `__file__`. Assign JSON-native data to `result`; structured output
includes `result`, `result_repr`, `stdout`, and `stderr`. `py exec` is treated as
mutating for saving and cannot be previewed.

## Agent plugin

The [idac Agent Plugin](plugins/idac) ships the idac skill for operating the CLI
and working with IDA databases. Install it separately from the Python package.
With Codex, run:

```bash
codex plugin marketplace add trailofbits/idac
codex plugin add idac@idac
```

## Development

```bash
git clone https://github.com/trailofbits/idac.git
cd idac
uv sync          # project venv with an editable install; run via `uv run idac ...`
make test        # run tests
make check       # formatting checks + lint + test + audit
```

To put an `idac` on your PATH that tracks your checkout, install it as editable:

```bash
uv tool install -e .
```

Run `make` to list integration checks and fixture build targets. On Linux or Apple
Silicon macOS, enter `nix develop` to work with an editable install and the
development dependencies from `uv.lock`. The [TLA+ lifecycle model](docs/lifecycle/README.md)
includes a TLC runner and identifies the corresponding Python tests.

## Credits

Inspired by [@banteg's `bn` Binary Ninja CLI tool](https://github.com/banteg/bn).
Backend integration is provided by
[`ida-nexus`](https://github.com/HexRaysSA/ida-nexus).
Written by [Codex](https://openai.com/codex)/gpt-5.3-codex/gpt-5.4/gpt-5.5.
