# Nexus Targets and Contexts

Read this when choosing a live GUI or headless context, opening a binary, or resolving
Nexus discovery state.

Every `idac` operation uses the public ida-nexus API. The supported stack is Python
3.11+, IDA 9.4+, `ida-nexus>=0.14.2`, and `ida-domain>=0.6.0`.
There is no alternate execution path when discovery, startup, analysis, or execution
fails.

## Select by path

Use `-c/--context PATH` with an `.i64` database or a binary that IDA can open.
Pass the path directly; legacy `db:` locators are no longer accepted:

```bash
idac database show -c sample.i64 --json
idac decompile "sub_08041337" -c sample.i64 --f5
idac database show -c /path/to/firmware.bin --json
idac decompile "main" -c /path/to/firmware.bin --f5
```

Nexus resolves the path to a matching live GUI database when available, otherwise to a
matching managed worker, and otherwise starts a managed headless worker. Binary input
uses the corresponding `.i64` database identity. Only `.i64` database files are
accepted.

Headless starts enable auto-analysis and wait for completion before the requested
operation runs. This can take a long time for a first import, so choose an explicit,
deliberate `--timeout` when the Nexus defaults may be too short. Live GUI attachment
uses the current analysis state and does not force analysis.

For source-level entry behavior, prefer `main_ea` from `database show --json`. If IDA
cannot determine `main`, use `start_ea`, `entry_ea`, or an address from
`function list --json`. If a raw input requires an interactive loader or architecture
choice, import it in IDA first, make the choice there, and save an `.i64`.

## Select a running instance

Exact Nexus record IDs replace `pid:`, `module:`, and bare module-name selectors.
List discovery records, then pass the exact `record_id`:

```bash
idac targets list --json
idac decompile "sub_08041337" --instance "<record-id>"
```

`--instance` selects one READY record exactly; it does not perform fuzzy matching.
`targets list` reports `record_id`, `state`, `detail`, `backend`, `pid`, `idb_path`,
`exe_path`, `managed`, and `started_at`. The backend field is descriptive; users do not
choose it independently of the record.

If an exact record is missing or not READY, the command fails and reports discovery
state. It never attaches to a different record.

## Omitted context

With neither `-c` nor `--instance`, `idac` attaches only when discovery returns exactly
one READY Nexus instance:

```bash
idac decompile "sub_08041337"
```

Zero READY instances is an error. Multiple READY instances is also an error; select one
with `--instance` or select a database/input with `-c`.

`-c` and `--instance` are mutually exclusive. Either can appear before the command or
on a context-aware subcommand; a command-local option overrides an inherited root
option. `--timeout` supplies an explicit deadline for Nexus startup, headless analysis,
compatibility checks, and remote operation execution. It does not bound database save
or session finalization. Without it, remote execution receives no explicit idac
deadline; headless analysis alone falls back to 120 seconds.

## Saves and worker lifetime

One top-level invocation owns one Nexus lease. `batch`, previews, and
`decompilemany` reuse that context for all child work.

Selecting a path opens or attaches automatically. For a persistent shared session,
use `database open PATH` outside the command sandbox, then use its record ID for
ordinary commands and `database close --instance RECORD_ID` when all agents finish.
Closing an individual command releases its lease; it does not close the shared
database. `database save` checkpoints the selected database and accepts no destination.

`batch` and `preview` own the target and timeout for that lease. Put `-c`,
`--instance`, and `--timeout` on the wrapper; child commands that specify any of
those options are rejected. The wrapper timeout is inherited for child validation,
including commands that require an explicit timeout.

- An ordinary released managed headless worker remains available for five idle
  minutes, provided its hosting process environment survives the command. This
  does not protect a worker launched inside a per-command sandbox.
- A successful headless mutation is checkpointed before the next remote request or
  before the lease is released. If a later batch step fails or is interrupted,
  earlier successful mutations remain on disk.
- A successful mutation preview restores the database. A failed mutation preview
  requires headless recovery. Standalone sessions attempt discard and hosted
  sessions enter `recovery_required`.
- Live GUI mutations stay in the current IDA session without an automatic save. Run
  `idac database save --instance "<record-id>"` or select its path explicitly when a
  checkpoint is desired.
- After a failed GUI mutation preview or interrupted GUI mutation, idac releases
  without saving and reports that the in-memory state is uncertain. Inspect or
  undo the changes in IDA before an explicit save.
- If a mutation reply is missing or unusable, or IDA reports that rollback failed,
  headless sessions require recovery.
  Standalone sessions attempt discard and hosted sessions enter `recovery_required`.
  In a GUI session, inspect the in-memory database before saving.
- A failed headless save requires recovery. The save may have reached disk before
  the failure, so reread the database from a fresh worker after confirming the
  original worker has closed.
- Ctrl-C exits 130 without a traceback. For an interrupted headless mutation, idac
  attempts discard on the exact worker with a confirmation deadline. The provider
  uses its own socket timeout, so an in-flight call may return after that deadline.
  Late confirmation is retained for recovery and reported as a timeout. The diagnostic
  identifies the worker if discard remains unconfirmed. Confirming a discard after
  a lost reply requires a matching fingerprint from an existing packed database.
- A failed or interrupted mutating operation, including arbitrary `py exec`, may have
  changed IDA before the error arrived. idac does not retry it. Settled remote
  failures such as a Nexus timeout can be checkpointed for headless sessions.
  Failed rollback and local Ctrl-C follow the recovery rules above. Reread the
  affected state before continuing.

## Shared hosted sessions (Linux)

Use a host-owned session when several agents need the same headless database, or
when the agent runner kills child processes at the end of each tool call. Even a
read-only `-c PATH` command may launch a worker. `nohup`, `&`, and a new process
session do not establish a lifetime outside a Linux command sandbox.

1. Keep `idac database open /path/to/database.i64 --json` running in a foreground
   tool session **outside** the command sandbox. In Codex, first check existing trusted rules in `~/.codex/rules/`
   (or `$CODEX_HOME/rules/`) and the project's trusted `.codex/rules/` layer.
   An `allow` rule matching `idac database open` already authorizes execution
   outside the sandbox. Invoke that exact prefix directly as a standalone command,
   without shell assignments, substitutions, or redirections that prevent rule
   matching. Check `$CODEX_HOME/rules/` (default `~/.codex/rules/`) as well as the
   repository's `.codex/rules/`; a rule can be loaded from either location.
   No new escalation request is needed, even when interactive approvals
   are unavailable. See [Codex command rules](https://developers.openai.com/codex/rules/).
   Without an existing rule, request `sandbox_permissions="require_escalated"`
   when the command tool supports it, explaining that IDA must survive individual
   tool calls. Follow the configured approval policy; do not create permission
   rules yourself. This skill does not grant execution permission. When neither
   route is available, use a user-started session or GUI. Do not repeatedly open
   the database inside the sandbox.
2. Keep the returned `record_id`. In a **separate tool call**, run
   `idac targets list --json`. Confirm the same record is READY and its
   `session_status` is `ready` before proceeding. Startup success
   in the original call alone does not prove that the worker survived.
3. Give every participating agent `--instance RECORD_ID` and the same IDA user
   directory / `IDA_NEXUS_STATE_DIR`. Exact selection fails if the worker dies;
   do not fall back to `-c` to create a replacement inside the sandbox. Normal
   attached commands can run sandboxed when local Nexus connectivity and state
   directory access are available.
4. On completion, run `idac database close --instance RECORD_ID --json`. It waits for the active
   idac command, checkpoints the database, and waits for database ownership to
   be released. If the host discarded the database during shutdown, this command
   reports that it did not obtain a shutdown checkpoint. Keep the host running while
   any agent still needs the session.

The owner closes after five idle minutes by default. Active idac commands renew
the idle timer when they finish. Set a different interval with `--idle-timeout`.
Attach to an existing host with its exact record ID.

Hosted idac commands serialize the **whole command**, including batch children,
checkpointing, and finalization. Agents can submit commands concurrently; each
waits up to `--timeout` (120 seconds by default) for its turn. Use a single batch
for a sequence of related reads and edits that must not interleave. This
coordination applies to cooperating idac clients using the same state directory;
raw Nexus clients and GUI activity do not participate in the idac command lock.

A failed mutation preview, interrupted mutation, lost mutation reply, failed save,
or abandoned client marks the host `recovery_required`. After an interrupted
read-only request, successful cleanup returns the host to `ready`.

The `recovery_required` state blocks subsequent idac database operations, including
saves. Inspect `targets list --json`, preserve diagnostic artifacts, and stop with
`idac database close --instance RECORD_ID --discard --json` to close without saving uncertain state.
Earlier acknowledged checkpoints remain on disk. Start a fresh host outside the
sandbox and reread the affected state before continuing. Do not change a failed
discard into a save or terminate the worker process as a recovery shortcut.

If the host process exits while its worker survives, including before registration
during startup, use the same explicit
`database close --instance RECORD_ID --discard --json` command promptly. It
verifies the exact worker's identity and host token before taking over discard;
it never saves dead-host state. The worker's ordinary keepalive can expire and
save in-memory changes, so waiting for idle shutdown is not a discard workflow.

`targets list --json` reads lifecycle state without taking a database lease. Host files
live under the public Nexus state directory in `idac-hosts/`.
Host sessions currently require Linux. Skills coordinate the workflow; the
launcher and command lock enforce these lifecycle rules.

### Upgrading hosted sessions from 0.20.0

Run the [standalone upgrade helper](../scripts/close-legacy-host.py) with Python 3.11+
and the original owner's `IDA_NEXUS_STATE_DIR` and `IDAUSR`. Run this command from
the idac skill directory.

```bash
./scripts/close-legacy-host.py close
```

If several sessions exist, choose a record from the output with `--instance`.
Add `--discard` only when you intend to drop unsaved changes. The helper prints
the command to reopen the database after it closes.
If the worker's discard reply is lost, the helper requires a matching fingerprint
of an existing packed database to confirm discard after the worker releases it.

## Setup and diagnosis

Inspect the stack and discover targets with:

```bash
idac doctor
idac targets list --json
```

When GUI installation or repair is part of the task, use `idac setup gui`.
It uses HCLI to install the GUI release matching the installed Nexus
client and passes the declared ida-domain requirement to the installer. Restart
IDA or load the installed Nexus component as required by IDA, then rerun discovery.
Missing optional GUI integration is a `doctor` warning for headless work; an
incompatible installed component or failed status check remains an error.
`doctor` reports local package versions, checks HCLI's configured IDA version
without starting IDA, and checks the independently installed GUI
component and READY instances against the declared runtime requirements. Nexus
discovery enforces protocol compatibility.
When Codex or Claude is available on `PATH`, `doctor` also checks installed `idac`
Agent Plugin versions against the CLI version. Update the CLI or plugin if they
do not match; this optional guidance check produces a warning, not a runtime error.
Each agent inventory has a two-second default timeout, overridden by `--timeout`.
