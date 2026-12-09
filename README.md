# idac

[![version](https://img.shields.io/pypi/v/idac?color=blue)](https://pypi.org/project/idac/)

The IDA Pro CLI built for agents and humans, powered by
[`ida-nexus`](https://github.com/HexRaysSA/ida-nexus). Decompile functions,
inspect types, and edit databases from a shell against a live IDA session or a
headless worker. The CLI is in alpha and may change between releases.

## Quick start

Requires Python 3.11+, IDA Pro 9.4+, and a valid IDA license. Decompilation and
class recovery require the Hex-Rays decompiler.

```bash
uv tool install idac
idac doctor
idac database show -c sample.i64
```

Use `-c PATH` to open or attach to an `.i64` or input binary. Use
`--instance RECORD_ID` to select an exact running instance. Omit both selectors
when exactly one instance is ready.

### Live IDA

Run `idac setup gui` to install the matching Nexus plugin, then restart IDA.

```bash
idac targets list --json
idac decompile "sub_08041337" --instance RECORD_ID
```

### Nix

From a checkout on Linux or Apple Silicon macOS, run `nix run . -- doctor`.
The flake supplies Nexus for IDA configured with Python 3.13. Move any personal
Nexus plugin copy out of your IDA profile's `plugins` directory when switching
to Nix. Launch the IDA GUI from `nix develop` to use the bundled plugin.

## Usage

Use `idac <command> --help` for one subcommand and `idac --full-help` for the
complete CLI surface. Use `-j` for JSON or `--out PATH` for large results.

Decompile the matching functions in the example database into individual
`.c` files with a `manifest.json` index.

```bash
idac decompilemany "CreateHandler_" --out-dir decomp/ \
  -c fixtures/idb/handler_hierarchy.i64
```

See the [CLI reference](plugins/idac/skills/idac/references/cli.md) for commands
and output options, the [workflow guide](plugins/idac/skills/idac/references/workflows.md)
for previews and batches, and the [class recovery guide](plugins/idac/skills/idac/references/class-recovery.md)
for vtables and object layouts.

## Persistent Linux sessions

Keep `idac database open` running in a separate terminal or tool session. Use the
`record_id` from its output to run commands and close the database.

```bash
idac database open sample.i64 --json

# In another terminal
idac database show --instance RECORD_ID
idac database close --instance RECORD_ID
```

For per-command sandboxes, run the owner outside the sandbox. Use the same
writable Nexus state directory (`IDA_NEXUS_STATE_DIR`) for the owner and every
client. The owner closes after ten idle minutes by default. Successful headless
mutations save automatically. Live GUI saves are explicit.

See [Nexus targets and sessions](plugins/idac/skills/idac/references/targets-and-backends.md)
for per-command sandboxes, recovery, and upgrades from older hosted sessions.

## Agent plugin

The [idac Agent Plugin](plugins/idac) ships the idac skill for operating the CLI
and working with IDA databases. Install it separately from the Python package.
With Codex, run the following commands.

```bash
codex plugin marketplace add trailofbits/idac
codex plugin add idac@idac
```

## Development

```bash
uv sync
make test
make check
```

Run from the checkout with `uv run idac` or enter `nix develop`. See the
[changelog](CHANGELOG.md) for release and migration notes.

## Credits

Inspired by [@banteg's `bn` Binary Ninja CLI tool](https://github.com/banteg/bn).
Written by [Codex](https://openai.com/codex)/gpt-5.3-codex/gpt-5.4/gpt-5.5.
