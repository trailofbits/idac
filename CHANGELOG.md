# Changelog

## Unreleased

- Raised the minimum versions to ida-nexus 0.14.2 and ida-domain 0.6.0. The CLI now uses Nexus protocol 10. Update the IDA plugin alongside the CLI when upgrading from 0.20.0. Hosted `database open` reports detected Nexus version mismatches before opening the database.
- Added a Nix package and development shell for x86-64 Linux, ARM64 Linux, and Apple silicon macOS. Both use the same locked ida-nexus release for the CLI and the IDA plugin.
- Removed `workspace init`. Use your existing workspace and the workflow templates in the idac Agent Plugin.
- On Linux, `database open` now stays in the foreground. Update scripts that capture its output with command substitution to keep `idac database open PATH --json` running in a separate session and read the `record_id` from its READY output. Use `--instance RECORD_ID` for subsequent commands and `idac database close --instance RECORD_ID` to finish.
- Set the default hosted idle timeout and database startup, shutdown, and operation timeouts to 600 seconds.
- Added `idac strings` to browse IDA's Strings view by address, byte length, type, and text, with an optional `--segment` filter. `idac xrefs` text output now shows the source address and function, an arrow to the target, and the reference kind.
- Added `idac imports --demangle` to display demangled import names.
- Oversized inline output now stops at complete line or record boundaries. Use `--out` for the full result.
- Discard retries have a deadline. If discard remains unconfirmed, the CLI identifies the worker and database for recovery.
- Failed mutation rollback now triggers recovery before any further save. The legacy close helper accepts a confirmed discard after another client checkpoints the database while the worker is still shared.
- Batch reports syntax errors across the command file before execution. Offline batch lint can write its journal before Nexus initialization and warns when a decompilation may reuse pseudocode cached before a type or analysis change.
- Class vtable inspection with `--runtime` can read a known binary table before its type is recovered. Type checks accept function-pointer parameters named `session` on databases where IDA resolves that name without a local type ordinal.

## 0.20.0

This release moves live and headless execution to ida-nexus, updates database selection and saving, and distributes agent guidance as a separate plugin.

- Replaced the GUI bridge and headless daemon with ida-nexus, requiring Python 3.11+, IDA Pro 9.4+, `ida-nexus>=0.13.2`, and `ida-domain>=0.5.1`. Use `idac setup gui` to install the matching Nexus GUI component, then restart IDA or load the component and run `idac doctor`.
- Changed `-c/--context` to accept an existing `.i64` or binary path directly, replacing `db:`, `pid:`, `module:`, and bare module selectors. Paths attach to a matching GUI or reuse or start a headless worker. Use `--instance RECORD_ID` from `targets list --json` for an exact READY instance; omitting selectors requires exactly one READY instance. 32-bit `.idb` databases must be converted to `.i64`.
- Added persistent Linux sessions through `database open` and `database close --instance RECORD_ID`, with serialized commands and `--discard` recovery after uncertain failures. Removed `targets cleanup`; `targets list --json` now returns Nexus records with `record_id` and discovery `state`.
- Headless opens wait for auto-analysis, workers stay warm for five idle minutes, and successful mutations save automatically, including earlier successful batch steps when a later step fails. GUI saving remains explicit. `database save` checkpoints the selected database and no longer accepts a destination path.
- Failed previews and interrupted requests discard affected headless workers without saving uncertain state. Target and compatibility errors fail explicitly without retrying on another instance; GUI preview failures require inspecting or undoing in-memory changes before saving.
- Made `batch` and `preview` share one target and timeout, set on the wrapper. Child commands cannot override them, mutating batch children cannot set `--out`, and preview output belongs to the wrapper. Batch logs checkpoint progress after each line and report save failures, close failures, and interruptions. Output paths cannot overwrite selected databases or command inputs.
- Made `py exec` stateless and removed `--persist`; keep dependent Python work in one invocation. Script files are read locally and retain their filename and `__file__`.
- Added `function prototype set --preserve-cc` to retain the stored calling convention and explicit argument/return locations. Custom locations require unchanged parameter counts and type sizes.
- Fixed `type check` to validate dependent declarations together without changing database types. Type imports preserve packing pragmas and require `--replace` to change existing definitions, restoring the whole import if replacement is refused. Unfiltered `type struct list` and `type enum list` now require `--out`, like `type list`.
- Enabled `misc rename` in ordered batches and previews alongside prototype edits, comments, and readbacks.
- Moved agent guidance into a separately installed Agent Plugins v1 package, replacing `misc skill install`. Codex users run `codex plugin marketplace add trailofbits/idac` followed by `codex plugin add idac@idac`. `doctor` warns when installed Codex or Claude idac plugin versions differ from the CLI.
- Removed `idac docs`; use subcommand `--help`, `--full-help`, and the installed plugin's skill references. `workspace init` points to the skill instead of copying reference docs and generates one shared `AGENTS.md` for Claude and Codex. Updated the skill with Nexus setup, sandbox worker-survival checks, and session recovery guidance.

## 0.19.1

This patch release fixes the version that `idac` reports about itself.

- Fixed `idac --version` reporting a stale hardcoded version instead of the installed package version.

## 0.19.0

This release de-duplicates and tightens the bundled agent guidance, prompts, and reference docs.

- Consolidated the three workspace task prompts into one fill-in `prompts/recovery-pass.md` with explicit required fields and `{{...}}` placeholders, and gave the workspace `AGENTS.md` a visible default-target field.
- Gave each recurring rule (batch linting, selector calibration, capture strategy, class-evidence caveats) a single canonical home across `SKILL.md`, the references, and the workspace template, and unified the `batch --lint --out` command spelling.
- Documented that `misc rename` is unavailable in `batch`/`preview`, made the "No GUI targets found" recovery diagnose before installing (including the `--force` reinstall flag and the manual plugin-reload handoff), and fixed the misspelled bare `reanalyze` in checklists.
- Made `idac docs templates` print the template files themselves, converted `checkpoint-note.md` into a placeholder-only skeleton, and rewrote `ida-set-types.md` as an idac-owned reference with the spliced examples repaired.

## 0.18.0

This release exposes the IDA entry point in database metadata, adds continuous integration and security checks, and modernizes the project's Python and dependency-management baseline.

- Added `main_address` to `database show` output so binary workflows can reliably locate and validate IDA's detected program entry point.
- Added GitHub Actions coverage for formatting, linting, tests, dependency auditing, and workflow security analysis, including a licensed raw-binary `idalib` workflow.
- Raised the minimum supported Python version to 3.10, switched dependency auditing to `uv audit --locked`, updated direct and indirect dependencies, and configured Dependabot's update policy.
- Isolated IDA-backed tests with per-test `IDAUSR` directories so test runs preserve required license and configuration files without loading user-installed plugins.
- Improved raw-binary workflow portability and tightened regression coverage around paths, timeouts, renderers, and database metadata.

## 0.17.0

This release adds preflight validation and safer batch mutation workflows, improves IDA discovery diagnostics, and refreshes the bundled agent guidance around current recovery practices.

- Added `type deps`, `type check`, and `function prototype check` so recovered declarations and prototypes can be validated before import or mutation, including parser diagnostics for missing or invalid support types.
- Added `batch --lint` and made `misc reanalyze` batch-safe, giving mutation batches a no-execute preflight that catches parse errors, missing input files, missing timeouts, unsupported wrapper commands, and risky local-selector usage.
- Added `function locals apply --json-file` for applying multi-local rename/retype plans from one locals snapshot, with preview support and structured readback.
- Added `disasm --start/--end` for bounded address-range disassembly and improved `py exec --script` so script-file execution preserves path semantics such as `__file__`.
- Improved headless IDA discovery and diagnostics by reading newer `hcli` IDA config, accepting macOS `.app` install roots, and checking IDA EULA acceptance in `doctor`.
- Refreshed README, bundled docs, workspace templates, and the packaged `idac` skill around `idac docs guide`, current workspace paths, batch linting, validation commands, and recovery workflows.
- Updated locked dependencies, including the `idna` security bump.

## 0.16.1

This patch release fixes the bundled Codex workspace template permissions for routine `idac` development workflows.

- Updated the default workspace template to include the approved `uv` and `git add` command prefixes used by the repo's standard validation and release-prep flows.

## 0.16.0

This release improves headless `idalib` startup and discovery, expands bulk decompile artifact output, and tightens safety around serialized mutation workflows.

- Added automatic IDA install discovery from the user config and surfaced headless `idalib` targets alongside GUI targets, with clearer health diagnostics for missing licenses, missing installs, and backend startup failures.
- Made `idalib` worker startup more reliable by using an explicit readiness pipe, which avoids guessing when the worker socket is ready and produces better timeout behavior.
- Added optional `decompilemany` disassembly and ctree artifact outputs, documented address lookup behavior, and stabilized generated artifact names.
- Hardened batch execution by requiring explicit output for mutating batch runs and clarifying serialized `idac` usage in the bundled agent/workspace guidance.
- Improved function listing by classifying entries and refining demangled-name filtering, with updated renderers, docs, and coverage.
- Refreshed README and bundled skill guidance for binary workflows, packed-struct recovery, and current backend behavior.

## 0.15.0

This release adds a local docs surface for agent workflows and keeps the bundled workspace reference expectations aligned with the shipped assets.

- Added `idac docs` as a CLI-only command for reading bundled command help, workflow guidance, IDA type references, and workspace resource indexes without requiring a live IDA target.
- Grouped the docs index around operation help, IDA references, workflows, and workspace resources so agents can find the right guidance without scanning raw bundled files.
- Updated bundled skill and CLI reference guidance to point agents at `idac docs` for focused help, and raised the inline docs output limit for single-topic reads.
- Synced workspace-init CLI coverage with the complete bundled reference set, including the advanced IDA type annotation and SetType reference files.

## 0.14.0

This release broadens search and inspection ergonomics, hardens artifact and preview behavior, and refreshes the bundled workflows used for agent-driven reversing passes.

- Added segment-scoped search support across byte, string, function, and prototype/comment inspection flows, including runtime segment resolution and tests for both CLI request builders and `idalib` execution.
- Improved command ergonomics with root-level context forwarding, local retype shorthand, clearer agent-oriented help output, and more consistent `cli2` argument normalization across batch, preview, function, search, type, database, and top-level commands.
- Hardened output artifact handling so `--out` writes fail more predictably, report artifact paths consistently, and avoid partial or ambiguous output behavior in batch and serialized result flows.
- Added packaged workflow templates for prototype, rename, checkpoint, and locals/jq passes, then updated README, docs, skill references, and workspace prompts to match the current command surface.
- Refined operation helpers, preview registration, renderer dispatch, class/type regression handling, bookmark/comment/prototype/database family behavior, and GUI transport status metadata.
- Expanded and reorganized coverage around CLI parsing, operation dispatch, output limits, comments atomicity, installers, bundled assets, byte/string search, `idalib` backend behavior, and class/type/local/prototype regression cases.

## 0.13.0

This release sharpens search behavior, hardens a few transport edges, and keeps the bundled agent guidance aligned with the current public CLI.

- Added regex matching support to list-style flows and moved string discovery onto the public `search` surface so text-heavy exploration paths are easier to use consistently.
- Tightened a couple of reliability edges around bounded search execution and GUI bridge process behavior, including explicit timeout requirements and SIGPIPE handling with follow-on coverage.
- Refreshed the markdown prompts and workflow docs so the bundled guidance tracks the command surface that actually ships.

## 0.12.0

This release improves several IDA-facing helpers, tightens a few mutation paths, and aligns coverage with the current public CLI contract.

- Expanded shared runtime and search helper behavior so xref-heavy lookups and related helper flows expose richer structured information with better direct test coverage.
- Refined prototype and bookmark mutation plumbing around the underlying IDA APIs, including follow-on CLI and bridge adjustments for those workflows.
- Synced the workspace-init and comment-preview/readback tests with the current scaffold contents and the newer comment result shape.

## 0.11.3

This release is a small polish pass on the bundled agent guidance and workspace scaffolding.

- Simplified the bundled `idac` usage examples so agents stop overusing explicit `-c db:...` locators in routine command snippets, and normalized example quoting for identifiers, paths, local IDs, and declaration strings.
- Added a workspace template prompt for class-recovery passes so generated reversing workspaces include a ready-made recovery checklist, command sequence, and audit-log structure.

## 0.11.2

This release tightens a few high-friction CLI edges and updates the bundled recovery guidance to match the command surface that actually ships.

- Improved `type declare` import ergonomics by stripping comment and preprocessor noise before handing declarations to IDA, which makes guarded headers and comment-heavy recovery drafts less fragile.
- Fixed several bundled class-recovery references and agent prompts so they stop pointing at the non-public `type vtable dump` path and instead steer recovery work toward the current `type class` workflow.
- Included the recent CLI polish around selector parsing, `--out` artifact notices, and workspace-init output cleanup in the release line.

## 0.11.0

This release continues the CLI/ops cleanup, improves diagnostics around mutation flows, and adds a first-class workspace bootstrap path with local reference docs for agent-driven reversing.

- Refined the rewritten `cli2` surface with cleaner request builders, more direct argparse handling, and better normalization around complex command arguments and local-variable update flows.
- Improved failure reporting and coverage around batch execution, locals handling, and related operation-manifest wiring so mutation-heavy workflows are easier to diagnose when they go wrong.
- Added `workspace init` scaffolding docs and behavior, including copying the bundled skill reference markdown into a workspace-local `reference/` directory and updating the generated agent guidance to point at the right class-recovery and C++ vtable/type references.

## 0.10.0

This release completes the move onto typed operation families, tightens the transport story around the Unix socket backends, and updates the docs to match how the tool actually behaves now.

- Reworked the operation layer around typed command families, a clearer manifest and dispatch path, and thinner compatibility shims, which makes follow-on command work easier to reason about and extend.
- Continued the operations cleanup across runtime helpers, dispatch wiring, and surrounding command plumbing so the rewritten command surface behaves more coherently end to end.
- Updated the docs, skill guidance, and agent prompts to match the current CLI and Unix socket behavior, including clearer preview guidance and explicit `--no-cache` decompile advice for type-recovery passes.

## 0.9.0

This release ships the rewritten CLI parser, tightens the command language around it, and makes the overall command surface feel much more deliberately consistent.

- Rebuilt the CLI parser around the new command-routing path so target discovery, subgroup resolution, and help fallback behave like one coherent system instead of a pile of edge cases.
- Pushed the command rewrite further across the tree so related operations use even more consistent family names, argument shapes, and help text, reducing the amount of command-specific trivia you need to remember.
- Simplified execution and error flow around the new parser, which makes the CLI feel sharper during normal use and gives follow-on command work a cleaner foundation.

## 0.8.1

This release sharpens command routing, improves fresh decompile workflows, and makes backend timeouts easier to reason about.

- Refactored CLI context selection so commands resolve targets and backends more consistently, with docs and skill guidance updated to match the newer command surface.
- Added fresh decompile controls, including the new `--f5` alias for `--no-cache`, plus demangled lookup support to make one-off pseudocode refreshes and symbol lookup less awkward.
- Renamed the batch Python execution surface to the new subcommand names and tightened help output so incomplete commands show subgroup guidance instead of falling back to generic top-level help.
- Improved transport timeout handling across the GUI bridge and `idalib`, including serialized GUI bridge dispatch so requests run one-at-a-time on the main thread, with stronger tests around timeout behavior and request/response edge cases.

## 0.7.0

This release simplifies the CLI taxonomy, standardizes several command families, and adds a small layer of human-friendly shorthand.

- Refactored the command tree around canonical families such as `database`, `function locals`, `function proto`, `type class`, `type struct`, `type enum`, and top-level `rename`, removing older duplicate surfaces and moving target discovery under `doctor`.
- Standardized several command names and argument shapes, including `database show`, `bookmark list/show`, `comment show`, positional comment text, `function proto show`, `database save [path]`, and `type declare --decl-file`.
- Moved installer flows under `misc` as `misc plugin install` and `misc skill install`, and updated the docs and skill references to match the new command surface.
- Improved bulk and batch ergonomics with decompile path-length safeguards, per-step batch output artifacts, stricter batch output validation, and short aliases for common flags such as `-j`, `-o`, `-q`, and `-p`.

## 0.6.0

This release improves class-recovery workflow quality and removes duplicated packaged asset trees from the repo.

- Tightened class-recovery ergonomics with better raw-vtable boundary handling, normalized type-size reporting, clearer non-materialized-class hints, and stronger guidance around preview, caller reanalysis, broad decompile capture, and `batch apply`.
- Consolidated packaged workspace and IDA plugin assets into single canonical locations under `src/idac`, removing the old duplicate checkout and `_bundled` copies.
- Updated installer, path-resolution, and asset tests to match the new packaged layout.

## 0.5.2

This release overhauls the skill's content architecture for progressive disclosure and rewrites the README.

- Restructured the skill around content ownership: SKILL.md carries only safety-critical rules and routing, while reference files own detailed workflows, class recovery procedures, and command catalogs. Eliminated duplication across files.
- Rewrote the README with a quick start at the top, a compact command families table, and development internals moved to docs/development.md.
- Fixed a bridge plugin parity issue and improved bundled asset and path test coverage.

## 0.5.1

This release improves class-recovery ergonomics, preview safety, and failure diagnostics for day-to-day RE passes.

- Added `type class candidates --kind ...` so you can filter mixed family discovery results down to functions, vtables, RTTI, or local types without post-processing a broad result set.
- Added `type declare --bisect` / `--diagnose` style failure isolation for recovered headers, including better hints for opaque by-value support-type blockers during class import work.
- Expanded preview workflows: `function proto set --preview-decompile` now returns best-effort decompile readback, and local rename/retype previews can return a compact diff instead of full before/after local lists.
- Added stronger live-GUI mutation guardrails by failing fast when another mutation is already active on the same target, including preview mutations.
- Improved class-materialization guidance when a type exists only as an opaque local type, with clearer recovery hints that push users toward `type show`, `type class candidates`, and recovered header import.
- Tightened large-output and discovery behavior around `type list`: the command now requires either an explicit pattern or `--out`, and the docs now call out top-level array JSON outputs and overflow guidance more directly.
- Relaxed `doctor` behavior for live plugin/install drift so an active matching GUI bridge is treated as usable with warnings instead of a hard failure.

## 0.5.0

This release makes `idalib` behave more like a real working session, expands a few core workflows, and simplifies how `idac` ships its agent assets.

- Implemented bookmark commands for listing, adding, setting, and deleting IDA bookmarks from the CLI.
- Added `strings scan` for bounded address-range searches, which complements normal defined-string listing when you need to sweep a region for candidate strings before cleanup or typing work.
- Reworked `idalib` around explicit per-database sessions with `db open`, `db save`, and `db close`, replacing the old temp-copy persistence flow.
- Clarified persistence behavior across the tool, including explicit saves, reusable Python evaluation state with `py eval --persist`, and GUI support for `db save`.
- Cleaned up runtime and packaging behavior by moving transient socket state out of `~/.idapro`, adding stale-runtime cleanup, and consolidating the `idac` skill into one canonical packaged location.

## 0.4.0

This was the first packaged release of `idac` with the GUI bridge and headless `idalib` backends, shared RE command coverage, and installable agent skill support for Claude and Codex.
