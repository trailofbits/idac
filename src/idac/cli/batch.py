from __future__ import annotations

import contextlib
import io
import json
import shlex
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Literal, NamedTuple, NotRequired, TypedDict

import click

from ..errors import combine_failures, defer_sigint
from ..nexus import NexusSessionError
from ..output import Artifact, resolve_output_format, write_artifact
from .command import (
    Action,
    Command,
    Invocation,
    OutputOption,
    parse_command,
    read_input_text,
)
from .context import merge_parent_context, require_timeout_if_needed
from .errors import CliUserError, error_diagnostic
from .execute import ChildExecutor, CommandWrapper, protect_output_context, reject_unsupported_forwarded_context
from .path_resolution import reject_output_aliases
from .preview import validate_preview_child
from .renderers import TEXT_RENDERERS
from .result import CommandResult
from .serialize import emit_result

_LOCAL_SELECTOR_OPERATIONS = frozenset({"local_rename", "local_retype", "local_update"})
_LOCAL_LAYOUT_INVALIDATORS = frozenset({"proto_set", "reanalyze", "type_declare"})


@dataclass(frozen=True)
class PreparedBatchLine:
    line_number: int
    command: str
    parsed: Invocation

    def record(
        self,
        *,
        exit_code: int,
        interrupted: bool = False,
        stderr: str | None = None,
        result: object = None,
        started: float | None = None,
        artifacts: list[Artifact] | None = None,
    ) -> BatchRow:
        payload: BatchRow = {
            "line": self.line_number,
            "command": self.command,
            "status": "interrupted" if interrupted else "failed" if exit_code else "ok",
            "exit_code": exit_code,
            "timing_ms": round((time.perf_counter() - started) * 1000, 3) if started is not None else 0.0,
            "artifacts": list(artifacts or []),
        }
        if stderr:
            payload["stderr"] = stderr
        if result is not None:
            payload["result"] = result
        return payload


class BatchRow(TypedDict):
    line: int
    command: str
    status: Literal["ok", "failed", "interrupted"]
    exit_code: int
    timing_ms: float
    artifacts: list[Artifact]
    stderr: NotRequired[str]
    result: NotRequired[object]


class LintIssue(TypedDict):
    line: int
    command: str
    message: str


BatchStage = Literal[
    "batch_initialization",
    "batch_execution",
    "child_output",
    "batch_checkpoint",
    "database_save_or_session_close",
    "batch_output",
]


class BatchFailure(NamedTuple):
    stage: BatchStage
    error: BaseException


class BatchStatus(TypedDict):
    status: Literal["ok", "pending"]


class FailedFinalization(TypedDict):
    status: Literal["failed", "interrupted"]
    stage: BatchStage
    error_kind: str
    error: str
    persistence: NotRequired[Literal["unconfirmed"]]
    notes: NotRequired[list[str]]
    exception_type: NotRequired[str]
    session_finalization: NotRequired[BatchStatus | FailedFinalization]
    output_finalization: NotRequired[FailedFinalization]
    checkpoint_finalization: NotRequired[FailedFinalization]


class BatchReport(TypedDict):
    ok: bool
    batch_file: str
    commands_total: int
    commands_succeeded: int
    commands_failed: int
    finalization: BatchStatus | FailedFinalization
    results: list[BatchRow]


def _fallback_child_failure(value: object) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, indent=2, sort_keys=True)
    except TypeError:
        return str(value)


def _render_child_failure(result: CommandResult) -> str | None:
    if result.stderr_lines:
        stderr_text = "\n".join(line for line in result.stderr_lines if line.strip()).strip()
        if stderr_text:
            return stderr_text
    renderer = TEXT_RENDERERS.get(result.render_op)
    if renderer is not None:
        try:
            rendered_text = renderer(result.value).strip()
            if rendered_text:
                return rendered_text
        except Exception as exc:
            fallback_text = _fallback_child_failure(result.value).strip()
            failure_prefix = f"(renderer failure while formatting {result.render_op}: {exc.__class__.__name__}: {exc})"
            return failure_prefix if not fallback_text else f"{failure_prefix}\n{fallback_text}"
    fallback_text = _fallback_child_failure(result.value).strip()
    return fallback_text or None


def _prepare_batch_lines(root: click.Group, batch_path: Path, *, lint: bool) -> list[PreparedBatchLine]:
    base_dir = batch_path.parent.resolve()
    prepared: list[PreparedBatchLine] = []
    errors: list[str] = []
    for line_number, raw_line in enumerate(read_input_text(batch_path, require_regular=lint).splitlines(), start=1):
        command = raw_line.strip()
        if not command or command.startswith("#"):
            continue
        try:
            argv = shlex.split(command, comments=True, posix=True)
            if argv[:1] == ["idac"]:
                argv = argv[1:]
            if not argv:
                raise CliUserError("empty command")
            # Eager help and version callbacks write to stdout before exiting.
            with contextlib.redirect_stdout(io.StringIO()):
                parsed = parse_command(root, argv, base_dir=base_dir)
        except click.exceptions.Exit:
            message = "batch lines must execute a command; run help and version options directly"
        except click.ClickException as exc:
            message = exc.format_message()
        except (ValueError, CliUserError) as exc:
            message = str(exc)
        else:
            prepared.append(PreparedBatchLine(line_number, command, parsed))
            continue
        errors.append(f"batch line {line_number}: {message}")
    if errors:
        # An unparsed command has no complete inventory of the files it might consume.
        raise CliUserError("\n".join(errors))
    return prepared


def _reject_mutating_batch_without_out(
    *,
    command_lines: list[PreparedBatchLine],
    out_path: Path | None,
) -> None:
    if out_path is not None:
        return
    for line in command_lines:
        if line.parsed.command.mutating:
            raise CliUserError(
                "mutating batch commands require `--out <path.json|path.jsonl>` so the ordered "
                f"result log is preserved before changes run; first mutating line is "
                f"{line.line_number}: {line.command}"
            )


def _prepare_batch_command(line: PreparedBatchLine, parent_args: Invocation) -> Invocation:
    parsed = line.parsed
    if not parsed.command.allow_batch:
        raise CliUserError("command is not available in batch mode")
    if parsed.command.mutating and parsed.out is not None:
        raise CliUserError(
            "mutating batch child commands cannot set --out; use the batch wrapper --out for mutation logging"
        )
    wrapped = parsed.wrapped
    if wrapped is not None and wrapped.command.mutating and wrapped.out is not None:
        raise CliUserError(
            "mutating commands wrapped by batch preview cannot set --out; "
            "put --out on preview before the wrapped command"
        )
    merge_parent_context(parsed, parent_args)

    parsed.protected_batch_paths = (
        *parent_args.protected_batch_paths,
        ("batch wrapper output", parent_args.out),
        *(("selected input or database", path) for path in parent_args.protected_context_paths),
        ("Nexus context", parsed.selection.context),
    )
    parsed.check_file_outputs(parsed.protected_batch_paths, prefix="child ")
    return parsed


def _batch_input_paths(command_lines: list[PreparedBatchLine]) -> list[tuple[str, Path]]:
    """Collect child input files before the wrapper journal can overwrite them."""

    protected: list[tuple[str, Path]] = []
    for line in command_lines:
        for command_args in (line.parsed, line.parsed.wrapped):
            if command_args is not None:
                protected.extend(
                    (f"line {line.line_number} {name} input", path)
                    for name, path in command_args.inputs(include_database_files=True)
                )
    return protected


def _lint_readback_warning(parsed: Invocation, *, after_type_or_reanalysis: bool) -> str | None:
    parsed_map = parsed.params
    if (
        after_type_or_reanalysis
        and parsed.command.name in {"decompile", "decompilemany"}
        and not parsed_map["no_cache"]
    ):
        return "cached pseudocode may predate earlier type or analysis changes; use --f5 for fresh readback"
    if parsed.command.operation not in _LOCAL_SELECTOR_OPERATIONS:
        return None
    if parsed_map.get("local_id") or parsed_map.get("index") is not None:
        return None
    selector = str(parsed_map.get("selector") or "").strip()
    if not selector:
        return None
    if selector.isdigit() or "@" in selector:
        return None
    if after_type_or_reanalysis:
        return "name-only local selector after type/prototype/reanalysis work; prefer --local-id or --index"
    return "name-only local selector; prefer --local-id or --index for batch updates"


def _lint_batch(
    *,
    command_lines: list[PreparedBatchLine],
    batch_path: Path,
    parent_args: Invocation,
) -> CommandResult:
    rows: list[BatchRow] = []
    errors: list[LintIssue] = []
    warnings: list[LintIssue] = []
    after_type_or_reanalysis = False
    read_text = partial(read_input_text, require_regular=True)
    for line in command_lines:
        try:
            parsed = _prepare_batch_command(line, parent_args)
            target = parsed
            if (wrapped := parsed.wrapped) is not None:
                validate_preview_child(wrapped)
                merge_parent_context(wrapped, parsed)
                target = wrapped
            reject_unsupported_forwarded_context(target)
            require_timeout_if_needed(target)
            line_errors = [f"{name} path does not exist: {path}" for name, path in target.inputs() if not path.exists()]
            if parsed.command.mutating and parent_args.out is None:
                line_errors.append("mutating batch command requires wrapper --out")
            warning = _lint_readback_warning(target, after_type_or_reanalysis=after_type_or_reanalysis)
            if warning is not None:
                warnings.append({"line": line.line_number, "command": line.command, "message": warning})
            if parsed.command.operation in _LOCAL_LAYOUT_INVALIDATORS:
                after_type_or_reanalysis = True
            action = target.command.handler
            if not line_errors and isinstance(action, Action):
                action.prepare(replace(target, read_text=read_text))
        except CliUserError as exc:
            line_errors = [str(exc) or type(exc).__name__]
        for message in line_errors:
            errors.append({"line": line.line_number, "command": line.command, "message": message})
        rows.append(
            line.record(
                exit_code=1 if line_errors else 0,
                stderr="; ".join(line_errors),
                result=None if line_errors else {"lint": "ok"},
            )
        )
    payload = {
        "ok": not errors,
        "mode": "lint",
        "batch_file": str(batch_path),
        "commands_total": len(rows),
        "commands_linted": sum(1 for row in rows if row["exit_code"] == 0),
        "errors_total": len(errors),
        "warnings_total": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "results": rows,
    }

    artifacts: list[Artifact] = []
    if parent_args.out is not None:
        fmt = resolve_output_format("json", parent_args.out)
        artifacts.append(write_artifact(rows if fmt == "jsonl" else payload, path=parent_args.out, fmt=fmt))
    return CommandResult(
        render_op="batch",
        value=payload,
        exit_code=1 if errors else 0,
        artifacts=artifacts,
        stderr_lines=[
            line
            for issue in errors
            for line in (f"batch line {issue['line']}: {issue['command']}", f"  {issue['message']}")
        ],
    )


def _failure_lines(payload: BatchReport) -> list[str]:
    lines: list[str] = []
    finalization = payload["finalization"]
    if finalization["status"] == "failed" or finalization["status"] == "interrupted":
        prefix = "batch interrupted" if finalization["status"] == "interrupted" else "batch finalization failed"
        lines.append(f"{prefix}: {finalization['error'].strip()}")
        lines.extend(
            f"batch finalization detail: {note}" for note in finalization.get("notes", []) if str(note).strip()
        )

        session = finalization.get("session_finalization")
        if session is not None and (session["status"] == "failed" or session["status"] == "interrupted"):
            lines.append(f"batch session finalization also failed: {session['error'].strip()}")
            lines.extend(
                f"batch session finalization detail: {note}" for note in session.get("notes", []) if str(note).strip()
            )
        if output := finalization.get("output_finalization"):
            lines.append(f"writing the terminal batch result also failed: {output['error'].strip()}")
        if checkpoint := finalization.get("checkpoint_finalization"):
            lines.append(f"writing the batch checkpoint also failed: {checkpoint['error'].strip()}")

    for row in payload["results"]:
        if row["exit_code"] != 0:
            lines.append(f"batch line {row['line']}: {row['command']}")
            message = row.get("stderr", "").strip() or "step failed"
            lines.extend(f"  {item}" for item in message.splitlines())
    return lines


def _failure_record(failure: BatchFailure) -> FailedFinalization:
    stage, error = failure
    keyboard_interrupt = isinstance(error, KeyboardInterrupt)
    if keyboard_interrupt:
        kind = "keyboard_interrupt"
    elif isinstance(error, NexusSessionError):
        kind = error.kind
    elif stage == "batch_output" and isinstance(error, Exception):
        kind = "output_write_failed"
    else:
        kind = type(error).__name__
    finalization: FailedFinalization = {
        "status": "failed" if isinstance(error, Exception) else "interrupted",
        "stage": stage,
        "error_kind": kind,
        "error": str(error).strip() or ("interrupted by user" if keyboard_interrupt else kind),
    }
    if notes := getattr(error, "__notes__", None):
        finalization["notes"] = list(notes)
    if stage == "database_save_or_session_close":
        finalization["persistence"] = "unconfirmed"
    if stage == "batch_output" and isinstance(error, Exception):
        finalization["exception_type"] = type(error).__name__
        finalization["error"] = error_diagnostic(error)
    return finalization


@dataclass
class BatchFinalization:
    """Select the terminal outcome before publishing or propagating it."""

    primary: BatchFailure | None = None
    failures: list[BatchFailure] = field(default_factory=list)
    publication_notes: list[str] = field(default_factory=list)

    def record(self, stage: BatchStage, error: BaseException) -> None:
        failure = BatchFailure(stage, error)
        if failure in self.failures:
            return
        self.failures.append(failure)
        if self.primary is None or (
            self.primary.error is not error and combine_failures(self.primary.error, error, stage) is error
        ):
            self.primary = failure

    def report(self) -> BatchStatus | FailedFinalization:
        if self.primary is None:
            return {"status": "ok"}
        result = _failure_record(self.primary)
        if self.primary.stage != "database_save_or_session_close":
            result["session_finalization"] = {"status": "ok"}
        for failure in self.failures:
            if failure is self.primary:
                continue
            if failure.stage == "database_save_or_session_close":
                result["persistence"] = "unconfirmed"
                result["session_finalization"] = _failure_record(failure)
            elif failure.stage == "batch_checkpoint":
                result["checkpoint_finalization"] = _failure_record(failure)
            elif failure.stage == "batch_output":
                result.setdefault("output_finalization", _failure_record(failure))
        if self.publication_notes:
            result["notes"] = [*result.get("notes", ()), *self.publication_notes]
        return result


@dataclass
class BatchJournal:
    source: Path
    output: Path | None
    rows: list[BatchRow] = field(default_factory=list)

    def report(self, finalization: BatchStatus | FailedFinalization) -> BatchReport:
        succeeded = sum(row["exit_code"] == 0 for row in self.rows)
        return {
            "ok": succeeded == len(self.rows) and finalization["status"] == "ok",
            "batch_file": str(self.source),
            "commands_total": len(self.rows),
            "commands_succeeded": succeeded,
            "commands_failed": len(self.rows) - succeeded,
            "finalization": finalization,
            "results": self.rows,
        }

    def write(self, payload: BatchReport | None = None) -> list[Artifact]:
        """Publish a pending checkpoint or the supplied final report."""
        if self.output is None:
            return []
        if payload is None:
            payload = self.report({"status": "pending"})
        fmt = resolve_output_format("json", self.output)
        value = (
            [*payload["results"], {"record_type": "batch_finalization", **payload["finalization"], "ok": payload["ok"]}]
            if fmt == "jsonl"
            else payload
        )
        return [write_artifact(value, path=self.output, fmt=fmt)]


def run(
    args: Invocation,
    execute_child: ChildExecutor,
    *,
    root: click.Group,
) -> CommandResult:
    batch_path = Path(args.params["batch_file"])
    command_lines = _prepare_batch_lines(root, batch_path, lint=args.params["lint"])
    input_paths = _batch_input_paths(command_lines)
    # Missing inputs may be produced by an earlier child command in this batch.
    args.protected_batch_paths = (
        ("batch file", batch_path),
        *((label, path) for label, path in input_paths if path.exists()),
    )
    reject_output_aliases(
        args.out,
        [
            ("batch file", batch_path),
            *input_paths,
            ("Nexus context", args.selection.context),
        ],
        option_label="batch --out",
    )
    child_has_output = any(line.parsed.command.allow_batch and bool(line.parsed.outputs) for line in command_lines)
    if args.out is not None or child_has_output:
        uses_context = any(line.parsed.command.allow_batch and line.parsed.command.nexus for line in command_lines)
        protect_output_context(args, discover_only=args.params["lint"] or args.out is None or not uses_context)
    if args.params["lint"]:
        return _lint_batch(command_lines=command_lines, batch_path=batch_path, parent_args=args)
    _reject_mutating_batch_without_out(command_lines=command_lines, out_path=args.out)
    journal = BatchJournal(batch_path, args.out)
    result = None
    try:
        with defer_sigint() as interruptible:
            result = _execute_batch(args, execute_child, command_lines, journal, interruptible)
    except KeyboardInterrupt:
        # Publication and result selection already completed if the guard
        # delivered a signal after _execute_batch returned its result.
        if result is None or args.batch_journal_pending or args.out is None:
            raise
    return result


def _execute_batch(
    args: Invocation,
    execute_child: ChildExecutor,
    command_lines: list[PreparedBatchLine],
    journal: BatchJournal,
    interruptible: Callable[[], AbstractContextManager[None]],
) -> CommandResult:
    finalization = BatchFinalization()
    args.batch_journal_pending = args.out is not None
    stage: BatchStage = "batch_initialization"
    try:
        with interruptible():
            journal.write()
        stage = "batch_execution"
        for line in command_lines:
            with interruptible():
                started = time.perf_counter()
            record: BatchRow | None = None
            try:
                with interruptible():
                    parsed = _prepare_batch_command(line, args)
                    parsed.in_batch = True
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        result = execute_child(parsed)
                record = line.record(
                    exit_code=result.exit_code,
                    stderr=_render_child_failure(result) if result.exit_code != 0 else None,
                    result=result.value,
                    started=started,
                    artifacts=result.artifacts,
                )
                try:
                    if parsed.out is not None:
                        with interruptible():
                            record["artifacts"].extend(emit_result(result, fmt=parsed.format, out_path=parsed.out))
                except BaseException as exc:
                    if not isinstance(exc, OSError):
                        finalization.record("child_output", exc)
                    if isinstance(exc, Exception):
                        record["status"] = "failed"
                        record["exit_code"] = record["exit_code"] or 1
                        action = "writing" if isinstance(exc, OSError) else "rendering or writing"
                        output_message = f"command ran but {action} its --out file failed: {error_diagnostic(exc)}"
                    else:
                        record["status"] = "interrupted"
                        record["exit_code"] = 130 if isinstance(exc, KeyboardInterrupt) else 1
                        output_message = "command ran but writing its --out file was interrupted"
                    existing_message = record.get("stderr", "").strip()
                    record["stderr"] = f"{existing_message}\n{output_message}" if existing_message else output_message
            except (NexusSessionError, CliUserError) as exc:
                record = line.record(exit_code=1, stderr=error_diagnostic(exc), started=started)
            except BaseException as exc:
                finalization.record("batch_execution", exc)
                interrupted = not isinstance(exc, Exception)
                message = str(exc).strip() or type(exc).__name__
                if isinstance(exc, KeyboardInterrupt):
                    message = "interrupted by user"
                elif not interrupted:
                    message = f"unexpected {type(exc).__name__}: {message}"
                record = line.record(
                    interrupted=interrupted,
                    exit_code=130 if isinstance(exc, KeyboardInterrupt) else 1,
                    stderr=error_diagnostic(exc, message),
                    started=started,
                )
            finally:
                # Checkpoint after every line so an interrupted mutating batch leaves
                # an ordered record of which commands ran. Stop if the journal can no
                # longer be updated; continuing would create unlogged mutations.
                if record is not None:
                    try:
                        journal.rows.append(record)
                        with interruptible():
                            journal.write()
                    except BaseException as exc:
                        if not journal.rows or journal.rows[-1] is not record:
                            journal.rows.append(record)
                        finalization.record("batch_checkpoint", exc)
            if finalization.primary is not None or (record["exit_code"] and args.params["fail_fast"]):
                break

    except BaseException as exc:
        finalization.record(stage, exc)
    finally:
        session = args.session
        if session is not None:
            try:
                with interruptible():
                    session.close()
            except BaseException as exc:
                finalization.record("database_save_or_session_close", exc)
                if isinstance(exc, KeyboardInterrupt):
                    # SIGINT may have arrived before entering close. The
                    # idempotent retry settles custody before writing the journal.
                    try:
                        session.close()
                    except BaseException as close_error:
                        finalization.record("database_save_or_session_close", close_error)

    artifacts: list[Artifact] = []
    try:
        with interruptible():
            artifacts = journal.write(journal.report(finalization.report()))
        args.batch_journal_pending = False
    except BaseException as exc:
        finalization.record("batch_output", exc)
        if isinstance(exc, OSError) or not isinstance(exc, Exception):
            # A failed write can already be visible (for example, directory fsync).
            # Publish the failure once without rerunning any commands or cleanup.
            try:
                with interruptible():
                    artifacts = journal.write(journal.report(finalization.report()))
                args.batch_journal_pending = False
            except BaseException as retry_error:
                finalization.record("batch_output", retry_error)
                finalization.publication_notes.extend(
                    [
                        f"writing the terminal journal also failed: {error_diagnostic(retry_error)}",
                        f"could not confirm the final journal at {args.out}. Its visible contents may be stale",
                    ]
                )
        else:
            finalization.publication_notes.append(
                f"could not confirm the final journal at {args.out}. Its visible contents may be stale"
            )

    payload = journal.report(finalization.report())
    failure = finalization.primary.error if finalization.primary is not None else None
    result = CommandResult(
        render_op="batch",
        value=payload,
        exit_code=130 if isinstance(failure, KeyboardInterrupt) else int(not payload["ok"]),
        stderr_lines=_failure_lines(payload),
        artifacts=artifacts,
    )
    if failure is not None and not isinstance(failure, Exception):
        if isinstance(failure, KeyboardInterrupt):
            # main renders the finished journal even when the requested output is stdout.
            args.interrupted_batch = result
        else:
            for note in finalization.publication_notes:
                failure.add_note(note)
        raise failure
    return result


def register(root: click.Group) -> None:
    root.add_command(
        Command(
            "batch",
            "Apply one idac subcommand per line from a batch file",
            CommandWrapper(partial(run, root=root)),
            allow_preview=False,
            allow_batch=False,
            output_format=None,
            epilog="""batch file format:
  - one shell-like idac subcommand per line
  - omit the leading `idac`; a leading `idac` is also accepted
  - blank lines and lines starting with # are ignored
  - relative child paths such as --decl-file, --functions-file, and --out resolve from the batch file directory
  - mutating children cannot set --out; use the batch wrapper artifact for mutation logging
  - preview lines are allowed, for example `preview function prototype set ...`

example recovery.idac:
  type declare --replace --decl-file recovered_types.h
  preview function prototype set sub_401000 --decl-file sub_401000.h
  function prototype set sub_401000 --decl-file sub_401000.h
  function locals update sub_401000 --local-id 'stack(16)@0x1000' --rename count
""",
            params=[
                click.Argument(
                    ["batch_file"],
                    type=Path,
                    metavar="BATCH_FILE",
                    help="Read one shell-like idac subcommand per line from this file",
                ),
                OutputOption(
                    ["-o", "--out"],
                    help="Write ordered batch results to a JSON or JSONL file",
                ),
                click.Option(["--fail-fast"], is_flag=True, help="Stop after the first failing command"),
                click.Option(["--lint"], is_flag=True, help="Parse and validate batch commands without executing them"),
            ],
        )
    )
