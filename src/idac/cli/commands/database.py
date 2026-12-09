from __future__ import annotations

import sys
import time
from collections.abc import Mapping
from pathlib import Path

import click

from ...host import (
    DEFAULT_IDLE_TIMEOUT_SECONDS,
    HostedCommand,
    host_status,
    recover_unregistered_host,
    reject_legacy_host,
    run_host,
    stop_host,
)
from ...nexus import DEFAULT_TIMEOUT_SECONDS, NexusSessionError
from ..command import Command, DatabasePath, Invocation, add_group, positive_timeout
from ..errors import CliUserError
from ..path_resolution import database_paths, reject_output_aliases
from ..result import CommandResult
from ..serialize import artifact_notice, emit_result
from .common import remote_operation


def _save(args: Invocation) -> CommandResult:
    session = args.session
    if session is None:
        raise CliUserError("database save requires a Nexus context")
    return CommandResult("db_save", session.save_database())


def _reject_lifecycle_output_aliases(
    output: Path | None, database: Path, state: Mapping[str, object] | None = None
) -> None:
    if output is None:
        return
    sources = [database]
    if state is not None:
        sources.extend(
            Path(value)
            for key in ("database", "idb_path", "exe_path")
            if isinstance(value := state.get(key), str) and value
        )
    protected: list[tuple[str, Path | None]] = [
        ("database or binary", path) for source in sources for path in database_paths(source)
    ]
    reject_output_aliases(output, protected, option_label="--out")


def _open(args: Invocation) -> CommandResult:
    _reject_lifecycle_output_aliases(args.out, args.params["database"])

    def ready(state: Mapping[str, object]) -> None:
        _reject_lifecycle_output_aliases(args.out, args.params["database"], state)
        result = CommandResult(
            "db_lifecycle",
            {
                key: value
                for key, value in state.items()
                if key not in {"host_id", "idle_deadline", "packed_before_close"}
            },
        )
        for artifact in emit_result(result, fmt=args.format, out_path=args.out):
            print(artifact_notice(result, artifact), file=sys.stderr, flush=True)
        sys.stdout.flush()

    state = run_host(
        args.params["database"],
        timeout=args.selection.timeout or DEFAULT_TIMEOUT_SECONDS,
        idle_timeout=args.params["idle_timeout"],
        on_ready=ready,
    )
    return CommandResult("db_lifecycle", state, output_emitted=True)


def _close(args: Invocation) -> CommandResult:
    record_id = args.selection.instance
    if not record_id:
        raise CliUserError("database close requires --instance with the record ID returned by database open")
    timeout = args.selection.timeout or DEFAULT_TIMEOUT_SECONDS
    discard = args.params["discard"]
    command = HostedCommand.for_instance(record_id)
    if command is None:
        reject_legacy_host(record_id, discard=discard)
        if discard:
            deadline = time.monotonic() + timeout
            command = recover_unregistered_host(record_id, timeout=timeout)
            timeout = deadline - time.monotonic()
            if command is not None and timeout <= 0:
                raise NexusSessionError(f"host shutdown still pending for worker {record_id}", kind="host_stop_timeout")
    if command is None:
        raise CliUserError(f"target {record_id} was not opened with database open")
    host_id = command.directory.name
    state = host_status(host_id)
    _reject_lifecycle_output_aliases(args.out, Path(state["database"]), state)
    state = stop_host(host_id, discard=discard, timeout=timeout)
    return CommandResult(
        "db_lifecycle",
        {key: value for key, value in state.items() if key not in {"host_id", "idle_deadline", "packed_before_close"}},
    )


def register(root: click.Group) -> None:
    database_group = add_group(root, "database", "Open, inspect, checkpoint, or close a database")
    database_group.add_command(
        Command(
            "open",
            "Own a shared database in the foreground (Linux)",
            _open,
            nexus=False,
            allow_preview=False,
            allow_batch=False,
            output_format="json",
            params=[
                click.Argument(
                    ["database"],
                    type=DatabasePath(),
                    help="Database or binary to open; keep this command running while in use",
                ),
                click.Option(
                    ["--timeout"],
                    type=positive_timeout,
                    metavar="SECONDS",
                    help=f"Startup timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS:g})",
                ),
                click.Option(
                    ["--idle-timeout"],
                    type=positive_timeout,
                    metavar="SECONDS",
                    default=DEFAULT_IDLE_TIMEOUT_SECONDS,
                    help=f"Idle timeout in seconds (default: {DEFAULT_IDLE_TIMEOUT_SECONDS:g})",
                ),
            ],
        )
    )
    database_group.add_command(
        Command(
            "close",
            "Drain commands, save, and wait for database shutdown",
            _close,
            nexus=False,
            allow_preview=False,
            allow_batch=False,
            output_format="json",
            params=[
                click.Option(["--instance"], help="Exact record ID returned by database open"),
                click.Option(
                    ["--discard"], is_flag=True, help="Close without saving; required after uncertain failures"
                ),
                click.Option(
                    ["--timeout"],
                    type=positive_timeout,
                    metavar="SECONDS",
                    help=f"Shutdown timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS:g})",
                ),
            ],
        )
    )
    database_group.add_command(
        Command("show", "Show database info", remote_operation("database_info"), allow_preview=False)
    )
    database_group.add_command(
        Command("save", "Checkpoint the current database", _save, allow_preview=False, output_format="json")
    )
