from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Mapping
from pathlib import Path

from ...host import (
    DEFAULT_IDLE_TIMEOUT_SECONDS,
    HostedCommand,
    host_status,
    recover_unregistered_host,
    reject_legacy_host,
    run_host,
    stop_host,
)
from ...nexus import NexusSessionError
from ..argparse_utils import add_command, add_context_options, add_output_options, positive_timeout
from ..errors import CliUserError
from ..path_resolution import database_paths, reject_output_aliases
from ..result import CommandResult
from ..serialize import artifact_notice, emit_result
from .common import OperationBinding, bind_operation, command_result, run_bound_operation


def _save(args: argparse.Namespace) -> CommandResult:
    session = getattr(args, "_nexus_session", None)
    if session is None:
        raise CliUserError("database save requires a Nexus context")
    return command_result("db_save", session.save_database())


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


def _open(args: argparse.Namespace) -> CommandResult:
    _reject_lifecycle_output_aliases(args.out, args.database)

    def ready(state: Mapping[str, object]) -> None:
        _reject_lifecycle_output_aliases(args.out, args.database, state)
        result = CommandResult(
            "db_lifecycle",
            {
                key: value
                for key, value in state.items()
                if key not in {"host_id", "idle_deadline", "packed_before_close"}
            },
        )
        for artifact in emit_result(result, fmt=args.format, out_path=args.out):
            if notice := artifact_notice(result, artifact):
                print(notice, file=sys.stderr, flush=True)
        sys.stdout.flush()

    state = run_host(
        args.database,
        timeout=args.timeout or 120.0,
        idle_timeout=args.idle_timeout,
        on_ready=ready,
    )
    return CommandResult("db_lifecycle", state, output_emitted=True)


def _close(args: argparse.Namespace) -> CommandResult:
    record_id = getattr(args, "instance", None)
    if not record_id:
        raise CliUserError("database close requires --instance with the record ID returned by database open")
    timeout = args.timeout or 120.0
    discard = args.discard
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


def register(
    root_parser: argparse.ArgumentParser, subparsers: argparse._SubParsersAction[argparse.ArgumentParser]
) -> None:
    parser = add_command(
        root_parser, subparsers, "database", help_text="Open, inspect, checkpoint, or close a database"
    )
    db_subparsers = parser.add_subparsers(dest="database_command")

    child = add_command(parser, db_subparsers, "open", help_text="Own a shared database in the foreground (Linux)")
    child.add_argument("database", type=Path, help="Database or binary to open outside the command sandbox")
    child.add_argument(
        "--timeout", type=positive_timeout, default=argparse.SUPPRESS, help="Startup timeout in seconds (default: 120)"
    )
    add_output_options(child, default_format="json")
    child.add_argument("--idle-timeout", type=positive_timeout, default=DEFAULT_IDLE_TIMEOUT_SECONDS)
    child.set_defaults(run=_open, _accepts_timeout=True, _default_timeout=120.0)

    child = add_command(
        parser, db_subparsers, "close", help_text="Drain commands, save, and wait for database shutdown"
    )
    child.add_argument("--instance", default=argparse.SUPPRESS, help="Exact record ID returned by database open")
    child.add_argument("--discard", action="store_true", help="Close without saving; required after uncertain failures")
    child.add_argument(
        "--timeout",
        type=positive_timeout,
        default=argparse.SUPPRESS,
        help="Drain and shutdown timeout in seconds (default: 120)",
    )
    add_output_options(child, default_format="json")
    child.set_defaults(run=_close, _accepts_timeout=True, _default_timeout=120.0)

    child = add_command(parser, db_subparsers, "show", help_text="Show database info")
    add_context_options(child)
    add_output_options(child, default_format="text")
    child.set_defaults(
        run=run_bound_operation,
        allow_batch=True,
        allow_preview=False,
    )
    bind_operation(child, OperationBinding("database_info"))

    child = add_command(parser, db_subparsers, "save", help_text="Checkpoint the current database")
    add_context_options(child)
    add_output_options(child, default_format="json")
    child.set_defaults(run=_save, allow_batch=True, allow_preview=False)


__all__ = ["register"]
