from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .. import nexus
from ..errors import cleanup_on_exit
from .command import Action, Invocation
from .context import require_timeout_if_needed, resolve_context
from .errors import CliUserError
from .path_resolution import database_paths
from .result import CommandResult

ChildExecutor = Callable[[Invocation], CommandResult]


@dataclass(frozen=True)
class CommandWrapper:
    """Register a command that parses and executes children with the shared CLI dispatcher."""

    handler: Callable[[Invocation, ChildExecutor], CommandResult]

    def __call__(self, args: Invocation) -> CommandResult:
        return self.handler(args, execute_parsed)


def reject_unsupported_forwarded_context(args: Invocation) -> None:
    if args.command.nexus:
        return
    if args.selection.context is not None:
        raise CliUserError(f"`{args.command_path}` does not accept -c/--context")
    if args.selection.timeout is not None and not any(p.name == "timeout" for p in args.command.params):
        raise CliUserError(f"`{args.command_path}` does not accept --timeout")


def prepare_args(args: Invocation) -> None:
    reject_unsupported_forwarded_context(args)
    if args.command.nexus:
        require_timeout_if_needed(args)
        args.selection = resolve_context(args.selection)
        if args.selection.context is not None:
            args.protected_context_paths = database_paths(args.selection.context)
        args.check_file_outputs(args.protected_inputs)


def protect_output_context(args: Invocation, *, discover_only: bool = False) -> None:
    """Validate artifacts against the resolved target before any file is written."""

    session = args.session
    assert session is not None
    if discover_only:
        # Lint and context-free batches must not open a database just to write
        # their journal. Protect known live files without acquiring a lease.
        targets = session.list_targets()
        instance_id = args.selection.instance
        if instance_id is not None:
            targets = [target for target in targets if target.get("record_id") == instance_id]
    else:
        instance = session.handle.instance
        targets = [{"idb_path": instance.idb_path, "exe_path": instance.exe_path}]

    protected_paths = list(args.protected_context_paths)
    for target in targets:
        for key in ("idb_path", "exe_path"):
            value = target.get(key)
            if not isinstance(value, str) or not value:
                continue
            protected_paths.extend(database_paths(Path(value)))
    args.protected_context_paths = tuple(dict.fromkeys(protected_paths))
    args.check_file_outputs(args.protected_inputs)


def execute_parsed(args: Invocation) -> CommandResult:
    prepare_args(args)
    action = args.command.handler
    execute = action.bind(args) if isinstance(action, Action) else partial(action, args)
    session_context = nullcontext()
    if args.command.nexus and args.session is None:
        try:
            session = nexus.NexusSession(
                locator=str(args.selection.context) if args.selection.context is not None else None,
                instance_id=args.selection.instance,
                timeout=args.selection.timeout,
            )
        except (TypeError, ValueError) as exc:
            raise CliUserError(str(exc)) from exc
        args.session = session
        session_context = cleanup_on_exit(session.close, nexus.SESSION_FINALIZATION_DETAIL)
    with session_context:
        output_requested = bool(args.outputs)
        if args.command.nexus and output_requested and not isinstance(action, CommandWrapper):
            protect_output_context(args)
        return execute()
