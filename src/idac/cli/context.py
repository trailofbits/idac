from __future__ import annotations

from dataclasses import replace

from .command import Invocation, Selection
from .errors import CliUserError


def merge_parent_context(inner: Invocation, outer: Invocation) -> None:
    if inner.selection.context is not None or inner.selection.instance is not None:
        raise CliUserError(
            "batch and preview child commands cannot switch Nexus targets; "
            "put -c/--context or --instance on the wrapper command"
        )
    if inner.selection.timeout is not None:
        raise CliUserError(
            "batch and preview child commands cannot set --timeout; put --timeout on the wrapper command"
        )
    inner.selection = outer.selection
    inner.session = outer.session
    inner.protected_context_paths = outer.protected_context_paths
    inner.protected_batch_paths = outer.protected_batch_paths
    inner.wrapper_has_output = outer.out is not None or outer.wrapper_has_output


def require_timeout_if_needed(args: Invocation) -> None:
    if args.command.timeout_required_for and args.selection.timeout is None:
        raise CliUserError(f"{args.command.timeout_required_for} requires --timeout")


def resolve_context(selection: Selection) -> Selection:
    locator = selection.context
    if locator is not None:
        if str(locator).lower().startswith(("db:", "pid:", "module:")):
            raise CliUserError("pass an .i64 or binary path, or use --instance with an exact Nexus record ID")
        if locator.suffix.lower() == ".idb":
            raise CliUserError("32-bit .idb databases are not supported; convert the database to .i64")
        if not locator.is_file():
            raise CliUserError(f"context path is not a file: {locator}")
    instance = selection.instance.strip() if selection.instance is not None else None
    if instance == "":
        raise CliUserError("--instance requires a non-empty Nexus record ID")
    if locator is not None and instance is not None:
        raise CliUserError("-c/--context and --instance are mutually exclusive")
    return replace(selection, instance=instance)
