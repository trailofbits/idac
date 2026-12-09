from __future__ import annotations

import click

from ... import nexus
from ..command import Command, Invocation, add_group, positive_timeout
from ..result import CommandResult


def _list(args: Invocation) -> CommandResult:
    return CommandResult("list_targets", nexus.list_targets(timeout=args.selection.timeout))


def register(root: click.Group) -> None:
    targets_group = add_group(root, "targets", "List ida-nexus database instances")
    targets_group.add_command(
        Command(
            "list",
            "List discovered Nexus instances",
            _list,
            nexus=False,
            allow_preview=False,
            params=[
                click.Option(
                    ["--timeout"], type=positive_timeout, metavar="SECONDS", help="Discovery probe timeout in seconds"
                )
            ],
        )
    )
