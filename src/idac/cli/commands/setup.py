from __future__ import annotations

import click

from ...setup import setup_gui
from ..command import Command, Invocation, add_group, positive_timeout
from ..result import CommandResult


def _install_gui(args: Invocation) -> CommandResult:
    return CommandResult("setup_gui", setup_gui(timeout=args.selection.timeout))


def register(root: click.Group) -> None:
    setup_group = add_group(root, "setup", "Install idac integrations")
    setup_group.add_command(
        Command(
            "gui",
            "Install the matching ida-nexus plugin through ida-hcli",
            _install_gui,
            nexus=False,
            allow_preview=False,
            allow_batch=False,
            output_format="json",
            params=[
                click.Option(
                    ["--timeout"], type=positive_timeout, metavar="SECONDS", help="Installer timeout in seconds"
                )
            ],
        )
    )
