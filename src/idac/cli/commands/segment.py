from __future__ import annotations

import click

from ..command import Command, add_group, pattern_options
from ..commands.common import remote_operation


def register(root: click.Group) -> None:
    segment_group = add_group(root, "segment", "Segment operations")
    segment_group.add_command(
        Command(
            "list",
            "List segments",
            remote_operation("segment_list"),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[SEGMENT_FILTER]",
                    required=False,
                    help="Optional substring filter over segment names; with --regex, treat as a regex",
                ),
                *pattern_options("SEGMENT_FILTER"),
            ],
        )
    )
