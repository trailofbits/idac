from __future__ import annotations

import click

from ..command import Command, Invocation, add_group
from .common import remote_operation


def _reanalyze_params(args: Invocation) -> dict[str, object]:
    params: dict[str, object] = {"identifier": args.params["identifier"]}
    if args.params["end"]:
        params["end"] = args.params["end"]
    return params


def register(root: click.Group) -> None:
    misc_group = add_group(root, "misc", "Miscellaneous IDA operations")
    misc_group.add_command(
        Command(
            "rename",
            "Rename an item",
            remote_operation("name_set"),
            output_format="json",
            params=[
                click.Argument(["identifier"], help="Function name, symbol, or address"),
                click.Argument(["new_name"], help="Replacement name"),
            ],
        )
    )
    misc_group.add_command(
        Command(
            "reanalyze",
            "Re-run IDA analysis on a function or range",
            remote_operation("reanalyze", _reanalyze_params),
            allow_preview=False,
            output_format="json",
            params=[
                click.Argument(["identifier"], help="Function name, symbol, or address"),
                click.Option(["--end"], help="Optional end address for range reanalysis"),
            ],
        )
    )
