from __future__ import annotations

import click

from ..command import Command, add_group, command_options
from ..commands.common import parse_bookmark_slot, remote_operation


@command_options
def _bookmark_write_params(address: str, comment: str | None, slot: int | None = None) -> dict[str, object]:
    params: dict[str, object] = {"address": address}
    if comment is not None:
        params["comment"] = comment
    if slot is not None:
        params["slot"] = slot
    return params


def register(root: click.Group) -> None:
    bookmark_group = add_group(root, "bookmark", "Bookmark operations")
    bookmark_group.add_command(Command("list", "List bookmarks", remote_operation("bookmark_get")))
    bookmark_group.add_command(
        Command(
            "show",
            "Show one bookmark",
            remote_operation("bookmark_get"),
            params=[click.Argument(["slot"], type=parse_bookmark_slot, metavar="SLOT", help="Bookmark slot number")],
        )
    )
    bookmark_group.add_command(
        Command(
            "add",
            "Add a bookmark in the first free slot",
            remote_operation("bookmark_add", _bookmark_write_params),
            output_format="json",
            params=[
                click.Argument(["address"], metavar="IDENTIFIER", help="Address or symbol"),
                click.Option(["--comment"], help="Bookmark comment (defaults to the resolved hexadecimal address)"),
            ],
        )
    )
    bookmark_group.add_command(
        Command(
            "set",
            "Set a bookmark",
            remote_operation("bookmark_set", _bookmark_write_params),
            output_format="json",
            params=[
                click.Argument(["slot"], type=parse_bookmark_slot, metavar="SLOT", help="Bookmark slot number"),
                click.Argument(["address"], metavar="IDENTIFIER", help="Address or symbol"),
                click.Option(["--comment"], help="Bookmark comment (defaults to the resolved hexadecimal address)"),
            ],
        )
    )
    bookmark_group.add_command(
        Command(
            "delete",
            "Delete a bookmark",
            remote_operation("bookmark_delete"),
            output_format="json",
            params=[click.Argument(["slot"], type=parse_bookmark_slot, metavar="SLOT", help="Bookmark slot number")],
        )
    )
