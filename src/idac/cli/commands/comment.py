from __future__ import annotations

import click

from ..command import Command, add_group, command_options
from ..commands.common import remote_operation
from ..errors import CliUserError


@command_options
def _comment_params(
    identifier: str, scope: str | None, anterior: bool, posterior: bool, repeatable: bool, text: str | None = None
) -> dict[str, object]:
    if anterior:
        scope = "anterior"
    elif posterior:
        scope = "posterior"
    if repeatable and scope in {"anterior", "posterior"}:
        raise CliUserError("--repeatable is only valid for line or function comments")
    params: dict[str, object] = {"address": identifier, "scope": scope or "line"}
    if text is not None:
        params["text"] = text
    if repeatable:
        params["repeatable"] = True
    return params


def register(root: click.Group) -> None:
    group = add_group(root, "comment", "Comment operations")
    for name, operation, help_text in (
        ("show", "comment_get", "Show a comment"),
        ("set", "comment_set", "Set a comment"),
        ("delete", "comment_delete", "Delete a comment"),
    ):
        params: list[click.Parameter] = [click.Argument(["identifier"], help="Address or symbol")]
        if name == "set":
            params.append(click.Argument(["text"], help="Comment text"))
        group.add_command(
            Command(
                name,
                help_text,
                remote_operation(operation, _comment_params),
                output_format="text" if name == "show" else "json",
                exclusive=(("scope", "anterior", "posterior"),),
                params=[
                    *params,
                    click.Option(
                        ["--scope"],
                        type=click.Choice(("line", "function", "anterior", "posterior")),
                        help="Comment scope",
                    ),
                    click.Option(["--anterior"], is_flag=True, help="Use anterior extra comments"),
                    click.Option(["--posterior"], is_flag=True, help="Use posterior extra comments"),
                    click.Option(
                        ["--repeatable"], is_flag=True, help="Use the repeatable slot for line/function comments"
                    ),
                ],
            )
        )
