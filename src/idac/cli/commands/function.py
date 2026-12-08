from __future__ import annotations

from pathlib import Path
from typing import Any

import click
from pydantic import ValidationError

from ...wire import LOCAL_PLAN
from ..command import Command, Invocation, add_group, pattern_options, read_decl_text
from ..commands.common import local_rename_params, local_retype_params, local_update_params, remote_operation
from ..errors import CliUserError
from ..result import CommandResult

LOCAL_SELECTOR_HELP = (
    "Local selector from `function locals list`: current local name, numeric index, or canonical local_id. "
    "For batch or post-reanalysis work, prefer --local-id or --index over a guessed name."
)

LOCAL_SELECTOR_EPILOG = """examples:
  # Rename by current local name
  idac function locals rename sub_401000 v12 --new-name value_count

  # Rename by stable local id from `function locals list --json`
  idac function locals rename sub_401000 --local-id 'stack(16)@0x100000460' --new-name value_count

  # Retype by decompiler local index
  idac function locals retype sub_401000 --index 3 --type 'unsigned int'

  # Rename and retype in one mutation
  idac function locals update sub_401000 --local-id 'stack(16)@0x100000460' --rename value_count \\
    --decl 'unsigned int value_count;'
"""


def _list_params(args: Invocation) -> dict[str, object]:
    params: dict[str, object] = {
        "pattern": args.params["pattern"],
        "regex": args.params["regex"],
        "ignore_case": args.params["ignore_case"],
        "demangle": args.params["demangle"],
    }
    if args.params["segment"]:
        params["segment"] = args.params["segment"]
    if args.params["limit"] is not None:
        params["limit"] = args.params["limit"]
    return params


def _locals_apply_plan_params(args: Invocation) -> dict[str, object]:
    path = args.params["json_file"]
    try:
        items = LOCAL_PLAN.validate_json(args.read_text(path), strict=True)
    except ValidationError as exc:
        detail = exc.errors(include_input=False)[0]
        location = "".join(f"[{part}]" for part in detail["loc"])
        raise CliUserError(f"invalid local apply JSON in {path}{location}: {detail['msg']}") from exc
    return {"identifier": args.params["function"], "items": items}


def _prototype_set_params(args: Invocation) -> dict[str, object]:
    params = {"identifier": args.params["function"], "decl": read_decl_text(args)}
    if args.params["propagate_callers"]:
        params["propagate_callers"] = True
    if args.params["preserve_cc"]:
        params["preserve_cc"] = True
    if args.in_preview:
        params["preview_decompile"] = True
    return params


def _prototype_check_failure_lines(value: dict[str, Any]) -> list[str]:
    diagnostics = [str(item) for item in value.get("diagnostics") or [] if str(item)]
    lines = ["function prototype check failed:"]
    if diagnostics:
        lines.extend(f"- {item}" for item in diagnostics)
    else:
        lines.append("- prototype declaration did not validate")
    return lines


def _prototype_check_params(args: Invocation) -> dict[str, object]:
    return {"identifier": args.params["function"], "decl": read_decl_text(args)}


def _report_prototype_check(args: Invocation, result: CommandResult) -> None:
    if isinstance(result.value, dict) and result.value.get("success") is False:
        result.exit_code = 1
        result.stderr_lines = _prototype_check_failure_lines(result.value)


def _local_selector_options() -> list[click.Parameter]:
    return [
        click.Argument(["function"], help="Function name or address"),
        click.Argument(["selector"], metavar="[LOCAL_SELECTOR]", required=False, help=LOCAL_SELECTOR_HELP),
        click.Option(["--local-id"], help="Stable local id from `function locals list --json`"),
        click.Option(["--index"], help="Decompiler local index from `function locals list --json`"),
    ]


def register(root: click.Group) -> None:
    function_group = add_group(root, "function", "Function operations")
    function_group.add_command(
        Command(
            "list",
            "List functions",
            remote_operation("function_list", _list_params),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[NAME_FILTER]",
                    required=False,
                    help=(
                        "Select functions by one name substring; with --regex, treat as a regex. This is a "
                        "filter, not a list of function names."
                    ),
                ),
                click.Option(["--limit"], type=click.IntRange(min=1), help="Maximum number of functions to return"),
                click.Option(
                    ["--demangle"],
                    is_flag=True,
                    help="Render matching functions with demangled display names when available",
                ),
                click.Option(
                    ["--segment"],
                    help=(
                        "Segment scope: full visible segment name, segment prefix before `:`, or exact suffix after `:`"
                    ),
                ),
                *pattern_options("NAME_FILTER"),
            ],
        )
    )
    for name, operation, help_text in (
        ("metadata", "function_show", "Show function metadata"),
        ("frame", "function_frame", "Show raw function frame layout"),
        ("stackvars", "function_stackvars", "Show stack variables and xrefs"),
        ("callees", "function_callees", "Show called functions and call sites"),
        ("callers", "function_callers", "Show callers and call sites"),
    ):
        function_group.add_command(
            Command(
                name,
                help_text,
                remote_operation(operation),
                params=[click.Argument(["identifier"], metavar="FUNCTION", help="Function name or address")],
            )
        )
    locals_group = add_group(function_group, "locals", "Decompiler local variable operations")
    locals_group.add_command(
        Command(
            "list",
            "List decompiler locals",
            remote_operation("local_list"),
            params=[click.Argument(["identifier"], metavar="FUNCTION", help="Function name or address")],
        )
    )
    locals_group.add_command(
        Command(
            "rename",
            "Rename one local variable",
            remote_operation("local_rename", local_rename_params),
            output_format="json",
            epilog=LOCAL_SELECTOR_EPILOG,
            params=[
                *_local_selector_options(),
                click.Option(["--new-name"], metavar="NEW_NAME", required=True, help="Replacement local variable name"),
            ],
        )
    )
    locals_group.add_command(
        Command(
            "retype",
            "Retype one local variable",
            remote_operation("local_retype", local_retype_params),
            output_format="json",
            require_one=(("type_text", "decl", "decl_file"),),
            epilog=LOCAL_SELECTOR_EPILOG,
            params=[
                *_local_selector_options(),
                click.Option(
                    ["--type", "type_text"],
                    help=(
                        "Local type text shorthand, for example `unsigned int`; use --decl or --decl-file "
                        "for complex declarators"
                    ),
                ),
                click.Option(
                    ["--decl"], help="Full local variable declaration text, for example `unsigned int value;`"
                ),
                click.Option(
                    ["--decl-file"],
                    type=Path,
                    help="Read full local variable declaration text from this file",
                ),
            ],
        )
    )
    locals_group.add_command(
        Command(
            "update",
            "Rename and/or retype one local variable",
            remote_operation("local_update", local_update_params),
            output_format="json",
            exclusive=(("decl", "decl_file"),),
            epilog=LOCAL_SELECTOR_EPILOG,
            params=[
                *_local_selector_options(),
                click.Option(["--rename"], metavar="NEW_NAME", help="Replacement local variable name"),
                click.Option(["--decl"], help="Full local variable declaration text"),
                click.Option(
                    ["--decl-file"],
                    type=Path,
                    help="Read full local variable declaration text from this file",
                ),
            ],
        )
    )
    locals_group.add_command(
        Command(
            "apply",
            "Apply local updates from JSON",
            remote_operation("local_apply_plan", _locals_apply_plan_params),
            output_format="json",
            epilog="""plan JSON:
  [
    {"local_id": "stack(16)@0x100000460", "rename": "count", "decl": "unsigned int count;"},
    {"index": 3, "type": "uint64_t"}
  ]
""",
            params=[
                click.Argument(["function"], help="Function name or address"),
                click.Option(
                    ["--json-file"],
                    type=Path,
                    required=True,
                    help="Read local update plan JSON from this file",
                ),
            ],
        )
    )
    prototype_group = add_group(function_group, "prototype", "Prototype operations")
    prototype_group.add_command(
        Command(
            "show",
            "Show a prototype",
            remote_operation("proto_get"),
            params=[click.Argument(["identifier"], metavar="FUNCTION", help="Function name or address")],
        )
    )
    prototype_group.add_command(
        Command(
            "check",
            "Validate a prototype without applying it",
            remote_operation("proto_check", _prototype_check_params, report=_report_prototype_check),
            output_format="json",
            require_one=(("decl", "decl_file"),),
            params=[
                click.Argument(["function"], help="Function name or address"),
                click.Option(["--decl"], help="Prototype declaration text"),
                click.Option(["--decl-file"], type=Path, help="Read declaration text from this file"),
            ],
        )
    )
    prototype_group.add_command(
        Command(
            "set",
            "Set a prototype",
            remote_operation("proto_set", _prototype_set_params),
            output_format="json",
            require_one=(("decl", "decl_file"),),
            params=[
                click.Argument(["function"], help="Function name or address"),
                click.Option(["--decl"], help="Prototype declaration text"),
                click.Option(["--decl-file"], type=Path, help="Read declaration text from this file"),
                click.Option(
                    ["--propagate-callers"],
                    is_flag=True,
                    help="Also apply the new callee type at matching caller call sites",
                ),
                click.Option(
                    ["--preserve-cc"],
                    is_flag=True,
                    help=(
                        "Keep the existing calling convention and explicit argument/return locations; custom "
                        "locations require unchanged parameter count and type sizes"
                    ),
                ),
            ],
        )
    )
