from __future__ import annotations

from pathlib import Path
from typing import Any

import click

from ..command import Command, Invocation, add_group, pattern_options, read_decl_text
from ..commands.common import parse_alias_list, remote_operation
from ..errors import CliUserError
from ..result import CommandResult


def _type_declare_params(args: Invocation) -> dict[str, object]:
    params: dict[str, object] = {
        "decl": read_decl_text(args),
        "aliases": parse_alias_list(args.params["alias"]),
        "clang": bool(args.params["clang"]),
    }
    if "replace" in args.params:
        params["replace"] = bool(args.params["replace"])
    if "bisect" in args.params:
        params["bisect"] = bool(args.params["bisect"])
    return params


def _class_candidates_params(args: Invocation) -> dict[str, object]:
    params = args.params.copy()
    if kinds := params.pop("kind"):
        params["kinds"] = list(kinds)
    return params


def _struct_field_set_params(args: Invocation) -> dict[str, object]:
    return {
        "struct_name": str(args.params["struct_name"]),
        "field_name": str(args.params["field_name"]),
        "offset": args.params["offset"],
        "decl": read_decl_text(args),
    }


def _enum_member_set_params(args: Invocation) -> dict[str, object]:
    params: dict[str, object] = {
        "enum_name": str(args.params["enum_name"]),
        "member_name": str(args.params["member_name"]),
        "value": args.params["value"],
    }
    if args.params["mask"] is not None:
        params["mask"] = args.params["mask"]
    return params


def _large_list_params(args: Invocation) -> dict[str, object]:
    if args.params["pattern"] in (None, "") and args.out is None and not args.wrapper_has_output:
        raise CliUserError("this list can be very large; rerun with a pattern or `--out <path>`")
    return args.params


def _report_type_diagnostics(args: Invocation, result: CommandResult) -> None:
    payload = result.value
    if args.in_preview and args.command.mutating and isinstance(payload, dict):
        payload = payload.get("result")
    if isinstance(payload, dict) and (payload.get("success") is False or int(payload.get("errors") or 0) > 0):
        result.exit_code = 1
        result.stderr_lines = _type_declare_failure_lines(payload, action=f"type {args.command.name}")


def _type_declare_failure_lines(payload: dict[str, Any], *, action: str) -> list[str]:
    errors = int(payload.get("errors") or 0)
    lines = [f"{action} failed: {errors} parser error(s)" if errors else f"{action} failed"]
    bisect = payload.get("bisect")
    if isinstance(bisect, dict):
        failing = bisect.get("failing_declaration")
        if isinstance(failing, dict):
            line = failing.get("line")
            end_line = failing.get("end_line")
            if line not in (None, "") and end_line not in (None, "") and line != end_line:
                location = f"lines {line}-{end_line}"
            elif line not in (None, ""):
                location = f"line {line}"
            else:
                location = "unknown location"
            lines.append(f"first failing declaration #{failing.get('index', '?')} at {location}")
        blocking = bisect.get("blocking_members")
        if isinstance(blocking, list) and blocking:
            lines.append(
                "blocking members: "
                + ", ".join(
                    f"{item.get('type_name', '<unknown>')} {item.get('member_name', '<unknown>')}"
                    for item in blocking
                    if isinstance(item, dict)
                )
            )
    diagnostics = payload.get("diagnostics")
    if isinstance(diagnostics, list):
        diagnostics = [item for item in diagnostics if isinstance(item, dict)]
        displayed = 0
        for item in diagnostics:
            message = str(item.get("message") or item.get("kind") or "diagnostic").strip()
            if not message:
                continue
            line = item.get("line")
            if line not in (None, ""):
                lines.append(f"line {line}: {message}")
            else:
                lines.append(message)
            displayed += 1
            if displayed >= 5:
                break
        remaining = len(diagnostics) - displayed
        if remaining > 0:
            lines.append(f"... {remaining} more diagnostic(s)")
    return lines


def register(root: click.Group) -> None:
    type_group = add_group(root, "type", "Type and structure operations")
    type_group.add_command(
        Command(
            "list",
            "List types",
            remote_operation("type_list", _large_list_params),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[TYPE_FILTER]",
                    required=False,
                    help=(
                        "Select types by one name substring; with --regex, treat as a regex. Omitting this "
                        "filter requires --out because the list may be large."
                    ),
                ),
                *pattern_options("TYPE_FILTER"),
            ],
        )
    )
    type_group.add_command(
        Command(
            "show", "Show one type", remote_operation("type_show"), params=[click.Argument(["name"], help="Type name")]
        )
    )
    type_group.add_command(
        Command(
            "deps",
            "Show a type with IDA-printed dependencies",
            remote_operation("type_deps"),
            params=[click.Argument(["name"], help="Type name")],
        )
    )
    type_group.add_command(
        Command(
            "check",
            "Validate declarations without importing them",
            remote_operation("type_declare_check", _type_declare_params, report=_report_type_diagnostics),
            output_format="json",
            require_one=(("decl", "decl_file"),),
            params=[
                click.Option(["--decl"], help="C/C++ declaration text to validate with IDA's parser"),
                click.Option(
                    ["--decl-file"],
                    type=Path,
                    help="Read C/C++ declarations from this header/source file",
                ),
                click.Option(
                    ["--alias"], multiple=True, metavar="OLD=NEW", help="Rewrite identifiers before validation"
                ),
                click.Option(
                    ["--clang"], is_flag=True, help="Use IDA's clang source parser for more complex C/C++ declarations"
                ),
            ],
        )
    )
    type_group.add_command(
        Command(
            "declare",
            "Import declarations into local types",
            remote_operation("type_declare", _type_declare_params, report=_report_type_diagnostics),
            output_format="json",
            require_one=(("decl", "decl_file"),),
            epilog="""examples:
  # Import a recovered C/C++ header into IDA local types
  idac type declare --replace --decl-file recovered_types.h -c sample.i64

  # Diagnose the first declaration that IDA rejects
  idac type declare --replace --bisect --decl-file recovered_types.h -c sample.i64

  # Use IDA's clang parser for template-heavy or modern C++ declarations
  idac type declare --clang --decl-file recovered_templates.hpp -c sample.i64
""",
            params=[
                click.Option(["--decl"], help="C/C++ declaration text to import into IDA local types"),
                click.Option(
                    ["--decl-file"],
                    type=Path,
                    help="Read C/C++ declarations from this header/source file",
                ),
                click.Option(["--replace"], is_flag=True, help="Replace existing named local types when names collide"),
                click.Option(["--alias"], multiple=True, metavar="OLD=NEW", help="Rewrite identifiers before import"),
                click.Option(
                    ["--bisect"], is_flag=True, help="Diagnose the first failing declaration on import failure"
                ),
                click.Option(
                    ["--clang"], is_flag=True, help="Use IDA's clang source parser for more complex C/C++ declarations"
                ),
            ],
        )
    )
    class_group = add_group(type_group, "class", "C++ class-oriented operations")
    class_group.add_command(
        Command(
            "list",
            "List C++ class types",
            remote_operation("class_list"),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[CLASS_FILTER]",
                    required=False,
                    help="Select classes by one name substring; with --regex, treat as a regex.",
                ),
                *pattern_options("CLASS_FILTER"),
            ],
        )
    )
    class_group.add_command(
        Command(
            "candidates",
            "Find likely class-related names and symbols",
            remote_operation("class_candidates", _class_candidates_params),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[CANDIDATE_FILTER]",
                    required=False,
                    help=(
                        "Select candidate names by one substring; with --regex, treat as a regex. Use --kind "
                        "to narrow candidate categories."
                    ),
                ),
                *pattern_options("CANDIDATE_FILTER"),
                click.Option(
                    ["--kind"],
                    multiple=True,
                    type=click.Choice(
                        (
                            "local_type",
                            "symbol",
                            "vtable_symbol",
                            "typeinfo_symbol",
                            "typeinfo_name_symbol",
                            "function_symbol",
                        )
                    ),
                    help="Filter candidate rows by kind; may be specified multiple times",
                ),
            ],
        )
    )
    class_group.add_command(
        Command(
            "show",
            "Show one C++ class",
            remote_operation("class_show"),
            params=[click.Argument(["name"], help="Class name")],
        )
    )
    class_group.add_command(
        Command(
            "hierarchy",
            "Show base and derived classes",
            remote_operation("class_hierarchy"),
            params=[click.Argument(["name"], help="Class name")],
        )
    )
    class_group.add_command(
        Command(
            "fields",
            "Show class fields",
            remote_operation("class_fields"),
            params=[
                click.Argument(["name"], help="Class name"),
                click.Option(
                    ["--derived-only"], is_flag=True, help="Only show fields declared directly on the target class"
                ),
            ],
        )
    )
    class_group.add_command(
        Command(
            "vtable",
            "Show the vtable type for a class",
            remote_operation("class_vtable"),
            params=[
                click.Argument(["name"], help="Class name"),
                click.Option(
                    ["--runtime"], is_flag=True, help="Also resolve the runtime vtable symbol and raw slot targets"
                ),
            ],
        )
    )
    struct_group = add_group(type_group, "struct", "Structure operations")
    struct_group.add_command(
        Command(
            "list",
            "List structs and unions",
            remote_operation("struct_list", _large_list_params),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[STRUCT_FILTER]",
                    required=False,
                    help=(
                        "Select structs/unions by one name substring; with --regex, treat as a regex. "
                        "Omitting this filter requires --out because the list may be large."
                    ),
                ),
                *pattern_options("STRUCT_FILTER"),
            ],
        )
    )
    struct_group.add_command(
        Command(
            "show",
            "Show one struct",
            remote_operation("struct_show"),
            params=[click.Argument(["name"], help="Struct or union name")],
        )
    )
    field_group = add_group(struct_group, "field", "Operate on struct fields")
    field_group.add_command(
        Command(
            "set",
            "Set or replace a struct field",
            remote_operation("struct_field_set", _struct_field_set_params),
            output_format="json",
            require_one=(("decl", "decl_file"),),
            params=[
                click.Argument(["struct_name"], help="Struct or union name"),
                click.Argument(["field_name"], help="Struct field name"),
                click.Option(["--offset"], required=True, help="Field offset within the struct or union"),
                click.Option(["--decl"], help="Struct field declaration text"),
                click.Option(["--decl-file"], type=Path, help="Read declaration text from this file"),
            ],
        )
    )
    field_group.add_command(
        Command(
            "rename",
            "Rename a struct field",
            remote_operation("struct_field_rename"),
            output_format="json",
            params=[
                click.Argument(["struct_name"], help="Struct or union name"),
                click.Argument(["field_name"], help="Struct field name"),
                click.Argument(["new_name"], help="Replacement name"),
            ],
        )
    )
    field_group.add_command(
        Command(
            "delete",
            "Delete a struct field",
            remote_operation("struct_field_delete"),
            output_format="json",
            params=[
                click.Argument(["struct_name"], help="Struct or union name"),
                click.Argument(["field_name"], help="Struct field name"),
            ],
        )
    )
    enum_group = add_group(type_group, "enum", "Enum operations")
    enum_group.add_command(
        Command(
            "list",
            "List enums",
            remote_operation("enum_list", _large_list_params),
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="[ENUM_FILTER]",
                    required=False,
                    help=(
                        "Select enums by one name substring; with --regex, treat as a regex. Omitting this "
                        "filter requires --out because the list may be large."
                    ),
                ),
                *pattern_options("ENUM_FILTER"),
            ],
        )
    )
    enum_group.add_command(
        Command(
            "show", "Show one enum", remote_operation("enum_show"), params=[click.Argument(["name"], help="Enum name")]
        )
    )
    member_group = add_group(enum_group, "member", "Operate on enum members")
    member_group.add_command(
        Command(
            "set",
            "Set or add an enum member",
            remote_operation("enum_member_set", _enum_member_set_params),
            output_format="json",
            params=[
                click.Argument(["enum_name"], help="Enum name"),
                click.Argument(["member_name"], help="Enum member name"),
                click.Option(["--value"], required=True, help="Enum member value"),
                click.Option(["--mask"], help="Optional enum bitmask value"),
            ],
        )
    )
    member_group.add_command(
        Command(
            "rename",
            "Rename an enum member",
            remote_operation("enum_member_rename"),
            output_format="json",
            params=[
                click.Argument(["enum_name"], help="Enum name"),
                click.Argument(["member_name"], help="Enum member name"),
                click.Argument(["new_name"], help="Replacement name"),
            ],
        )
    )
    member_group.add_command(
        Command(
            "delete",
            "Delete an enum member",
            remote_operation("enum_member_delete"),
            output_format="json",
            params=[
                click.Argument(["enum_name"], help="Enum name"),
                click.Argument(["member_name"], help="Enum member name"),
            ],
        )
    )
