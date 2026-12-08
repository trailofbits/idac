from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Literal

from ...operations import MUTATING_OPERATIONS, RemoteOperation
from ..command import Action, Invocation, read_decl_or_type_text, read_decl_text_if_present
from ..errors import CliUserError
from ..result import CommandResult

_INFERRED_LOCAL_ID_RE = re.compile(
    # Stable local ids from `function locals list --json` encode storage plus a versioned slot identifier.
    r"^(?:stack\([^)]*\)|reg\([^)]*\)|regpair\([^)]*\)|unknown)@(?:0x[0-9a-fA-F]+|\d+)$",
    re.IGNORECASE,
)


def send_op(args: Invocation, *, op: RemoteOperation, params: dict[str, object]) -> CommandResult:
    operation_mutates = op in MUTATING_OPERATIONS
    if bool(args.command.mutating) != operation_mutates:
        raise RuntimeError(f"CLI mutation metadata is inconsistent for operation {op}")
    session = args.session
    if session is None:
        raise CliUserError(f"{args.command_path} requires a Nexus context")
    value = session.execute_operation(
        op,
        params,
        preview=bool(args.in_preview and operation_mutates),
        operation_label=f"idac: {args.command_path.removeprefix('idac ').strip()}",
    )
    return CommandResult(op, value)


def remote_operation(
    name: RemoteOperation,
    parameters: Callable[[Invocation], dict[str, object]] = lambda args: args.params,
    *,
    report: Callable[[Invocation, CommandResult], None] | None = None,
) -> Action[dict[str, object]]:
    def execute(args: Invocation, params: dict[str, object]) -> CommandResult:
        result = send_op(args, op=name, params=params)
        if report is not None:
            report(args, result)
        return result

    return Action(parameters, execute, operation=name)


def parse_alias_list(values: Sequence[str]) -> list[dict[str, str]]:
    aliases: list[dict[str, str]] = []
    for value in values:
        text = value.strip()
        if "=" not in text:
            raise CliUserError(f"invalid alias `{text}`; expected OLD=NEW")
        source, destination = (part.strip() for part in text.split("=", 1))
        if not source or not destination:
            raise CliUserError(f"invalid alias `{text}`; expected OLD=NEW")
        aliases.append({"from": source, "to": destination})
    return aliases


def _nonnegative_int(value: object, *, label: str) -> int:
    try:
        parsed = int(str(value).strip(), 0)
    except ValueError as exc:
        raise CliUserError(f"{label} must be an integer") from exc
    if parsed < 0:
        raise CliUserError(f"{label} must be greater than or equal to 0")
    return parsed


def parse_bookmark_slot(value: object) -> int:
    return _nonnegative_int(value, label="bookmark slot")


def _local_selector_params(args: Invocation, *, name_param: Literal["old_name", "local_name"]) -> dict[str, object]:
    if args.params["local_id"] and args.params["index"] is not None:
        raise CliUserError("--local-id and --index are mutually exclusive")
    selector_text = str(args.params["selector"] or "").strip()
    if (args.params["local_id"] or args.params["index"] is not None) and selector_text:
        raise CliUserError("do not combine a positional selector with --local-id or --index")
    if args.params["local_id"]:
        return {"local_id": str(args.params["local_id"])}
    if args.params["index"] is not None:
        return {"index": _nonnegative_int(args.params["index"], label="local index")}
    if not selector_text:
        raise CliUserError("local selector is required via selector, --local-id, or --index")
    if re.fullmatch(r"-?\d+", selector_text):
        return {"index": _nonnegative_int(selector_text, label="local index")}
    if _INFERRED_LOCAL_ID_RE.match(selector_text):
        return {"local_id": selector_text}
    return {name_param: selector_text}


def local_rename_params(args: Invocation) -> dict[str, object]:
    return {
        "identifier": str(args.params["function"]),
        "new_name": str(args.params["new_name"]),
        **_local_selector_params(args, name_param="old_name"),
    }


def local_retype_params(args: Invocation) -> dict[str, object]:
    return {
        "identifier": str(args.params["function"]),
        "decl": read_decl_or_type_text(args),
        **_local_selector_params(args, name_param="local_name"),
    }


def local_update_params(args: Invocation) -> dict[str, object]:
    new_name = str(args.params["rename"] or "").strip() or None
    decl = read_decl_text_if_present(args)
    if new_name is None and decl is None:
        raise CliUserError("at least one of --rename or declaration input is required")
    params: dict[str, object] = {"identifier": str(args.params["function"])}
    params.update(_local_selector_params(args, name_param="local_name"))
    if new_name is not None:
        params["new_name"] = new_name
    if decl is not None:
        params["decl"] = decl
    return params
