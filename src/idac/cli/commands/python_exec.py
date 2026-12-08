from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import click

from ..command import Action, Command, Invocation, add_group, read_input_text
from ..errors import CliUserError
from ..result import CommandResult

_CONVENIENCE_MODULES = (
    "idaapi",
    "ida_auto",
    "ida_bytes",
    "ida_entry",
    "ida_frame",
    "ida_funcs",
    "ida_hexrays",
    "ida_ida",
    "ida_idc",
    "ida_idp",
    "ida_kernwin",
    "ida_lines",
    "ida_loader",
    "ida_moves",
    "ida_name",
    "ida_nalt",
    "ida_range",
    "ida_segment",
    "ida_strlist",
    "ida_typeinf",
    "ida_ua",
    "ida_undo",
    "ida_xref",
    "idautils",
    "idc",
)


def _nexus_python_source(user_code: str, filename: str) -> str:
    """Wrap user code in a stateless JSON-safe Nexus call."""

    return f"""\
import importlib as _idac_importlib
import json as _idac_json
for _idac_module_name in {_CONVENIENCE_MODULES!r}:
    try:
        globals()[_idac_module_name] = _idac_importlib.import_module(_idac_module_name)
    except (ImportError, OSError):
        pass
__file__ = {filename!r}
result = None
exec(compile({user_code!r}, {filename!r}, "exec"), globals(), globals())
_idac_result = result
try:
    _idac_json.dumps(_idac_result)
except (TypeError, ValueError):
    _idac_json_result = None
else:
    _idac_json_result = _idac_result
{{"result": _idac_json_result, "result_repr": repr(_idac_result)}}
"""


@dataclass(frozen=True)
class PythonSource:
    code: str
    filename: str = "<idac py exec>"

    def __post_init__(self) -> None:
        if not self.code.strip():
            raise CliUserError("Python input must not be empty")


def _python_source(args: Invocation) -> PythonSource | None:
    if args.params["stdin"]:
        return None  # Lint must leave stdin for execution.
    if args.params["code"] is not None:
        return PythonSource(args.params["code"])
    path: Path = args.params["script"]
    return PythonSource(read_input_text(path, require_regular=True), str(path.resolve()))


def _validate_result(value: object) -> None:
    if not isinstance(value, dict) or "result" not in value or not isinstance(value.get("result_repr"), str):
        raise CliUserError("Nexus returned an invalid Python result")


def _exec(args: Invocation, source: PythonSource | None) -> CommandResult:
    if source is None:
        source = PythonSource(sys.stdin.read())
    session = args.session
    if session is None:
        raise CliUserError("py exec requires a Nexus context")
    execution = session.execute_python(
        _nexus_python_source(source.code, source.filename),
        filename=source.filename,
        operation_label="idac: py exec",
        validate_result=_validate_result,
    )
    return CommandResult(
        "python_exec", {**execution["result"], "stdout": execution["stdout"], "stderr": execution["stderr"]}
    )


def register(root: click.Group) -> None:
    py_group = add_group(root, "py", "Execute stateless Python through ida-nexus")
    py_group.add_command(
        Command(
            "exec",
            "Execute Python code",
            Action(_python_source, _exec),
            allow_preview=False,
            mutating=True,
            require_one=(("code", "stdin", "script"),),
            params=[
                click.Option(["--code"], help="Execute inline Python code"),
                click.Option(["--stdin"], is_flag=True, help="Read Python code from stdin"),
                click.Option(["--script"], type=Path, help="Read Python code from a regular local file"),
            ],
        )
    )
