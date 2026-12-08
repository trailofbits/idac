from __future__ import annotations

from pathlib import Path

import click

from ..wire import PreviewReceipt
from .command import (
    Command,
    Invocation,
    OutputOption,
)
from .context import merge_parent_context
from .errors import CliUserError
from .execute import ChildExecutor, CommandWrapper, protect_output_context
from .path_resolution import reject_output_aliases
from .result import CommandResult


def validate_preview_child(parsed: Invocation) -> None:
    if not parsed.command.allow_preview:
        raise CliUserError("command is not available in preview mode")
    outputs = parsed.outputs
    if outputs:
        rendered = ", ".join(f"--{key.replace('_', '-')}" for key in outputs)
        raise CliUserError(
            f"commands wrapped by preview cannot set their own output option(s): {rendered}; use preview --out"
        )


def _preview_payload(*, command: str, result: CommandResult, wrapped_args: Invocation) -> dict[str, object]:
    value = result.value
    if wrapped_args.command.mutating:
        receipt: PreviewReceipt = value
        before = receipt["before"]
        after = receipt["after"]
        undo = {"status": "ok", "mode": receipt["preview_mode"], "persisted": receipt["persisted"]}
        value = receipt["result"]
    else:
        before = after = value
        undo = {"status": "noop", "mode": "read_only", "persisted": False}
    return {
        "command": command,
        "status": "ok" if result.exit_code == 0 else "failed",
        "before": before,
        "after": after,
        "result": value,
        "readback": after,
        "undo": undo,
        "artifacts": list(result.artifacts),
        "stderr": result.stderr_lines,
    }


def run(
    args: Invocation,
    execute_child: ChildExecutor,
) -> CommandResult:
    parsed = args.wrapped
    assert parsed is not None
    validate_preview_child(parsed)
    if not args.in_batch and args.out is None:
        raise CliUserError("preview requires `--out <path.json|path.jsonl>`")
    merge_parent_context(parsed, args)
    if args.out is not None:
        reject_output_aliases(
            Path(args.out),
            [(f"wrapped {name} input", path) for name, path in parsed.inputs()],
            option_label="preview --out",
        )
        protect_output_context(args)
        parsed.protected_context_paths = args.protected_context_paths
    parsed.in_preview = True
    parsed.in_batch = args.in_batch
    result = execute_child(parsed)
    payload = _preview_payload(command=" ".join(args.params["command_tokens"]), result=result, wrapped_args=parsed)
    return CommandResult(
        render_op="preview",
        value=payload,
        exit_code=result.exit_code,
        stderr_lines=list(result.stderr_lines),
        artifacts=list(result.artifacts) if args.in_batch else [],
    )


def register(root: click.Group) -> None:
    root.add_command(
        Command(
            "preview",
            "Run and roll back a command, emitting structured preview data",
            CommandWrapper(run),
            allow_preview=False,
            output_format=None,
            epilog="""examples:
  # Preview a prototype change; omit the leading `idac` from the wrapped command
  idac preview -c sample.i64 -o proto_preview.json function prototype set sub_401000 --decl-file proto.h

  # Preview a local-variable update and write the full before/after JSON
  idac preview -o local_preview.json function locals update sub_401000 \\
    --local-id 'stack(16)@0x1000' --rename count

  # Use -- when the wrapped command begins with an option
  idac preview -o comment_preview.json -- comment set 0x401000 'entry point'
""",
            forward_tokens=True,
            params=[
                OutputOption(["-o", "--out"], help="Write preview JSON or JSONL to this file"),
                click.Argument(
                    ["command_tokens"],
                    metavar="COMMAND...",
                    nargs=-1,
                    required=False,
                    help=(
                        "idac subcommand to preview, without the leading `idac`. Outside batch mode, preview "
                        "requires --out so the full JSON/JSONL artifact is preserved."
                    ),
                ),
            ],
        )
    )
