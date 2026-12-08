from __future__ import annotations

import json
import sys

import click

from ..nexus import NexusSessionError
from ..output import OutputFormat, OutputTooLargeError
from ..version import VERSION
from . import batch, preview
from .command import full_help_option, parse_command, target_options
from .commands import (
    bookmark,
    comment,
    database,
    doctor,
    function,
    misc,
    python_exec,
    search,
    segment,
    setup,
    targets,
    top_level,
    type_commands,
)
from .errors import CliUserError, error_diagnostic
from .execute import execute_parsed  # noqa: TID251 -- the CLI owns the top-level dispatch.
from .serialize import artifact_notice, emit_result


def build_cli(*, prog: str = "idac") -> click.Group:
    root = click.Group(
        prog,
        help="Agent-friendly CLI for IDA",
        params=[
            full_help_option(),
            *target_options(timeout_help="Nexus startup, analysis, and operation timeout in seconds"),
        ],
        context_settings={"help_option_names": ["-h", "--help"]},
    )
    click.version_option(VERSION, message="%(version)s")(root)
    doctor.register(root)
    database.register(root)
    function.register(root)
    segment.register(root)
    setup.register(root)
    targets.register(root)
    top_level.register(root)
    search.register(root)
    bookmark.register(root)
    comment.register(root)
    type_commands.register(root)
    batch.register(root)
    python_exec.register(root)
    preview.register(root)
    misc.register(root)
    return root


def _print_error_payload(fmt: OutputFormat, exc: OutputTooLargeError) -> None:
    if fmt in {"json", "jsonl"}:
        payload = {
            "ok": False,
            "code": "output_too_large",
            "error": str(exc),
            "chars": exc.chars,
            "limit": exc.limit,
            "rerun_with_out": True,
        }
        if exc.hint:
            payload["hint"] = exc.hint
        rendered = json.dumps(payload, indent=None if fmt == "jsonl" else 2, sort_keys=True)
        print(rendered, file=sys.stderr)
        return
    print(str(exc), file=sys.stderr)


def main(argv: list[str] | None = None, *, prog: str = "idac") -> int:
    root = build_cli(prog=prog)
    try:
        args = parse_command(root, sys.argv[1:] if argv is None else argv)
    except CliUserError as exc:
        print(error_diagnostic(exc), file=sys.stderr)
        return 1
    except click.exceptions.Exit as exc:
        raise SystemExit(exc.exit_code) from None
    except click.ClickException as exc:
        exc.show()
        raise SystemExit(exc.exit_code) from None
    try:
        result = execute_parsed(args)
        if result.output_emitted:
            return result.exit_code
        if args.command.name == "batch":
            if args.out is None:
                emit_result(result, fmt="json", out_path=None)
                return result.exit_code
            artifacts = result.artifacts
        else:
            fmt = "json" if args.command.name == "preview" else args.format
            artifacts = emit_result(result, fmt=fmt, out_path=args.out)
        if result.exit_code == 0:
            for artifact in artifacts:
                print(artifact_notice(result, artifact), file=sys.stderr)
        else:
            for line in result.stderr_lines:
                if text := line.rstrip():
                    print(text, file=sys.stderr)
        return result.exit_code
    except click.exceptions.Exit as exc:
        return exc.exit_code
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except SystemExit as exc:
        # Python's process exit handler omits exception notes for all exit codes.
        for note in getattr(exc, "__notes__", ()):
            print(f"note: {note}", file=sys.stderr)
        if isinstance(exc.code, int):
            return exc.code
        raise
    except OutputTooLargeError as exc:
        _print_error_payload(args.format, exc)
        return 1
    except KeyboardInterrupt as exc:
        journal = args.interrupted_batch
        if journal is None:
            if args.batch_journal_pending:
                exc.add_note(f"could not confirm the final journal at {args.out}. Its visible contents may be stale")
            print(error_diagnostic(exc, "interrupted"), file=sys.stderr)
        elif args.out is None:
            try:
                emit_result(journal, fmt="json", out_path=None)
            except BaseException as output_error:
                exc.add_note(f"writing the interrupted batch to stdout failed: {error_diagnostic(output_error)}")
                print(error_diagnostic(exc, "interrupted"), file=sys.stderr)
        else:
            for line in journal.stderr_lines:
                print(line, file=sys.stderr)
        return 130
    except (NexusSessionError, CliUserError, OSError) as exc:
        print(error_diagnostic(exc), file=sys.stderr)
        return 1
