from __future__ import annotations

import click

from ...doctor import run_doctor
from ..command import Command, Invocation, positive_timeout
from ..result import CommandResult


def _check(args: Invocation) -> CommandResult:
    result = run_doctor(timeout=args.selection.timeout)
    lines: list[str] = []
    if not result["healthy"]:
        lines.append(f"doctor failed: status={result['status']}")
        lines.extend(
            f"{check['component']}.{check['name']}: {check['summary'].strip()}"
            for check in result["checks"]
            if check["status"] == "error"
        )
    return CommandResult("doctor", result, exit_code=0 if result["healthy"] else 1, stderr_lines=lines)


def register(root: click.Group) -> None:
    root.add_command(
        Command(
            "doctor",
            "Inspect the Nexus environment and installed agent plugin versions",
            _check,
            nexus=False,
            allow_preview=False,
            params=[
                click.Option(
                    ["--timeout"],
                    type=positive_timeout,
                    metavar="SECONDS",
                    help="Diagnostic subprocess, Nexus discovery, and probe timeout in seconds",
                )
            ],
        )
    )
