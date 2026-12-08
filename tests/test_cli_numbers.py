from __future__ import annotations

import math
import subprocess
from contextlib import redirect_stderr, suppress
from io import StringIO

import click
import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from idac.cli import build_cli, main
from idac.cli.command import parse_command
from tests.crosshair_inputs import crosshair_inputs

CLI = build_cli()


def check_numeric_option(option: str, raw: str) -> None:
    command = ["function", "list"] if option == "limit" else ["targets", "list"]
    argv = [*command, f"--{option}={raw}"]
    numeric_type = int if option == "limit" else float
    try:
        expected = numeric_type(raw)
    except ValueError:
        expected = None

    if expected is None or expected <= 0 or (option == "timeout" and not math.isfinite(expected)):
        with redirect_stderr(StringIO()) as diagnostic, pytest.raises(SystemExit) as rejection:
            main(argv)
        assert rejection.value.code == 2
        assert diagnostic.getvalue().strip()
    else:
        invocation = parse_command(CLI, argv)
        actual = invocation.selection.timeout if option == "timeout" else invocation.params["limit"]
        assert type(actual) is numeric_type
        assert actual == expected


@pytest.mark.parametrize("option", ["limit", "timeout"])
@given(raw=st.one_of(st.text(), st.integers().map(str), st.floats().map(str)))
@example(raw="-1")
@example(raw="-0.0")
@example(raw="0")
@example(raw="1")
@example(raw="5e-324")
@example(raw="1e309")
@example(raw="nan")
@example(raw="all")
@example(raw=" +42 ")
def test_cli_numeric_options(option, raw) -> None:
    check_numeric_option(option, raw)


# Keep the option fixed while CrossHair explores values through the CLI.
def parse_function_limit(raw: str) -> None:
    with suppress(click.UsageError):
        parse_command(CLI, ["function", "list", "--limit", raw])


def parse_targets_timeout(raw: str) -> None:
    with suppress(click.UsageError):
        parse_command(CLI, ["targets", "list", "--timeout", raw])


@pytest.mark.parametrize(("option", "parse"), [("limit", parse_function_limit), ("timeout", parse_targets_timeout)])
def test_cli_numeric_options_on_generated_paths(option, parse) -> None:
    for arguments in crosshair_inputs(parse, seconds=15):
        check_numeric_option(option, arguments["raw"])


def test_crosshair_failure_exposes_tool_diagnostic(tmp_path, monkeypatch, capfd) -> None:
    (tmp_path / "crosshair.py").write_text("import sys\nsys.stderr.write('solver could not start\\n')\nsys.exit(7)\n")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    with pytest.raises(subprocess.CalledProcessError) as failure:
        crosshair_inputs(parse_function_limit)
    assert failure.value.returncode == 7
    assert "solver could not start" in capfd.readouterr().err
