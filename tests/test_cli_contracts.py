"""Value-preservation contracts at the CLI's text and runtime-admission boundaries."""

from __future__ import annotations

import inspect
import re
import tomllib
from importlib import metadata
from pathlib import Path

import click
import pytest
from hypothesis import example, given
from hypothesis import strategies as st
from packaging.requirements import Requirement

from idac.cli import build_cli, main
from idac.cli.command import Selection, parse_command
from idac.cli.context import merge_parent_context, require_timeout_if_needed, resolve_context
from idac.cli.errors import CliUserError
from idac.compatibility import compatibility_mismatches, runtime_requirements
from idac.nexus import NexusSessionError, translate_nexus_error
from tests import renderer_contracts
from tests.crosshair_inputs import crosshair_inputs, crosshair_text_inputs
from tests.helpers import assert_runtime_requirements_reported

RENDERED_FIELDS = {
    name: function
    for name, function in inspect.getmembers(renderer_contracts, inspect.isfunction)
    if function.__module__ == renderer_contracts.__name__
}


def check_text_field(operation: str, text: str) -> None:
    rendered = RENDERED_FIELDS[operation](text)
    assert isinstance(rendered, str), operation
    # Color, layout, labels and surrounding whitespace can vary. The user
    # must still be able to recover the name, search term, code or diagnostic.
    if text.strip():
        assert text.strip() in rendered, (operation, text, rendered)


@given(text=st.text())
@example(text="entry_変数")
@example(text="line one\nline two")
def test_text_commands_preserve_response_fields(text: str) -> None:
    for operation in RENDERED_FIELDS:
        check_text_field(operation, text)


@pytest.fixture(scope="module")
def solved_text_fields():
    return crosshair_text_inputs(renderer_contracts.__name__, RENDERED_FIELDS)


@pytest.mark.parametrize("operation", RENDERED_FIELDS)
def test_text_commands_preserve_fields_on_generated_paths(operation, solved_text_fields) -> None:
    for text in solved_text_fields[operation]:
        check_text_field(operation, text)


class WireError(Exception):
    def __init__(self, message: str, code: str, status: int, detail: str) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = {"operation": detail}


def translated_error(message: str, code: str, status: int, detail: str) -> NexusSessionError:
    return translate_nexus_error(WireError(message, code, status, detail))


# A conventional provider error fixes the message, HTTP status and operation
# so the secondary solver pass can concentrate its budget on the provider code.
PROVIDER_MESSAGE = "Database request failed"
PROVIDER_STATUS = 503
PROVIDER_OPERATION = "database show"


def translated_provider_code(code: str) -> NexusSessionError:
    return translated_error(PROVIDER_MESSAGE, code, PROVIDER_STATUS, PROVIDER_OPERATION)


def check_wire_error(message: str, code: str, status: int, detail: str) -> None:
    error = translated_error(message, code, status, detail)
    assert isinstance(error, NexusSessionError)
    if code:
        assert error.kind == code
    assert type(error.status) is int and error.status == status
    assert error.details["operation"] == detail
    if message.strip() and "[ida-nexus]" not in message:
        assert message.strip() in str(error)


@given(message=st.text(), code=st.text(), status=st.integers(), detail=st.text())
@example(message="connection lost", code="transport", status=504, detail="metadata")
def test_nexus_error_keeps_remote_details(message, code, status, detail) -> None:
    check_wire_error(message, code, status, detail)


def test_nexus_error_keeps_details_on_generated_paths() -> None:
    for arguments in crosshair_inputs(translated_error):
        check_wire_error(**arguments)
    for arguments in crosshair_inputs(translated_provider_code):
        check_wire_error(PROVIDER_MESSAGE, arguments["code"], PROVIDER_STATUS, PROVIDER_OPERATION)


def runtime_failures(ida_version: str, python_version: str) -> list[str]:
    return compatibility_mismatches(
        {
            "ida": ida_version,
            "python": python_version,
            "ida_nexus": metadata.version("ida-nexus"),
            "ida_domain": metadata.version("ida-domain"),
        }
    )


def check_runtime_minima(ida_version: str, python_version: str) -> None:
    # README Requirements specifies major/minor numerical floors. Check numeric
    # release strings, including zero-padded components and omitted minors.
    failures = runtime_failures(ida_version, python_version)
    expected = {}
    for component, value, minimum in (("ida", ida_version, (9, 4)), ("python", python_version, (3, 11))):
        parts = value.strip().split(".")
        if not all(part.isdecimal() for part in parts) or tuple(int(p) for p in [*parts, "0"][:2]) < minimum:
            expected[component] = ".".join(map(str, minimum))
    assert_runtime_requirements_reported(failures, expected)


version_text = st.one_of(
    st.text(), st.lists(st.integers(0, 100), min_size=1, max_size=4).map(lambda p: ".".join(map(str, p)))
)


@given(ida_version=version_text, python_version=version_text)
@example(ida_version="10", python_version="3.11")
@example(ida_version="9.3.999", python_version="4.0")
@example(ida_version="9.4", python_version="bad")
@example(ida_version="9.3", python_version="3.10")
def test_runtime_minima(ida_version, python_version) -> None:
    check_runtime_minima(ida_version, python_version)


def test_runtime_minima_on_generated_paths() -> None:
    for arguments in crosshair_inputs(runtime_failures):
        check_runtime_minima(**arguments)


def test_cli_preserves_explicit_empty_program_name() -> None:
    assert build_cli(prog="").name == ""


def test_full_help_includes_each_registered_command(capsys) -> None:
    root = build_cli(prog="idac-preview")
    with pytest.raises(SystemExit) as requested:
        main(["--full-help"], prog="idac-preview")
    assert requested.value.code == 0
    sections = {}
    for page in re.split(r"(?m)(?=^Usage: )", capsys.readouterr().out)[1:]:
        usage, body = page.split("\n\n", 1)
        sections[" ".join(usage.split())] = "".join(body.split())

    pending = [click.Context(root, info_name="idac-preview", help_option_names=["-h", "--help"])]
    while pending:
        ctx = pending.pop()
        command = ctx.command
        section = sections[" ".join(ctx.get_usage().split())]
        for param in command.get_params(ctx):
            if row := param.get_help_record(ctx):
                assert "".join(" ".join(row).split()) in section, (ctx.command_path, row)
        if isinstance(command, click.Group):
            pending.extend(click.Context(child, parent=ctx, info_name=name) for name, child in command.commands.items())


def test_top_level_version_matches_installed_distribution(capsys) -> None:
    with pytest.raises(SystemExit) as requested:
        main(["--version"])
    assert requested.value.code == 0
    assert capsys.readouterr().out.strip() == metadata.version("idac")


SELECTION_CLI = build_cli()


def wrapped_selection(
    record: str | None, child_record: str | None, wrapper_timeout: int | None, child_timeout: int | None, required: bool
) -> tuple[str | None, int | None] | None:
    leaf = ["search", "bytes", "00", "--segment", ".text"] if required else ["function", "metadata", "main"]
    outer = parse_command(SELECTION_CLI, ["preview", *leaf])
    inner = outer.wrapped
    assert inner is not None
    outer.selection = Selection(instance=record, timeout=wrapper_timeout)
    inner.selection = Selection(instance=child_record, timeout=child_timeout)
    try:
        merge_parent_context(inner, outer)
        require_timeout_if_needed(inner)
        selected = resolve_context(inner.selection)
        return selected.instance, selected.timeout
    except CliUserError:
        return None


def check_wrapped_selection(record, child_record, wrapper_timeout, child_timeout, required) -> None:
    selected = wrapped_selection(record, child_record, wrapper_timeout, child_timeout, required)
    if (
        child_record is not None
        or child_timeout is not None
        or (required and wrapper_timeout is None)
        or (record is not None and not record.strip())
    ):
        assert selected is None
    else:
        assert isinstance(selected, tuple)
        assert selected == (record.strip() if record is not None else None, wrapper_timeout)


@given(
    record=st.one_of(st.none(), st.text()),
    child_record=st.one_of(st.none(), st.text()),
    wrapper_timeout=st.one_of(st.none(), st.integers(min_value=1)),
    child_timeout=st.one_of(st.none(), st.integers(min_value=1)),
    required=st.booleans(),
)
@example(record="exact-READY-record", child_record=None, wrapper_timeout=17, child_timeout=None, required=True)
@example(record="  ", child_record=None, wrapper_timeout=1, child_timeout=None, required=False)
def test_wrapper_owns_target_and_time_budget(record, child_record, wrapper_timeout, child_timeout, required) -> None:
    check_wrapped_selection(record, child_record, wrapper_timeout, child_timeout, required)


def selection_after_trimming(record: str) -> str | None:
    # str.strip() eagerly explores Unicode whitespace. This additional input
    # generator models its output so the solver can also reach subsequent ID
    # handling. The property replays each record on an ordinary CLI string.
    class TrimmedOption(str):
        def strip(self, chars: str | None = None, /) -> str:
            return record if chars is None else record.strip(chars)

    try:
        return resolve_context(Selection(instance=TrimmedOption(""))).instance
    except CliUserError:
        return None


def test_wrapper_selection_on_generated_paths() -> None:
    for arguments in crosshair_inputs(wrapped_selection):
        check_wrapped_selection(**arguments)
    for arguments in crosshair_inputs(selection_after_trimming):
        check_wrapped_selection(arguments["record"], None, 17, None, True)


def test_remote_dependency_requirements_match_package_declaration() -> None:
    project_file = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with project_file.open("rb") as stream:
        dependencies = tomllib.load(stream)["project"]["dependencies"]
    required = {
        requirement.name: requirement.specifier
        for requirement in map(Requirement, dependencies)
        if requirement.name in {"ida-nexus", "ida-domain"}
    }
    actual = runtime_requirements()
    assert isinstance(actual, dict)
    assert actual == required
