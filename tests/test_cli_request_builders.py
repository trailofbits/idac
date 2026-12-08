from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from idac.cli import main
from idac.nexus import NexusSessionError
from tests.helpers import assert_output_conflict


def test_function_list_rejects_zero_limit(capsys) -> None:
    with pytest.raises(SystemExit) as error:
        main(["function", "list", "--limit", "0"])

    assert error.value.code == 2
    assert "--limit" in capsys.readouterr().err


@pytest.mark.parametrize("color_control", ["NO_COLOR", "IDAC_COLOR"])
def test_doctor_respects_color_disabling_environment(
    color_control: str, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(
        "idac.cli.commands.doctor.run_doctor",
        lambda **_kwargs: {"status": "ok", "healthy": True, "checks": []},
    )
    monkeypatch.setattr("idac.cli.serialize.sys.stdout.isatty", lambda: True)
    monkeypatch.delenv("IDAC_COLOR", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)

    assert main(["doctor"]) == 0
    assert "\x1b[" in capsys.readouterr().out

    monkeypatch.setenv(color_control, "1" if color_control == "NO_COLOR" else "never")
    assert main(["doctor"]) == 0
    assert "\x1b[" not in capsys.readouterr().out


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "sample.i64"
    path.touch()
    return path


@pytest.fixture
def capture_nexus(monkeypatch: pytest.MonkeyPatch):
    class CaptureSession:
        instances: ClassVar[list[CaptureSession]] = []
        target: ClassVar[SimpleNamespace | None] = None
        functions: ClassVar[list[dict[str, str]]] = [{"name": "demo", "address": "0x1000"}]
        fail_decompile_for: ClassVar[set[str]] = set()

        def __init__(self, **_kwargs: object) -> None:
            self.handle = SimpleNamespace(
                instance=self.target or SimpleNamespace(idb_path=_kwargs.get("locator"), exe_path=None)
            )
            self.calls: list[dict[str, Any]] = []
            self.__class__.instances.append(self)

        def execute_operation(
            self,
            op: str,
            params: dict[str, Any],
            *,
            preview: bool,
            operation_label: str,
        ) -> Any:
            self.calls.append({"op": op, "params": params})
            if op == "function_list":
                return self.functions
            if op == "function_show":
                return next(item for item in self.functions if item["name"] == params["identifier"])
            if op == "decompile" and params["identifier"] in self.fail_decompile_for:
                raise NexusSessionError("decompilation failed (see log for more details)", kind="operation_failed")
            if op in {"decompile", "disasm", "disasm_range", "ctree"}:
                return {"text": f"{op} output\n"}
            if op in {"type_declare", "type_declare_check"}:
                return {"success": True, "errors": 0}
            return {}

        def close(self) -> None:
            return None

    monkeypatch.setattr("idac.nexus.NexusSession", CaptureSession)
    return CaptureSession


def test_prototype_set_can_preserve_existing_calling_convention(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            ["function", "prototype", "set", "main", "--preserve-cc", "--decl", "int main(void);", "-c", str(database)]
        )
        == 0
    )
    assert capture_nexus.instances[0].calls[0]["params"] == {
        "identifier": "main",
        "decl": "int main(void);",
        "preserve_cc": True,
    }
    capsys.readouterr()


@pytest.mark.skipif(not Path("/dev/fd").is_dir(), reason="requires file descriptor paths")
@pytest.mark.parametrize("batch", [False, True])
def test_type_check_accepts_a_pipe_as_declaration_input(database, capture_nexus, tmp_path, batch) -> None:
    declaration = "typedef int sample_t;\n"
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as source:
        with os.fdopen(writer, "w", encoding="utf-8") as sink:
            sink.write(declaration)
        command = ["type", "check", "--decl-file", f"/dev/fd/{source.fileno()}"]
        if batch:
            commands = tmp_path / "commands.idac"
            commands.write_text(shlex.join(command) + "\n")
            command = ["batch", str(commands)]
        assert main([*command, "-c", str(database)]) == 0
    [call] = capture_nexus.instances[0].calls
    assert call["params"]["decl"] == declaration


def test_local_update_uses_stable_selector_on_the_wire(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            [
                "function",
                "locals",
                "update",
                "main",
                "--local-id",
                "stack(-16)@0x401000",
                "--rename",
                "sum_value",
                "--decl",
                "unsigned int sum_value;",
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == {
        "identifier": "main",
        "local_id": "stack(-16)@0x401000",
        "new_name": "sum_value",
        "decl": "unsigned int sum_value;",
    }
    capsys.readouterr()


@pytest.mark.parametrize(
    ("selector_args", "expected_selector"),
    [
        (["v4"], {"old_name": "v4"}),
        (["--index", "4"], {"index": 4}),
    ],
)
def test_local_rename_selector_forms_reach_the_wire(
    selector_args: list[str],
    expected_selector: dict[str, object],
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert (
        main(
            [
                "function",
                "locals",
                "rename",
                "main",
                *selector_args,
                "--new-name",
                "msg_buffer",
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["op"] == "local_rename"
    assert capture_nexus.instances[0].calls[0]["params"] == {
        "identifier": "main",
        "new_name": "msg_buffer",
        **expected_selector,
    }
    capsys.readouterr()


def test_local_retype_expands_type_shorthand_on_the_wire(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            [
                "function",
                "locals",
                "retype",
                "main",
                "v4",
                "--type",
                "unsigned int",
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == {
        "identifier": "main",
        "local_name": "v4",
        "decl": "unsigned int __idac_local;",
    }
    capsys.readouterr()


@pytest.mark.parametrize(
    ("command", "message"),
    [
        (
            ["function", "locals", "rename", "main", "--new-name", "renamed"],
            "local selector is required",
        ),
        (
            [
                "function",
                "locals",
                "rename",
                "main",
                "v4",
                "--index",
                "4",
                "--new-name",
                "renamed",
            ],
            "do not combine a positional selector",
        ),
        (
            [
                "function",
                "locals",
                "retype",
                "main",
                "--local-id",
                "stack(-16)@0x401000",
                "--index",
                "4",
                "--type",
                "int",
            ],
            "--local-id and --index are mutually exclusive",
        ),
    ],
)
def test_local_selector_conflicts_fail_before_dispatch(
    command: list[str],
    message: str,
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert main([*command, "-c", str(database)]) == 1

    assert message in capsys.readouterr().err
    assert all(not session.calls for session in capture_nexus.instances)


@pytest.mark.parametrize("write_summary", [False, True])
@pytest.mark.parametrize("from_file", [False, True])
def test_decompilemany_writes_requested_artifacts_and_manifest(
    write_summary: bool,
    from_file: bool,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    out_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.json"
    functions = tmp_path / "functions.txt"
    selector = ["demo", "--regex"]
    if from_file:
        functions.write_text("# one exact identifier\ndemo\n")
        selector = ["--functions-file", str(functions)]

    assert (
        main(
            [
                "decompilemany",
                *selector,
                "--out-dir",
                str(out_dir),
                "--f5",
                "--disasm",
                "--ctree",
                "-c",
                str(database),
                *(["--out", str(summary_path)] if write_summary else []),
            ]
        )
        == 0
    )

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["pattern"] == (None if from_file else "demo")
    assert manifest["file"] == (str(functions) if from_file else None)
    assert manifest["functions_total"] == 1
    assert manifest["functions_succeeded"] == 1
    assert manifest["functions_failed"] == 0

    [function] = manifest["functions"]
    assert function["identifier"] == "demo"
    assert function["ok"] is True
    assert set(function["artifacts"]) == {"decompile", "disasm", "ctree"}
    for kind, path in function["artifacts"].items():
        assert Path(path).read_text(encoding="utf-8") == f"{kind} output\n"

    calls = capture_nexus.instances[0].calls
    if from_file:
        assert {"op": "function_show", "params": {"identifier": "demo"}} in calls
    else:
        assert {"op": "function_list", "params": {"pattern": "demo", "regex": True, "ignore_case": False}} in calls
    assert {"op": "decompile", "params": {"identifier": "demo", "no_cache": True}} in calls
    if write_summary:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        assert (summary["pattern"], summary["file"]) == (manifest["pattern"], manifest["file"])
        assert summary["manifest_path"] == str(out_dir / "manifest.json")
        assert summary["functions_succeeded"] == 1
    capsys.readouterr()


def test_decompilemany_uses_distinct_bounded_names_for_long_functions(
    database: Path, capture_nexus, tmp_path: Path, capsys
) -> None:
    long_name = "A" * 230
    capture_nexus.functions = [
        {"name": long_name, "address": "0x1000"},
        {"name": long_name + "B", "address": "0x1001"},
    ]
    out_dir = tmp_path / "decompiled"

    assert main(["decompilemany", "*", "--out-dir", str(out_dir), "-c", str(database)]) == 0

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["functions_succeeded"] == 2
    paths = [Path(entry["artifact_path"]) for entry in manifest["functions"]]
    assert len(set(paths)) == 2
    assert all(len(path.name.encode("utf-8")) <= 255 and path.is_file() for path in paths)
    capsys.readouterr()


@pytest.mark.parametrize("failed_count", [10, 11, 13])
def test_decompilemany_reports_partial_failures_and_preserves_successful_output(
    failed_count: int, database: Path, capture_nexus, tmp_path: Path, capsys
) -> None:
    capture_nexus.functions = [
        {"name": f"fn_{index}", "address": f"0x{index + 0x1000:x}"} for index in range(failed_count + 1)
    ]
    capture_nexus.fail_decompile_for = {f"fn_{index}" for index in range(failed_count)}
    out_dir = tmp_path / "decompiled"

    assert main(["decompilemany", "*", "--out-dir", str(out_dir), "-c", str(database)]) == 1

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["functions_total"] == failed_count + 1
    assert manifest["functions_succeeded"] == 1
    assert manifest["functions_failed"] == failed_count
    assert sum(entry["ok"] is False for entry in manifest["functions"]) == failed_count
    assert Path(manifest["functions"][-1]["artifact_path"]).is_file()
    lines = capsys.readouterr().err.splitlines()
    details = [(i, match.group()) for i, line in enumerate(lines) if (match := re.search(r"fn_\d+", line))]
    assert sorted(name for _, name in details) == [f"fn_{i}" for i in range(10)]
    notice = "\n".join(lines[details[-1][0] + 1 :]).strip()
    omitted = failed_count - len(details)
    if omitted:
        assert str(omitted) in re.findall(r"\d+", notice)
    else:
        assert not notice


@pytest.mark.parametrize("alias", ["direct", "normalized", "symlink", "hardlink", "missing_literal_tilde"])
def test_decompilemany_rejects_combined_output_aliasing_summary(
    alias: str,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
    monkeypatch,
) -> None:
    combined_path = tmp_path / "dump.c"
    summary_path = combined_path
    if alias == "missing_literal_tilde":
        monkeypatch.chdir(tmp_path)
        combined_path = Path("~") / "dump.c"
        combined_path.parent.mkdir()
        summary_path = tmp_path / combined_path
    else:
        combined_path.write_text("previous pseudocode\n", encoding="utf-8")
    if alias == "normalized":
        (tmp_path / "nested").mkdir()
        summary_path = tmp_path / "nested" / ".." / "dump.c"
    elif alias in {"symlink", "hardlink"}:
        summary_path = tmp_path / "summary.json"
        if alias == "symlink":
            summary_path.symlink_to(combined_path)
        else:
            summary_path.hardlink_to(combined_path)

    assert (
        main(
            [
                "decompilemany",
                "demo",
                "--out-file",
                str(combined_path),
                "--out",
                str(summary_path),
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert_output_conflict(capsys.readouterr().err, summary_path, "--out-file", "--out")
    if alias == "missing_literal_tilde":
        assert not combined_path.exists()
    else:
        assert combined_path.read_text(encoding="utf-8") == "previous pseudocode\n"
    assert all(not session.calls for session in capture_nexus.instances)


def test_decompilemany_writes_combined_output_and_separate_summary(
    database: Path, capture_nexus, tmp_path: Path, capsys
) -> None:
    combined_path = tmp_path / "dump.c"
    summary_path = tmp_path / "summary.json"

    assert (
        main(
            [
                "decompilemany",
                "demo",
                "--out-file",
                str(combined_path),
                "--out",
                str(summary_path),
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert combined_path.read_text(encoding="utf-8") == "decompile output\n"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["functions_succeeded"] == 1
    assert summary["out_file"] == str(combined_path)
    capsys.readouterr()


@pytest.mark.parametrize(
    ("filename", "hardlink"),
    [
        ("manifest.json", False),
        ("manifest.json", True),
        ("demo_0x1000.c", False),
        ("demo_0x1000.asm", False),
        ("demo_0x1000.ctree", False),
    ],
)
def test_decompilemany_rejects_generated_artifacts_aliasing_database(
    filename: str,
    hardlink: bool,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    database.write_bytes(b"original database")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    artifact = out_dir / filename
    if hardlink:
        artifact.hardlink_to(database)
    else:
        artifact.symlink_to(database)

    assert (
        main(
            [
                "decompilemany",
                "demo",
                "--out-dir",
                str(out_dir),
                "--disasm",
                "--ctree",
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert_output_conflict(capsys.readouterr().err, database, "--out-dir")
    assert database.read_bytes() == b"original database"
    assert list(out_dir.iterdir()) == [artifact]


@pytest.mark.parametrize("protected_key", ["idb_path", "exe_path"])
def test_decompilemany_protects_resolved_instance_files(
    protected_key: str,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    binary = tmp_path / "sample"
    database.write_bytes(b"original database")
    binary.write_bytes(b"original executable")
    capture_nexus.target = SimpleNamespace(idb_path=str(database), exe_path=str(binary))
    selected_file = database if protected_key == "idb_path" else binary
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "manifest.json").symlink_to(selected_file)

    assert main(["decompilemany", "demo", "--out-dir", str(out_dir), "--instance", "ready-record"]) == 1

    assert_output_conflict(capsys.readouterr().err, selected_file, "--out-dir")
    assert database.read_bytes() == b"original database"
    assert binary.read_bytes() == b"original executable"
    assert not (out_dir / "demo_0x1000.c").exists()


def test_decompilemany_protects_function_selection_file(
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    selection = tmp_path / "functions.txt"
    selection.write_text("demo\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    artifact = out_dir / "demo_0x1000.c"
    artifact.symlink_to(selection)

    assert (
        main(
            [
                "decompilemany",
                "--functions-file",
                str(selection),
                "--out-dir",
                str(out_dir),
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert_output_conflict(capsys.readouterr().err, selection, "--out-dir")
    assert selection.read_text(encoding="utf-8") == "demo\n"
    assert list(out_dir.iterdir()) == [artifact]


@pytest.mark.parametrize("conflict", ["database", "earlier artifact", "manifest"])
def test_decompilemany_checks_all_generated_paths_before_writing(
    conflict: str,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    capture_nexus.functions.append({"name": "later", "address": "0x2000"})
    database.write_bytes(b"original database")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    existing_output = out_dir / "demo_0x1000.c"
    existing_output.write_text("previous output\n", encoding="utf-8")
    manifest = out_dir / "manifest.json"
    protected = {"database": database, "earlier artifact": existing_output, "manifest": manifest}[conflict]
    (out_dir / "later_0x2000.c").symlink_to(protected)

    assert main(["decompilemany", "*", "--out-dir", str(out_dir), "-c", str(database)]) == 1

    assert_output_conflict(capsys.readouterr().err, protected, "--out-dir")
    assert database.read_bytes() == b"original database"
    assert existing_output.read_text(encoding="utf-8") == "previous output\n"
    assert not manifest.exists()


def test_decompilemany_rejects_extra_positional_filters(database: Path, capture_nexus, tmp_path: Path, capsys) -> None:
    assert (
        main(
            [
                "decompilemany",
                "main",
                "helper",
                "--out-dir",
                str(tmp_path / "out"),
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert "accepts one FUNCTION_FILTER" in capsys.readouterr().err
    assert all(not session.calls for session in capture_nexus.instances)


@pytest.mark.parametrize(
    ("filename", "alias"),
    [
        ("demo_0x1000.c", "direct"),
        ("manifest.json", "symlink"),
        ("demo_0x1000.asm", "hardlink"),
        ("demo_0x1000.ctree", "symlink"),
    ],
)
def test_decompilemany_batch_artifacts_preserve_later_input(
    filename: str,
    alias: str,
    database: Path,
    capture_nexus,
    tmp_path: Path,
    capsys,
) -> None:
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()
    artifact = out_dir / filename
    declarations = artifact if alias == "direct" else tmp_path / "types.h"
    declarations.write_text("typedef int preserved_type;\n", encoding="utf-8")
    if alias == "symlink":
        artifact.symlink_to(declarations)
    elif alias == "hardlink":
        artifact.hardlink_to(declarations)
    batch_file = tmp_path / "commands.idac"
    source_path = declarations.relative_to(tmp_path)
    batch_file.write_text(
        f"decompilemany demo --out-dir artifacts --disasm --ctree\ntype declare --decl-file {source_path}\n",
        encoding="utf-8",
    )
    journal = tmp_path / "batch.json"

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(journal), "--fail-fast"]) == 1

    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["results"][0]["status"] == "failed"
    assert_output_conflict(payload["results"][0]["stderr"], declarations, "--out-dir", "--decl-file", input_line=2)
    assert declarations.read_text(encoding="utf-8") == "typedef int preserved_type;\n"
    assert list(out_dir.iterdir()) == [artifact]
    capsys.readouterr()


@pytest.mark.parametrize(
    ("selector_args", "expected_op", "expected_params"),
    [
        (["main"], "disasm", {"identifier": "main"}),
        (["--start", "0x1000", "--end", "0x1010"], "disasm_range", {"start": "0x1000", "end": "0x1010"}),
    ],
)
def test_disasm_selector_forms_choose_the_wire_operation(
    selector_args: list[str],
    expected_op: str,
    expected_params: dict[str, object],
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert main(["disasm", *selector_args, "-c", str(database), "--json"]) == 0

    assert capture_nexus.instances[0].calls[0]["op"] == expected_op
    assert capture_nexus.instances[0].calls[0]["params"] == expected_params
    capsys.readouterr()


def test_disasm_rejects_missing_selector(database: Path, capture_nexus, capsys) -> None:
    assert main(["disasm", "-c", str(database), "--json"]) == 1

    assert "disasm requires a function or --start/--end" in capsys.readouterr().err
    assert all(not session.calls for session in capture_nexus.instances)


def test_large_firmware_disassembly_can_be_recovered_with_suggested_option(
    database, capture_nexus, monkeypatch, capsys
):
    assembly = "00000f50  li a2, 6\n" * 2000
    monkeypatch.setattr(capture_nexus, "execute_operation", lambda *args, **kwargs: {"text": assembly})
    command = ["disasm", "firmware_entry", "-c", str(database)]
    assert main(command) == 1
    response = capsys.readouterr()
    assert len(response.out) < len(assembly) and "-o <path>" in response.err

    output = database.with_suffix(".asm")
    assert main([*command, "-o", str(output)]) == 0
    assert output.read_text().splitlines() == assembly.splitlines()


def test_locals_apply_accepts_a_list_plan(database: Path, capture_nexus, tmp_path: Path, capsys) -> None:
    plan_path = tmp_path / "locals.json"
    items = [{"local_id": "stack(16)@0x401000", "rename": "count"}]
    plan_path.write_text(json.dumps(items), encoding="utf-8")

    assert (
        main(
            [
                "function",
                "locals",
                "apply",
                "sub_401000",
                "--json-file",
                str(plan_path),
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == {
        "identifier": "sub_401000",
        "items": items,
    }
    capsys.readouterr()


@pytest.mark.parametrize("payload", [{"items": [{"index": 3, "type": "uint64_t"}]}, [], [10]])
def test_locals_apply_rejects_malformed_plans(payload, database: Path, capture_nexus, tmp_path: Path, capsys) -> None:
    plan_path = tmp_path / "locals.json"
    plan_path.write_text(json.dumps(payload), encoding="utf-8")

    assert (
        main(
            [
                "function",
                "locals",
                "apply",
                "sub_401000",
                "--json-file",
                str(plan_path),
                "-c",
                str(database),
            ]
        )
        == 1
    )

    error = capsys.readouterr().err
    assert "invalid local apply JSON" in error
    assert str(plan_path) in error
    assert all(not session.calls for session in capture_nexus.instances)


@pytest.mark.parametrize(
    ("search_args", "expected_params"),
    [
        (
            ["hello", "--segment", "__TEXT", "--ignore-case"],
            {"pattern": "hello", "regex": False, "ignore_case": True, "segment": "__TEXT"},
        ),
        (
            ["needle", "--scan", "--segment", "__TEXT", "--start", "0x1000", "--end", "0x2000"],
            {
                "pattern": "needle",
                "regex": False,
                "ignore_case": False,
                "segment": "__TEXT",
                "scan": True,
                "start": "0x1000",
                "end": "0x2000",
            },
        ),
    ],
)
def test_string_search_modes_reach_the_wire(
    search_args: list[str],
    expected_params: dict[str, object],
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert (
        main(
            [
                "search",
                "strings",
                *search_args,
                "--timeout",
                "10",
                "-c",
                str(database),
                "--json",
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == expected_params
    capsys.readouterr()


def test_string_search_rejects_scan_bounds_without_scan(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            [
                "search",
                "strings",
                "needle",
                "--segment",
                "__TEXT",
                "--start",
                "0x1000",
                "--end",
                "0x2000",
                "--timeout",
                "10",
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert "only valid with `search strings --scan`" in capsys.readouterr().err
    assert all(not session.calls for session in capture_nexus.instances)


@pytest.mark.parametrize(
    ("command", "expected_op", "expected_params"),
    [
        (
            [
                "type",
                "declare",
                "--decl",
                "typedef int OLD;",
                "--replace",
                "--alias",
                "OLD=NEW",
                "--bisect",
                "--clang",
            ],
            "type_declare",
            {
                "decl": "typedef int OLD;",
                "replace": True,
                "aliases": [{"from": "OLD", "to": "NEW"}],
                "bisect": True,
                "clang": True,
            },
        ),
        (
            ["type", "check", "--decl", "typedef int OLD;", "--alias", "OLD=NEW"],
            "type_declare_check",
            {
                "decl": "typedef int OLD;",
                "aliases": [{"from": "OLD", "to": "NEW"}],
                "clang": False,
            },
        ),
    ],
)
def test_type_declaration_modes_build_the_wire_contract(
    command: list[str],
    expected_op: str,
    expected_params: dict[str, object],
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert main([*command, "-c", str(database), "--json"]) == 0

    assert capture_nexus.instances[0].calls[0]["op"] == expected_op
    assert capture_nexus.instances[0].calls[0]["params"] == expected_params
    capsys.readouterr()


@pytest.mark.parametrize(
    ("option", "expected_params"),
    [
        ([], {"identifier": "add", "decl": "void __fastcall add(int value);"}),
        (
            ["--propagate-callers"],
            {
                "identifier": "add",
                "decl": "void __fastcall add(int value);",
                "propagate_callers": True,
            },
        ),
    ],
)
def test_prototype_caller_propagation_is_opt_in_on_the_wire(
    option: list[str],
    expected_params: dict[str, object],
    database: Path,
    capture_nexus,
    capsys,
) -> None:
    assert (
        main(
            [
                "function",
                "prototype",
                "set",
                "add",
                "--decl",
                "void __fastcall add(int value);",
                *option,
                "-c",
                str(database),
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == expected_params
    capsys.readouterr()


def test_comment_scope_and_repeatability_reach_the_wire(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            [
                "comment",
                "show",
                "main",
                "--scope",
                "function",
                "--repeatable",
                "-c",
                str(database),
                "--json",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "comment",
                "set",
                "main",
                "entry",
                "--posterior",
                "-c",
                str(database),
                "--json",
            ]
        )
        == 0
    )

    assert capture_nexus.instances[0].calls[0]["params"] == {
        "address": "main",
        "scope": "function",
        "repeatable": True,
    }
    assert capture_nexus.instances[1].calls[0]["params"] == {
        "address": "main",
        "text": "entry",
        "scope": "posterior",
    }
    capsys.readouterr()


def test_repeatable_extra_comments_are_rejected(database: Path, capture_nexus, capsys) -> None:
    assert (
        main(
            [
                "comment",
                "show",
                "main",
                "--anterior",
                "--repeatable",
                "-c",
                str(database),
            ]
        )
        == 1
    )

    assert "--repeatable is only valid for line or function comments" in capsys.readouterr().err
    assert all(not session.calls for session in capture_nexus.instances)
