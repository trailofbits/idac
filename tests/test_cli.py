from __future__ import annotations

import json
import os
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from idac.cli import main
from idac.nexus import NexusSessionError
from tests.helpers import assert_output_conflict


@pytest.fixture
def fake_nexus(monkeypatch):
    class FakeNexusSession:
        instances: ClassVar[list[FakeNexusSession]] = []
        discovered: ClassVar[list[dict[str, object]]] = []

        def __init__(
            self,
            locator: str | None = None,
            instance_id: str | None = None,
            timeout: float | None = None,
        ) -> None:
            self.locator = locator
            self.instance_id = instance_id
            self.timeout = timeout
            target = self.discovered[0] if self.discovered else {"idb_path": locator, "exe_path": None}
            self.handle = SimpleNamespace(
                instance=SimpleNamespace(idb_path=target.get("idb_path"), exe_path=target.get("exe_path"))
            )
            self.calls: list[dict[str, Any]] = []
            self.closed = False
            self.__class__.instances.append(self)

        def execute_operation(
            self,
            op: str,
            params: dict[str, Any],
            *,
            preview: bool,
            operation_label: str,
        ) -> Any:
            self.calls.append(
                {
                    "op": op,
                    "params": params,
                    "preview": preview,
                }
            )
            if preview:
                return {
                    "before": {"text": None},
                    "after": {"text": params.get("text")},
                    "result": {"changed": True},
                    "preview_mode": "rollback"
                    if op
                    in {"bookmark_add", "bookmark_set", "bookmark_delete", "comment_set", "comment_delete", "name_set"}
                    else "undo",
                    "preview": True,
                    "persisted": False,
                }
            if op == "database_info":
                return {"database": self.locator, "record_id": self.instance_id}
            return {"op": op, "params": params}

        def execute_python(
            self,
            source: str,
            *,
            filename: str,
            operation_label: str,
            validate_result,
        ) -> dict[str, Any]:
            self.calls.append(
                {
                    "source": source,
                }
            )
            result = {"result": 7, "result_repr": "7"}
            validate_result(result)
            return {"result": result, "stdout": "hello\n", "stderr": ""}

        def save_database(self) -> dict[str, Any]:
            self.calls.append({"save": True})
            return {"saved": True, "database": self.locator}

        def list_targets(self) -> list[dict[str, object]]:
            return list(self.__class__.discovered)

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr("idac.nexus.NexusSession", FakeNexusSession)
    return FakeNexusSession


@pytest.mark.parametrize(
    ("locator", "message"),
    [
        ("db:sample.i64", "pass an .i64 or binary path"),
        ("sample.idb", "32-bit .idb databases are not supported"),
    ],
)
def test_removed_context_forms_fail_closed(locator: str, message: str, capsys) -> None:
    assert main(["-c", locator, "database", "show", "--json"]) == 1
    assert message in capsys.readouterr().err


def test_missing_context_path_fails_before_creating_session(tmp_path: Path, fake_nexus, capsys) -> None:
    missing = tmp_path / "missing.bin"
    Path(f"{missing}.i64").touch()

    assert main(["-c", str(missing), "database", "show", "--json"]) == 1
    assert f"context path is not a file: {missing}" in capsys.readouterr().err
    assert fake_nexus.instances == []


@pytest.mark.parametrize("use_symlink", [False, True])
def test_output_cannot_overwrite_selected_database(
    use_symlink: bool,
    tmp_path: Path,
    fake_nexus,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    database.write_bytes(b"database sentinel")
    out_path = database
    if use_symlink:
        out_path = tmp_path / "output.json"
        out_path.symlink_to(database)

    assert main(["-c", str(database), "database", "show", "--out", str(out_path)]) == 1

    assert database.read_bytes() == b"database sentinel"
    assert_output_conflict(capsys.readouterr().err, database, "--out")
    assert fake_nexus.instances == []


def test_output_cannot_overwrite_database_created_for_binary(tmp_path: Path, fake_nexus, capsys) -> None:
    binary = tmp_path / "sample.bin"
    database = Path(f"{binary}.i64")
    binary.write_bytes(b"binary sentinel")
    database.write_bytes(b"database sentinel")

    assert main(["-c", str(binary), "database", "show", "--out", str(database)]) == 1

    assert binary.read_bytes() == b"binary sentinel"
    assert database.read_bytes() == b"database sentinel"
    assert_output_conflict(capsys.readouterr().err, database, "--out")
    assert fake_nexus.instances == []


@pytest.mark.parametrize("protected_target", ["batch_file", "journal"])
def test_decompilemany_batch_artifacts_preserve_wrapper_files(
    protected_target: str, tmp_path: Path, fake_nexus, monkeypatch, capsys
) -> None:
    database = tmp_path / "sample.i64"
    database.write_bytes(b"database sentinel")
    batch_file = tmp_path / "commands.idac"
    journal = tmp_path / "journal.json"
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()
    batch_text = "decompilemany demo --out-dir artifacts\n"
    batch_file.write_text(batch_text, encoding="utf-8")
    protected_path = batch_file if protected_target == "batch_file" else journal
    (out_dir / "manifest.json").symlink_to(protected_path)

    def decompile_operation(self, op, params, *, preview, operation_label):
        if op == "function_list":
            return [{"name": "demo", "address": "0x1000"}]
        if op == "decompile":
            return {"text": "int demo(void) { return 0; }\n"}
        raise AssertionError(f"unexpected operation: {op}")

    monkeypatch.setattr(fake_nexus, "execute_operation", decompile_operation)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(journal)]) == 1

    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["results"][0]["status"] == "failed"
    assert_output_conflict(payload["results"][0]["stderr"], protected_path, "--out-dir")
    assert batch_file.read_text(encoding="utf-8") == batch_text
    assert database.read_bytes() == b"database sentinel"
    assert not list(out_dir.glob("*.c"))
    assert_output_conflict(capsys.readouterr().err, protected_path, "--out-dir")


def test_instance_output_cannot_overwrite_discovered_database(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "selected.i64"
    database.write_bytes(b"database sentinel")
    fake_nexus.discovered = [
        {
            "record_id": "record-42",
            "state": "ready",
            "idb_path": str(database),
            "exe_path": None,
        }
    ]

    assert main(["--instance", "record-42", "database", "show", "--out", str(database)]) == 1

    assert database.read_bytes() == b"database sentinel"
    assert_output_conflict(capsys.readouterr().err, database, "--out")
    assert all(not session.calls and session.closed for session in fake_nexus.instances)


@pytest.mark.parametrize("command", ["read", "preview", "batch"])
@pytest.mark.parametrize("selector", ["binary", "database"])
def test_output_preserves_resolved_target_database_and_input(
    command: str, selector: str, tmp_path: Path, fake_nexus, capsys
) -> None:
    binary = tmp_path / "sample.bin"
    database = tmp_path / "relocated.i64"
    binary.write_bytes(b"binary sentinel")
    database.write_bytes(b"database sentinel")
    fake_nexus.discovered = [{"record_id": "gui-42", "idb_path": str(database), "exe_path": str(binary)}]
    context_path, protected_path = (binary, database) if selector == "binary" else (database, binary)
    out_path = tmp_path / "output.json"
    out_path.hardlink_to(protected_path)

    if command == "read":
        argv = ["database", "show"]
    elif command == "preview":
        argv = ["preview", "--out", str(out_path), "function", "metadata", "main"]
    else:
        batch_path = tmp_path / "read.idac"
        batch_path.write_text("database show\n", encoding="utf-8")
        argv = ["batch", str(batch_path)]
    if command != "preview":
        argv.extend(["--out", str(out_path)])

    assert main(["-c", str(context_path), *argv]) == 1

    assert binary.read_bytes() == b"binary sentinel"
    assert database.read_bytes() == b"database sentinel"
    assert all(not session.calls and session.closed for session in fake_nexus.instances)
    assert_output_conflict(capsys.readouterr().err, protected_path, "--out")


def test_output_cannot_overwrite_command_input_file(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    declarations = tmp_path / "types.h"
    database.touch()
    declarations.write_text("typedef int preserved_type;\n", encoding="utf-8")

    assert (
        main(
            [
                "-c",
                str(database),
                "type",
                "check",
                "--decl-file",
                str(declarations),
                "--out",
                str(declarations),
            ]
        )
        == 1
    )

    assert declarations.read_text(encoding="utf-8") == "typedef int preserved_type;\n"
    assert_output_conflict(capsys.readouterr().err, declarations, "--out", "--decl-file")
    assert fake_nexus.instances == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires a POSIX named pipe")
def test_instance_output_alias_is_rejected_before_reading_input(tmp_path, fake_nexus, monkeypatch, capsys):
    declarations = tmp_path / "declarations.h"
    os.mkfifo(declarations)
    output = tmp_path / "output.json"
    output.symlink_to(declarations)
    read_text = Path.read_text

    def reject_fifo_read(path, *args, **kwargs):
        if path == declarations:
            pytest.fail("command attempted to read the input FIFO before checking output aliases")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", reject_fifo_read)

    assert (
        main(
            [
                "--instance",
                "record-42",
                "function",
                "prototype",
                "check",
                "main",
                "--decl-file",
                str(declarations),
                "--out",
                str(output),
            ]
        )
        == 1
    )
    assert_output_conflict(capsys.readouterr().err, declarations, "--out", "--decl-file")
    assert fake_nexus.instances == []


def test_preview_output_cannot_overwrite_wrapped_input_file(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    declarations = tmp_path / "types.h"
    database.touch()
    declarations.write_text("typedef int preserved_type;\n", encoding="utf-8")

    assert (
        main(
            [
                "preview",
                "-c",
                str(database),
                "--out",
                str(declarations),
                "type",
                "declare",
                "--decl-file",
                str(declarations),
            ]
        )
        == 1
    )

    assert declarations.read_text(encoding="utf-8") == "typedef int preserved_type;\n"
    assert_output_conflict(capsys.readouterr().err, declarations, "--out", "--decl-file")
    assert all(not session.calls and session.closed for session in fake_nexus.instances)


def test_context_path_dispatches_operation_and_closes_session(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    assert main(["-c", str(database), "--timeout", "12.5", "database", "show", "--json"]) == 0

    session = fake_nexus.instances[0]
    assert (session.locator, session.instance_id, session.timeout, session.closed) == (
        str(database),
        None,
        12.5,
        True,
    )
    assert len(session.calls) == 1
    assert session.calls[0]["op"] == "database_info"
    assert session.calls[0]["params"] == {}
    assert session.calls[0]["preview"] is False
    assert json.loads(capsys.readouterr().out) == {"database": str(database), "record_id": None}


def test_operation_error_remains_primary_when_cli_session_close_also_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    class FailingSession:
        def __init__(self, **kwargs: object) -> None:
            self.options = kwargs

        def execute_operation(self, *args: object, **kwargs: object) -> object:
            raise NexusSessionError("operation failed", kind="operation_failed")

        def close(self) -> None:
            raise NexusSessionError("lease release failed", kind="release_failed")

    monkeypatch.setattr("idac.nexus.NexusSession", FailingSession)

    assert main(["-c", str(database), "database", "show", "--json"]) == 1

    stderr = capsys.readouterr().err
    assert "operation failed" in stderr
    assert "lease release failed" in stderr
    assert stderr.index("operation failed") < stderr.index("lease release failed")
    assert "Traceback" not in stderr


def test_keyboard_interrupt_exits_130_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    class InterruptedSession:
        def __init__(self, **kwargs: object) -> None:
            self.options = kwargs

        def execute_operation(self, *args: object, **kwargs: object) -> object:
            raise KeyboardInterrupt

        def close(self) -> None:
            return None

    monkeypatch.setattr("idac.nexus.NexusSession", InterruptedSession)

    assert main(["-c", str(database), "database", "show", "--json"]) == 130

    stderr = capsys.readouterr().err
    assert "interrupted" in stderr.lower()
    assert "Traceback" not in stderr


def test_exact_instance_and_implicit_ready_selection_reach_public_session(fake_nexus, capsys) -> None:
    assert main(["--instance", "record-42", "database", "show", "--json"]) == 0
    first_output = json.loads(capsys.readouterr().out)
    assert main(["database", "show", "--json"]) == 0
    second_output = json.loads(capsys.readouterr().out)

    assert [(item.locator, item.instance_id, item.closed) for item in fake_nexus.instances] == [
        (None, "record-42", True),
        (None, None, True),
    ]
    assert first_output == {"database": None, "record_id": "record-42"}
    assert second_output == {"database": None, "record_id": None}


def test_mutation_command_and_database_save_use_session_api(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    assert main(["-c", str(database), "comment", "set", "0x401000", "entry", "--json"]) == 0
    assert main(["-c", str(database), "database", "save", "--json"]) == 0

    operation_call = fake_nexus.instances[0].calls[0]
    assert operation_call["op"] == "comment_set"
    assert operation_call["params"] == {"address": "0x401000", "text": "entry", "scope": "line"}
    assert operation_call["preview"] is False
    assert fake_nexus.instances[1].calls == [{"save": True}]
    assert all(item.closed for item in fake_nexus.instances)
    assert '"saved": true' in capsys.readouterr().out


def test_preview_reuses_wrapper_session_and_never_commits_mutation(tmp_path: Path, fake_nexus) -> None:
    database = tmp_path / "sample.i64"
    artifact = tmp_path / "preview.json"
    database.touch()

    assert (
        main(
            [
                "preview",
                "-c",
                str(database),
                "-o",
                str(artifact),
                "comment",
                "set",
                "0x401000",
                "entry",
            ]
        )
        == 0
    )

    assert len(fake_nexus.instances) == 1
    session = fake_nexus.instances[0]
    assert session.closed is True
    assert session.calls[0]["preview"] is True
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["before"] == {"text": None}
    assert payload["after"] == {"text": "entry"}
    assert payload["undo"] == {"mode": "rollback", "persisted": False, "status": "ok"}


@pytest.mark.parametrize(
    ("wrapper", "family"),
    [("preview", []), ("batch", ["enum"]), ("batch_preview", ["struct"]), ("lint", ["struct"])],
)
def test_unfiltered_type_lists_use_wrapper_artifact(
    family: list[str], wrapper: str, tmp_path: Path, fake_nexus, capsys
) -> None:
    database = tmp_path / "sample.i64"
    artifact = tmp_path / "wrapper.json"
    database.touch()
    list_command = ["type", *family, "list"]
    if wrapper == "preview":
        argv = ["preview", "--out", str(artifact), *list_command]
    else:
        batch_path = tmp_path / "read.idac"
        command = " ".join(list_command)
        if wrapper == "batch_preview":
            command = f"preview {command}"
        batch_path.write_text(f"{command}\n", encoding="utf-8")
        argv = ["batch", str(batch_path), "--out", str(artifact)]
        if wrapper == "lint":
            argv.append("--lint")

    assert main(["-c", str(database), *argv]) == 0

    payload = json.loads(artifact.read_text(encoding="utf-8"))
    if wrapper == "preview":
        assert payload["status"] == "ok"
        assert payload["undo"] == {"status": "noop", "mode": "read_only", "persisted": False}
    else:
        assert payload["ok"] is True
        assert payload["results"][0]["status"] == "ok"
    if wrapper != "lint":
        calls = fake_nexus.instances[0].calls
        expected_op = f"{family[0]}_list" if family else "type_list"
        assert calls[0]["op"] == expected_op
        assert calls[0]["preview"] is False
    else:
        assert all(not session.calls for session in fake_nexus.instances)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("wrapper", ["preview", "batch"])
def test_unfiltered_type_lists_without_artifact_are_rejected(wrapper: str, tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.touch()
    if wrapper == "preview":
        argv = ["preview", "type", "struct", "list"]
    else:
        batch_path = tmp_path / "read.idac"
        batch_path.write_text("type struct list\n", encoding="utf-8")
        argv = ["batch", str(batch_path)]
    assert main(["-c", str(database), *argv]) == 1
    assert all(not session.calls for session in fake_nexus.instances)
    captured = capsys.readouterr()
    if wrapper == "preview":
        assert "preview requires" in captured.err
    else:
        payload = json.loads(captured.out)
        assert "this list can be very large" in payload["results"][0]["stderr"]


@pytest.mark.parametrize("lint", [False, True])
def test_batch_journals_do_not_require_a_database_for_local_commands(
    lint: bool, tmp_path: Path, monkeypatch, capsys
) -> None:
    class UnavailableSession:
        @property
        def handle(self):
            raise NexusSessionError("no READY Nexus database instance found", kind="no_ready_instance")

        def __init__(self, **_kwargs: object) -> None:
            pass

        def list_targets(self) -> list[dict[str, object]]:
            return []

        def close(self) -> None:
            pass

    monkeypatch.setattr("idac.nexus.NexusSession", UnavailableSession)
    batch_path = tmp_path / "local.idac"
    targets = tmp_path / "targets.json"
    artifact = tmp_path / "batch.json"
    batch_path.write_text("targets list --out targets.json\n", encoding="utf-8")
    argv = ["batch", str(batch_path), "--out", str(artifact)]
    if lint:
        argv.append("--lint")

    assert main(argv) == 0

    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["results"][0]["status"] == "ok"
    if lint:
        assert not targets.exists()
    else:
        assert json.loads(targets.read_text()) == []
    assert capsys.readouterr().out == ""


def test_preview_does_not_publish_success_artifact_before_session_closes(
    tmp_path: Path,
    fake_nexus,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    artifact = tmp_path / "preview.json"
    database.touch()

    def fail_close(self) -> None:
        self.closed = True
        raise NexusSessionError("lease release failed", kind="release_failed")

    monkeypatch.setattr(fake_nexus, "close", fail_close)

    assert (
        main(
            [
                "preview",
                "-c",
                str(database),
                "-o",
                str(artifact),
                "comment",
                "set",
                "0x401000",
                "entry",
            ]
        )
        == 1
    )

    assert not artifact.exists()
    assert "lease release failed" in capsys.readouterr().err


def test_preview_child_cannot_switch_nexus_target(tmp_path: Path, fake_nexus, capsys) -> None:
    outer = tmp_path / "outer.i64"
    inner = tmp_path / "inner.i64"
    outer.touch()
    inner.touch()

    exit_code = main(
        [
            "preview",
            "-c",
            str(outer),
            "-o",
            str(tmp_path / "preview.json"),
            "comment",
            "set",
            "0x401000",
            "entry",
            "-c",
            str(inner),
        ]
    )

    assert exit_code == 1
    assert "child commands cannot switch Nexus targets" in capsys.readouterr().err
    assert all(not session.calls for session in fake_nexus.instances)


def test_preview_child_cannot_override_wrapper_timeout(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    exit_code = main(
        [
            "preview",
            "-c",
            str(database),
            "--timeout",
            "12",
            "-o",
            str(tmp_path / "preview.json"),
            "comment",
            "set",
            "0x401000",
            "entry",
            "--timeout",
            "1",
        ]
    )

    assert exit_code == 1
    assert "child commands cannot set --timeout" in capsys.readouterr().err
    assert all(not session.calls for session in fake_nexus.instances)


@pytest.mark.parametrize("timeout_at_root", [False, True])
def test_preview_child_inherits_wrapper_timeout_for_validation(
    tmp_path: Path, fake_nexus, capsys, timeout_at_root: bool
) -> None:
    database = tmp_path / "sample.i64"
    artifact = tmp_path / "preview.json"
    database.touch()
    timeout = ["--timeout", "12"]
    wrapper = [*timeout, "preview"] if timeout_at_root else ["preview", *timeout]

    assert (
        main(
            [
                *wrapper,
                "-c",
                str(database),
                "-o",
                str(artifact),
                "search",
                "bytes",
                "90",
                "--segment",
                ".text",
            ]
        )
        == 0
    )

    assert len(fake_nexus.instances) == 1
    session = fake_nexus.instances[0]
    assert session.timeout == 12.0
    assert [call["op"] for call in session.calls] == ["search_bytes"]
    assert json.loads(artifact.read_text(encoding="utf-8"))["status"] == "ok"
    capsys.readouterr()


def test_batch_reuses_one_wrapper_session_for_all_children(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "read.idac"
    database.touch()
    batch_file.write_text("database show --json\ndatabase show --json\n", encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file)]) == 0

    assert len(fake_nexus.instances) == 1
    session = fake_nexus.instances[0]
    assert [call["op"] for call in session.calls] == ["database_info", "database_info"]
    assert session.closed is True
    payload = json.loads(capsys.readouterr().out)
    assert payload["commands_succeeded"] == 2
    assert payload["commands_failed"] == 0


@pytest.mark.parametrize("command", ["bytes", "strings"])
@pytest.mark.parametrize("segment", [False, True], ids=["no-segment", "segment"])
@pytest.mark.parametrize("timeout", [False, True], ids=["no-timeout", "timeout"])
def test_search_requires_both_scope_and_time_budget(command, segment, timeout, fake_nexus, capsys) -> None:
    argv = ["search", command, "90", "--json"]
    if segment:
        argv.extend(["--segment", ".text"])
    if timeout:
        argv.extend(["--timeout", "12"])
    try:
        status = main(argv)
    except SystemExit as exc:
        status = exc.code
    captured = capsys.readouterr()
    calls = [call for session in fake_nexus.instances for call in session.calls]
    if segment and timeout:
        assert status == 0, captured.err
        assert len(calls) == 1
        assert calls[0]["op"] == {"bytes": "search_bytes", "strings": "strings"}[command]
        assert calls[0]["params"]["segment"] == ".text"
    else:
        assert status != 0
        assert captured.err
        assert not calls


@pytest.mark.parametrize(
    ("command", "batch", "preview"),
    [
        ("database show", True, False),
        ("database save", True, False),
        ("database open binary", False, False),
        ("doctor", True, False),
        ("function list", True, True),
        ("function prototype set fn --decl 'int fn(void);'", True, True),
        ("misc rename fn renamed", True, True),
        ("misc reanalyze fn", True, False),
        ("py exec --code 'result = 7'", True, False),
        ("setup gui", False, False),
        ("targets list", True, False),
        ("function metadata main --out child.json", True, False),
        ("decompilemany fn --out-dir directory", True, False),
    ],
)
def test_batch_lint_wrapper_permissions(tmp_path: Path, fake_nexus, command: str, batch: bool, preview: bool) -> None:
    path = tmp_path / "commands.idac"
    output = tmp_path / "lint.json"
    for line, allowed in [(command, batch), (f"preview {command}", preview)]:
        path.write_text(f"{line}\n", encoding="utf-8")
        rc = main(["batch", "--lint", str(path), "--out", str(output)])
        payload = json.loads(output.read_text())
        assert payload["ok"] == allowed, (line, payload)
        assert (rc == 0) == allowed
    assert all(not session.calls for session in fake_nexus.instances)


def test_batch_reads_input_relative_to_command_file_and_replaces_write_only_journal(
    tmp_path: Path, fake_nexus, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    job = tmp_path / "job"
    job.mkdir()
    database = tmp_path / "sample.i64"
    database.touch()
    (tmp_path / "types.h").touch(mode=0o200)
    declaration = "typedef int example;"
    (job / "types.h").write_text(declaration)
    commands = job / "commands.idac"
    commands.write_text("type check --decl-file types.h\n")
    journal = tmp_path / "journal.json"
    journal.touch(mode=0o200)

    assert main(["batch", str(commands), "-c", str(database), "--out", str(journal)]) == 0

    journal.chmod(0o600)
    assert json.loads(journal.read_text())["ok"]
    assert fake_nexus.instances[0].calls[0]["params"]["decl"] == declaration


def test_batch_guards_python_without_mutation_log(tmp_path: Path, fake_nexus) -> None:
    path = tmp_path / "commands.idac"
    path.write_text("py exec --code 'result = 7'\n", encoding="utf-8")
    assert main(["batch", str(path)]) != 0
    assert all(not session.calls for session in fake_nexus.instances)


@pytest.mark.parametrize("timeout_at_root", [False, True])
def test_batch_children_inherit_wrapper_timeout_for_validation(
    tmp_path: Path, fake_nexus, capsys, timeout_at_root: bool
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "search.idac"
    database.touch()
    batch_file.write_text('search bytes "90 90" --segment ".text" # two bytes\n', encoding="utf-8")

    timeout = ["--timeout", "12"]
    wrapper = [*timeout, "batch"] if timeout_at_root else ["batch", *timeout]
    assert main([*wrapper, "-c", str(database), str(batch_file)]) == 0

    assert len(fake_nexus.instances) == 1
    session = fake_nexus.instances[0]
    assert session.timeout == 12.0
    assert [call["op"] for call in session.calls] == ["search_bytes"]
    assert session.calls[0]["params"]["pattern"] == "90 90"
    assert session.calls[0]["params"]["segment"] == ".text"
    payload = json.loads(capsys.readouterr().out)
    assert payload["commands_succeeded"] == 1
    assert payload["commands_failed"] == 0


def test_batch_child_cannot_override_wrapper_timeout(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "read.idac"
    database.touch()
    batch_file.write_text("database show --timeout 1 --json\n", encoding="utf-8")

    assert main(["batch", "-c", str(database), "--timeout", "12", str(batch_file)]) == 1

    assert all(not session.calls for session in fake_nexus.instances)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["commands_succeeded"] == 0
    assert payload["commands_failed"] == 1
    assert "child commands cannot set --timeout" in payload["results"][0]["stderr"]


def test_batch_without_selector_accepts_context_free_children(tmp_path: Path, fake_nexus, capsys) -> None:
    batch_file = tmp_path / "targets.idac"
    batch_file.write_text("targets list\n", encoding="utf-8")

    assert main(["batch", str(batch_file)]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["commands_succeeded"] == 1
    assert payload["commands_failed"] == 0


def test_python_exec_renders_json_and_rejects_removed_persist_option(tmp_path: Path, fake_nexus, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    assert main(["py", "exec", "-c", str(database), "--code", "result = 7", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "result": 7,
        "result_repr": "7",
        "stderr": "",
        "stdout": "hello\n",
    }

    with pytest.raises(SystemExit) as exc:
        main(["py", "exec", "--code", "pass", "--persist"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    ("root_options", "command_options", "expected_timeout"),
    [
        ([], [], None),
        (["--timeout", "0.5"], [], 0.5),
        ([], ["--timeout", "3"], 3.0),
        (["--timeout", "0.5"], ["--timeout", "3"], 3.0),
    ],
)
def test_targets_list_uses_public_discovery_seam(
    root_options: list[str], command_options: list[str], expected_timeout: float | None, monkeypatch, capsys
) -> None:
    calls: list[float | None] = []

    def list_targets(*, timeout: float | None = None) -> list[dict[str, Any]]:
        calls.append(timeout)
        return [
            {
                "record_id": "gui-1",
                "state": "ready",
                "detail": None,
                "backend": "gui",
                "pid": 123,
                "idb_path": "/tmp/sample.i64",
                "exe_path": None,
                "managed": False,
                "started_at": 1.0,
            }
        ]

    monkeypatch.setattr("idac.nexus.list_targets", list_targets)

    assert main([*root_options, "targets", "list", *command_options, "--json"]) == 0
    assert calls == [expected_timeout]
    assert json.loads(capsys.readouterr().out)[0]["record_id"] == "gui-1"


@pytest.mark.parametrize(
    ("root_options", "command_options", "expected_timeout"),
    [
        ([], [], None),
        (["--timeout", "0.5"], [], 0.5),
        ([], ["--timeout", "9"], 9.0),
        (["--timeout", "0.5"], ["--timeout", "9"], 9.0),
    ],
)
def test_setup_gui_command_forwards_timeout_and_renders_result(
    root_options: list[str], command_options: list[str], expected_timeout: float | None, monkeypatch, capsys
) -> None:
    timeouts: list[float | None] = []

    def setup_gui(*, timeout: float | None = None) -> dict[str, Any]:
        timeouts.append(timeout)
        return {"installed": True, "plugin": "ida-nexus", "version": metadata.version("ida-nexus")}

    monkeypatch.setattr("idac.cli.commands.setup.setup_gui", setup_gui)

    assert main([*root_options, "setup", "gui", *command_options, "--json"]) == 0
    assert timeouts == [expected_timeout]
    assert json.loads(capsys.readouterr().out)["plugin"] == "ida-nexus"


def test_doctor_command_forwards_timeout_and_renders_result(monkeypatch, capsys) -> None:
    timeouts: list[float | None] = []

    def run_doctor(*, timeout: float | None = None) -> dict[str, Any]:
        timeouts.append(timeout)
        return {"healthy": True, "status": "ok", "checks": []}

    monkeypatch.setattr("idac.cli.commands.doctor.run_doctor", run_doctor)

    assert main(["doctor", "--timeout", "4", "--json"]) == 0
    assert timeouts == [4.0]
    assert json.loads(capsys.readouterr().out)["healthy"] is True


@pytest.mark.parametrize("with_journal", [False, True])
def test_batch_discovery_child_preserves_selected_database_component(tmp_path, fake_nexus, capsys, with_journal):
    db = tmp_path / "sample.i64"
    db.touch()
    component = db.with_suffix(".til")
    component.write_bytes(b"type library")
    fake_nexus.discovered = [{"record_id": "worker", "idb_path": str(db)}]
    batch = tmp_path / "commands.idac"
    batch.write_text("targets list --json --out sample.til\n")
    journal = tmp_path / "journal.json"
    flags = ["--out", str(journal)] if with_journal else []

    assert main(["batch", "--instance", "worker", str(batch), *flags]) == 1
    payload = json.loads(journal.read_text() if with_journal else capsys.readouterr().out)
    assert_output_conflict(payload["results"][0]["stderr"], component, "--out")
    assert component.read_bytes() == b"type library"


def test_bare_targets_identifies_the_discovery_subcommand(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["targets"])
    assert stopped.value.code == 2
    captured = capsys.readouterr()
    assert "List discovered Nexus instances" in captured.out + captured.err
