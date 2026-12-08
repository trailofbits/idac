from __future__ import annotations

import errno
import json
import os
import signal
import stat
import subprocess
from asyncio import CancelledError
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from idac.cli import batch, main
from idac.nexus import NexusSessionError
from tests.helpers import assert_output_conflict


class RecordingSession:
    instances: ClassVar[list[RecordingSession]] = []

    def __init__(self, locator=None, instance_id=None, timeout=None) -> None:
        self.handle = SimpleNamespace(instance=SimpleNamespace(idb_path=locator, exe_path=None))
        self.operations: list[str] = []
        self.closed = False
        self.__class__.instances.append(self)

    def execute_operation(self, op, params, *, preview, operation_label):
        self.operations.append(op)
        return {"name": "sample", "changed": False}

    def close(self) -> None:
        self.closed = True

    def list_targets(self) -> list[dict[str, object]]:
        return []


@pytest.fixture
def recording_sessions(monkeypatch: pytest.MonkeyPatch) -> list[RecordingSession]:
    sessions: list[RecordingSession] = []
    monkeypatch.setattr(RecordingSession, "instances", sessions)
    monkeypatch.setattr("idac.nexus.NexusSession", RecordingSession)
    return sessions


@pytest.mark.parametrize("cut", ["between rows", "row constructed"])
def test_batch_sigint_keeps_completed_row_in_terminal_journal(tmp_path, monkeypatch, recording_sessions, cut):
    database = tmp_path / "sample.i64"
    database.touch()
    batch_file = tmp_path / "mutate.idac"
    batch_file.write_text("comment set 0x401000 first\ncomment set 0x401001 second\n")
    output = tmp_path / "batch.json"
    if cut == "between rows":
        ticks = iter((0.0, 0.001, None))

        def perf_counter():
            tick = next(ticks)
            if tick is None:
                signal.raise_signal(signal.SIGINT)
            return tick

        monkeypatch.setattr(batch, "time", SimpleNamespace(perf_counter=perf_counter))
    else:
        record = batch.PreparedBatchLine.record

        def record_then_interrupt(line, **details):
            row = record(line, **details)
            signal.raise_signal(signal.SIGINT)
            return row

        monkeypatch.setattr(batch.PreparedBatchLine, "record", record_then_interrupt)
    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(output)]) == 130
    [session] = recording_sessions
    assert session.closed and session.operations == ["comment_set"]
    journal = json.loads(output.read_text())
    assert [(row["line"], row["status"]) for row in journal["results"]] == [(1, "ok")]
    assert journal["finalization"]["status"] == "interrupted"
    assert journal["finalization"]["stage"] == ("batch_execution" if cut == "between rows" else "batch_checkpoint")


@pytest.mark.parametrize("suffix", [".json", ".jsonl"])
def test_batch_save_failure_replaces_pending_checkpoint_with_failed_finalization(
    suffix: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / f"batch{suffix}"
    database.touch()
    batch_file.write_text("comment set 0x401000 entry --json\n", encoding="utf-8")

    class SaveFailingSession:
        instances: ClassVar[list[SaveFailingSession]] = []

        def __init__(
            self,
            locator: str | None = None,
            instance_id: str | None = None,
            timeout: float | None = None,
        ) -> None:
            self.locator = locator
            self.instance_id = instance_id
            self.timeout = timeout
            self.handle = SimpleNamespace(instance=SimpleNamespace(idb_path=locator, exe_path=None))
            self.closed = False
            self.checkpoint_at_close: Any = None
            self.__class__.instances.append(self)

        def execute_operation(
            self,
            op: str,
            params: dict[str, Any],
            *,
            preview: bool,
            operation_label: str,
        ) -> dict[str, Any]:
            return {"changed": True}

        def close(self) -> None:
            if self.closed:
                return
            self.closed = True
            if suffix == ".json":
                self.checkpoint_at_close = json.loads(out_path.read_text(encoding="utf-8"))
            else:
                self.checkpoint_at_close = [
                    json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()
                ]
            raise NexusSessionError("headless autosave failed", kind="save_failed")

    monkeypatch.setattr("idac.nexus.NexusSession", SaveFailingSession)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1

    session = SaveFailingSession.instances[0]

    if suffix == ".json":
        checkpoint = session.checkpoint_at_close
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        assert checkpoint["ok"] is False
        assert checkpoint["finalization"] == {"status": "pending"}
        finalization = payload["finalization"]
        assert payload["ok"] is False
        assert payload["commands_succeeded"] == 1
        assert payload["commands_failed"] == 0
    else:
        checkpoint = session.checkpoint_at_close[-1]
        payload = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()]
        assert checkpoint == {"record_type": "batch_finalization", "status": "pending", "ok": False}
        finalization = payload[-1]
        assert finalization["record_type"] == "batch_finalization"
        assert finalization["ok"] is False

    assert finalization == {
        **({"record_type": "batch_finalization"} if suffix == ".jsonl" else {}),
        "status": "failed",
        "stage": "database_save_or_session_close",
        "persistence": "unconfirmed",
        "error_kind": "save_failed",
        "error": "headless autosave failed",
        **({"ok": False} if suffix == ".jsonl" else {}),
    }
    assert "batch finalization failed: headless autosave failed" in capsys.readouterr().err


def test_batch_establishes_wrapper_output_before_dispatch(
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / "batch.json"
    database.touch()
    out_path.mkdir()
    batch_file.write_text("comment set 0x401000 entry\n", encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    session = recording_sessions[0]
    assert session.operations == []
    assert "Is a directory" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("child", "input_name", "options"),
    [
        ("type check --decl-file types.h", "types.h", ["--decl-file"]),
        ("batch types.h", "types.h", []),
        ("database open types.h", "types.h", []),
        ("database open binary", "binary.i64", []),
        ("database open sample.i64", "sample.id0", []),
        ("preview -c types.h function metadata main", "types.h", ["--context"]),
    ],
)
def test_batch_wrapper_output_cannot_overwrite_child_input(
    child: str,
    input_name: str,
    options: list[str],
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "target.i64"
    child_input = tmp_path / input_name
    batch_file = tmp_path / "read.idac"
    database.touch()
    (tmp_path / "binary").touch()
    (tmp_path / "sample.i64").touch()
    child_input.write_bytes(b"preserve this input")
    batch_file.write_text(child + "\n", encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(child_input)]) == 1

    assert child_input.read_bytes() == b"preserve this input"
    assert_output_conflict(capsys.readouterr().err, child_input, "--out", *options, input_line=1)
    assert all(not session.operations for session in recording_sessions)


@pytest.mark.parametrize(
    ("command", "expected_error"),
    [
        (
            "comment set 0x401000 entry --out step.json\n",
            "mutating batch child commands cannot set --out",
        ),
        (
            "preview --out preview.json comment set 0x401000 entry --out step.json\n",
            "mutating commands wrapped by batch preview cannot set --out",
        ),
    ],
)
def test_batch_rejects_mutating_child_output_before_dispatch(
    command: str,
    expected_error: str,
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / "batch.json"
    database.touch()
    batch_file.write_text(command, encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert all(not session.operations for session in recording_sessions)
    assert payload["results"][0]["status"] == "failed"
    assert expected_error in payload["results"][0]["stderr"]
    assert expected_error in capsys.readouterr().err


@pytest.mark.parametrize("lint", [False, True])
@pytest.mark.parametrize("existing", [False, True])
def test_batch_reports_all_syntax_errors_before_dispatch_or_publication(
    lint: bool, existing: bool, tmp_path: Path, recording_sessions: list[RecordingSession], capsys
) -> None:
    batch_file = tmp_path / "commands.idac"
    batch_file.write_text(
        "comment set main first\n"
        "--version\n"
        "preview comment --help\n"
        "comment --full-help\n"
        "type check --decl-file journal.json --mistyped\n"
        "preview preview type check --decl-file journal.json\n"
        "comment set main 'unclosed\n"
        "database open file\0bad\n",
        encoding="utf-8",
    )
    journal = tmp_path / "journal.json"
    if existing:
        journal.write_bytes(b"preserve this input")
    argv = ["batch", str(batch_file), "--out", str(journal)]
    if lint:
        argv.append("--lint")

    assert main(argv) == 1
    errors = capsys.readouterr().err
    for line in range(2, 9):
        assert f"batch line {line}:" in errors
    if existing:
        assert journal.read_bytes() == b"preserve this input"
    else:
        assert not journal.exists()
    assert all(not session.operations for session in recording_sessions)


@pytest.mark.parametrize("lint", [False, True])
def test_batch_reports_unreadable_text_inputs_per_line(lint: bool, tmp_path: Path, recording_sessions) -> None:
    bad_input = tmp_path / "input"
    bad_input.write_bytes(b"\xff")
    batch = tmp_path / "commands.idac"
    batch.write_text(
        "type check --decl-file input\n"
        "function locals apply main --json-file input\n"
        "py exec --script input\n"
        "decompilemany --functions-file input --out-dir decomp\n"
        "database show\n"
    )
    journal = tmp_path / "result.json"
    argv = ["batch", str(batch), "--out", str(journal)]
    if lint:
        argv.append("--lint")

    assert main(argv) == 1

    rows = json.loads(journal.read_text())["results"]
    assert [row["status"] for row in rows] == ["failed"] * 4 + ["ok"]
    for row in rows[:4]:
        assert str(bad_input) in row["stderr"]
        assert "UTF-8" in row["stderr"]
    assert not (tmp_path / "decomp").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX named pipes")
@pytest.mark.parametrize("lint", [False, True], ids=["script-execution", "batch-lint"])
def test_file_inputs_reject_pipes_without_waiting_where_required(idac_cmd, tmp_path: Path, lint: bool) -> None:
    fifo = tmp_path / "input.py"
    os.mkfifo(fifo)
    journal = tmp_path / "result.json"
    if lint:
        batch = tmp_path / "commands.idac"
        batch.write_text(
            "py exec --script input.py\n"
            "type check --decl-file input.py\n"
            "function locals apply main --json-file input.py\n"
            "decompilemany --functions-file input.py --out-dir decomp\n"
        )
        argv = ["batch", str(batch), "--lint", "--out", str(journal)]
    else:
        argv = ["py", "exec", "--script", str(fifo), "--timeout", "1"]
    proc = subprocess.run(
        [*idac_cmd, *argv],
        env={**os.environ, "IDA_NEXUS_STATE_DIR": str(tmp_path / "nexus")},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 1, proc.stderr
    errors = [proc.stderr]
    if lint:
        rows = json.loads(journal.read_text())["results"]
        assert [row["status"] for row in rows] == ["failed"] * 4
        errors = [row["stderr"] for row in rows]
    assert all(f"expected a regular input file: {fifo}" in error for error in errors)


def test_batch_interrupt_closes_and_writes_terminal_record_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / "batch.json"
    database.touch()
    batch_file.write_text("comment set 0x401000 entry\n", encoding="utf-8")

    class InterruptingSession:
        instances: ClassVar[list[InterruptingSession]] = []

        def __init__(self, locator=None, instance_id=None, timeout=None) -> None:
            self.handle = SimpleNamespace(instance=SimpleNamespace(idb_path=locator, exe_path=None))
            self.close_attempts = 0
            self.closed = False
            self.__class__.instances.append(self)

        def execute_operation(self, op, params, *, preview, operation_label):
            raise KeyboardInterrupt

        def close(self) -> None:
            if self.closed:
                return
            self.closed = True
            self.close_attempts += 1

    monkeypatch.setattr("idac.nexus.NexusSession", InterruptingSession)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 130
    session = InterruptingSession.instances[0]
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert session.close_attempts == 1
    assert payload["finalization"] == {
        "status": "interrupted",
        "stage": "batch_execution",
        "error_kind": "keyboard_interrupt",
        "error": "interrupted by user",
        "session_finalization": {"status": "ok"},
    }
    assert payload["results"][0]["status"] == "interrupted"
    assert payload["results"][0]["exit_code"] == 130
    stderr = capsys.readouterr().err
    assert "batch interrupted: interrupted by user" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize("cancel", [KeyboardInterrupt, CancelledError, SystemExit])
@pytest.mark.parametrize("suffix", ["json", "jsonl"])
@pytest.mark.parametrize(
    "stage",
    [
        "batch_initialization",
        "batch_execution",
        "child_output",
        "batch_checkpoint",
        "database_save_or_session_close",
        "batch_output",
    ],
)
def test_batch_records_cancellation_before_propagating_it(tmp_path, monkeypatch, cancel, suffix, stage):
    database = tmp_path / "sample.i64"
    database.touch()
    batch = tmp_path / "commands.idac"
    batch.write_text("database show --json --out child.json\ncomment set 0x401000 later\n", encoding="utf-8")
    journal = tmp_path / f"journal.{suffix}"
    interruption = cancel(23)
    injected = False

    def interrupt(at):
        nonlocal injected
        if at == stage and not injected:
            injected = True
            raise interruption

    class Session(RecordingSession):
        def execute_operation(self, op, params, **kwargs):
            interrupt("batch_execution")
            return super().execute_operation(op, params, **kwargs)

        def close(self):
            if not self.closed:
                super().close()
                interrupt("database_save_or_session_close")

    def read_journal(path):
        raw = path.read_text(encoding="utf-8")
        if suffix == "jsonl":
            *rows, final = map(json.loads, raw.splitlines())
            return rows, final
        data = json.loads(raw)
        return data["results"], data["finalization"]

    replace = os.replace

    def publish(src, dst):
        if dst == journal:
            rows, final = read_journal(Path(src))
            if final["status"] == "pending":
                interrupt("batch_checkpoint" if rows else "batch_initialization")
            else:
                interrupt("batch_output")
        elif dst == tmp_path / "child.json":
            interrupt("child_output")
        return replace(src, dst)

    monkeypatch.setattr("idac.nexus.NexusSession", Session)
    monkeypatch.setattr(os, "replace", publish)
    argv = ["batch", "-c", str(database), str(batch), "--out", str(journal)]
    if cancel is SystemExit:
        assert main(argv) == 23
    elif cancel is KeyboardInterrupt:
        assert main(argv) == 130
    else:
        with pytest.raises(CancelledError) as caught:
            main(argv)
        assert caught.value is interruption
    assert injected and Session.instances[-1].closed
    rows, final = read_journal(journal)
    assert final["status"] == "interrupted" and final["stage"] == stage
    assert final["error_kind"] == ("keyboard_interrupt" if cancel is KeyboardInterrupt else cancel.__name__)
    if stage == "database_save_or_session_close":
        assert final["persistence"] == "unconfirmed"
    else:
        assert final["session_finalization"]["status"] == "ok"
    if stage == "batch_initialization":
        assert not rows and not Session.instances[-1].operations
    elif stage in {"batch_execution", "child_output", "batch_checkpoint"}:
        assert len(rows) == 1 and rows[0]["status"] == ("ok" if stage == "batch_checkpoint" else "interrupted")
        assert len(Session.instances[-1].operations) < 2
    else:
        assert [row["status"] for row in rows] == ["ok", "ok"]


@pytest.mark.parametrize("oversize", [False, True])
def test_interrupted_read_only_batch_reports_to_stdout(tmp_path, monkeypatch, capsys, oversize):
    batch = tmp_path / "reads.idac"
    batch.write_text("database show\ndatabase show\n")

    class Session(RecordingSession):
        def execute_operation(self, op, params, **kwargs):
            if self.operations:
                raise KeyboardInterrupt
            self.operations.append(op)
            return {"name": "x" * (16000 if oversize else 16)}

    monkeypatch.setattr("idac.nexus.NexusSession", Session)
    assert main(["batch", "--instance", "selected", str(batch)]) == 130
    output = capsys.readouterr()
    if oversize:
        assert "writing the interrupted batch to stdout failed" in output.err
    else:
        journal = json.loads(output.out)
        assert [row["status"] for row in journal["results"]] == ["ok", "interrupted"]
        assert journal["finalization"]["status"] == "interrupted"


@pytest.mark.parametrize("code", [23, None, "caller requested exit"])
def test_batch_reports_when_interrupted_terminal_journal_cannot_be_published(
    tmp_path, monkeypatch, recording_sessions, capsys, code
):
    database = tmp_path / "sample.i64"
    database.touch()
    batch = tmp_path / "commands.idac"
    batch.write_text("comment set 0x401000 entry\n", encoding="utf-8")
    journal = tmp_path / "journal.json"
    replace = os.replace

    interruption = SystemExit(code)

    def publish(src, dst):
        if dst == journal:
            status = json.loads(Path(src).read_text(encoding="utf-8"))["finalization"]["status"]
            if status == "ok":
                raise interruption
            if status == "interrupted":
                raise OSError("disk full")
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", publish)
    argv = ["batch", "-c", str(database), str(batch), "--out", str(journal)]
    if isinstance(code, int):
        assert main(argv) == code
    else:
        with pytest.raises(SystemExit) as caught:
            main(argv)
        assert caught.value is interruption
    checkpoint = json.loads(journal.read_text(encoding="utf-8"))
    assert checkpoint["finalization"]["status"] == "pending"
    assert [row["status"] for row in checkpoint["results"]] == ["ok"]
    assert recording_sessions[-1].operations == ["comment_set"]
    assert "writing the terminal journal also failed: disk full" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "O_DIRECTORY"), reason="directory sync requires O_DIRECTORY")
@pytest.mark.parametrize("suffix", ["json", "jsonl"])
@pytest.mark.parametrize("repair_blocked", [False, True])
def test_batch_records_failed_directory_sync_after_terminal_publication(
    tmp_path, monkeypatch, recording_sessions, capsys, suffix, repair_blocked
):
    database = tmp_path / "sample.i64"
    database.touch()
    batch = tmp_path / "commands.idac"
    batch.write_text("comment set main entry\n")
    journal = tmp_path / f"journal.{suffix}"
    sync = os.fsync
    close = os.close
    replace = os.replace
    failed_fd = None

    def read_final():
        text = journal.read_text()
        if suffix == "jsonl":
            return json.loads(text.splitlines()[-1])
        return json.loads(text)["finalization"]

    def sync_directory(fd):
        nonlocal failed_fd
        if stat.S_ISDIR(os.fstat(fd).st_mode) and journal.exists() and read_final()["status"] == "ok":
            failed_fd = fd
            raise OSError("directory sync failed")
        sync(fd)

    def close_directory(fd):
        nonlocal failed_fd
        close(fd)
        if fd == failed_fd:
            failed_fd = None
            raise OSError("directory close failed")

    def publish(src, dst):
        if repair_blocked and dst == journal and journal.exists() and read_final()["status"] == "ok":
            raise OSError("filesystem became read-only")
        replace(src, dst)

    monkeypatch.setattr(os, "fsync", sync_directory)
    monkeypatch.setattr(os, "close", close_directory)
    monkeypatch.setattr(os, "replace", publish)
    assert main(["batch", "-c", str(database), str(batch), "--out", str(journal)]) == 1
    diagnostic = capsys.readouterr().err
    assert "directory sync failed" in diagnostic
    assert "directory close failed" in diagnostic
    final = read_final()
    if repair_blocked:
        assert final["status"] == "ok"
        assert "filesystem became read-only" in diagnostic
        assert str(journal) in diagnostic and "stale" in diagnostic
    else:
        assert final["status"] == "failed" and final["stage"] == "batch_output"
        assert "directory sync failed" in final["error"]
        assert "directory close failed" in final["error"]
    assert recording_sessions[-1].operations == ["comment_set"]


def test_batch_stops_when_interrupted_child_artifact_cleanup_fails(tmp_path, monkeypatch, recording_sessions, capsys):
    database = tmp_path / "sample.i64"
    database.touch()
    batch = tmp_path / "commands.idac"
    batch.write_text("database show --json --out child.json\ncomment set main unexpected\n")
    journal = tmp_path / "journal.json"
    replace = os.replace
    unlink = os.unlink
    interrupted_path = None

    def publish(src, dst):
        nonlocal interrupted_path
        if dst == tmp_path / "child.json":
            interrupted_path = Path(src)
            raise SystemExit(39)
        replace(src, dst)

    def remove(path, *args, **kwargs):
        if Path(path) == interrupted_path:
            raise OSError("cannot remove partial child artifact")
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "replace", publish)
    monkeypatch.setattr(os, "unlink", remove)
    assert main(["batch", "-c", str(database), str(batch), "--out", str(journal)]) == 39
    data = json.loads(journal.read_text())
    assert [row["status"] for row in data["results"]] == ["interrupted"]
    assert recording_sessions[-1].operations == ["database_info"]
    assert "cannot remove partial child artifact" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("close_error", "exit_code", "error_kind"),
    [
        (NexusSessionError("autosave exploded", kind="save_failed"), 1, "save_failed"),
        (KeyboardInterrupt("close interrupted"), 130, "KeyboardInterrupt"),
    ],
)
def test_batch_preserves_unexpected_execution_and_close_failures(
    close_error: BaseException,
    exit_code: int,
    error_kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / "batch.json"
    database.touch()
    batch_file.write_text("comment set 0x401000 entry\n", encoding="utf-8")

    class FailingSession:
        instances: ClassVar[list[FailingSession]] = []

        def __init__(self, locator=None, instance_id=None, timeout=None) -> None:
            self.handle = SimpleNamespace(instance=SimpleNamespace(idb_path=locator, exe_path=None))
            self.close_attempts = 0
            self.closed = False
            self.__class__.instances.append(self)

        def execute_operation(self, op, params, *, preview, operation_label):
            raise RuntimeError("dispatch exploded")

        def close(self) -> None:
            if self.closed:
                return
            self.closed = True
            self.close_attempts += 1
            raise close_error

    monkeypatch.setattr("idac.nexus.NexusSession", FailingSession)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == exit_code
    session = FailingSession.instances[0]
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    finalization = payload["finalization"]
    assert session.close_attempts == 1
    if isinstance(close_error, KeyboardInterrupt):
        assert finalization["status"] == "interrupted"
        assert finalization["stage"] == "database_save_or_session_close"
        assert finalization["persistence"] == "unconfirmed"
        assert finalization["error_kind"] == "keyboard_interrupt"
        assert finalization["error"] == str(close_error)
    else:
        assert finalization["stage"] == "batch_execution"
        assert finalization["error_kind"] == "RuntimeError"
        assert finalization["error"] == "dispatch exploded"
        assert finalization["session_finalization"] == {
            "status": "failed",
            "stage": "database_save_or_session_close",
            "persistence": "unconfirmed",
            "error_kind": error_kind,
            "error": str(close_error),
        }
    stderr = capsys.readouterr().err
    assert "dispatch exploded" in stderr
    assert str(close_error) in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize("protected", ["context", "batch_file", "context_symlink"])
def test_batch_wrapper_output_cannot_overwrite_inputs(
    protected: str,
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "read.idac"
    database.write_bytes(b"database sentinel")
    batch_file.write_text("database show\n", encoding="utf-8")
    if protected == "context":
        out_path = database
    elif protected == "batch_file":
        out_path = batch_file
    else:
        out_path = tmp_path / "database-output.json"
        out_path.symlink_to(database)
    database_before = database.read_bytes()
    batch_before = batch_file.read_text(encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    assert all(session.operations == [] for session in recording_sessions)
    assert database.read_bytes() == database_before
    assert batch_file.read_text(encoding="utf-8") == batch_before
    assert_output_conflict(capsys.readouterr().err, out_path.resolve(), "--out")


@pytest.mark.parametrize("child_output", ["batch.json", "sample.i64"])
def test_read_only_child_output_cannot_overwrite_journal_or_context(
    child_output: str,
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "read.idac"
    out_path = tmp_path / "batch.json"
    database.write_bytes(b"database sentinel")
    batch_file.write_text(f"database show --out {child_output}\n", encoding="utf-8")

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert all(not session.operations for session in recording_sessions)
    assert database.read_bytes() == b"database sentinel"
    assert payload["commands_total"] == 1
    assert_output_conflict(payload["results"][0]["stderr"], tmp_path / child_output, "--out")
    capsys.readouterr()


@pytest.mark.parametrize("lint", [False, True])
@pytest.mark.parametrize(
    ("producer", "consumer", "alias"),
    [
        ("function list --out", "type declare --decl-file types.h", "normalized"),
        ("decompilemany demo --out-file", "type declare --decl-file types.h", "hardlink"),
        ("preview --out", "preview type declare --decl-file types.h", "symlink"),
    ],
)
def test_batch_child_outputs_preserve_preexisting_inputs(
    lint: bool,
    alias: str,
    producer: str,
    consumer: str,
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    database.touch()
    declarations = tmp_path / "types.h"
    declarations.write_text("typedef int preserved_type;\n", encoding="utf-8")
    if alias == "normalized":
        (tmp_path / "nested").mkdir()
        output_name = "nested/../types.h"
    else:
        output_name = "aliased.h"
        alias_path = tmp_path / output_name
        if alias == "symlink":
            alias_path.symlink_to(declarations)
        else:
            alias_path.hardlink_to(declarations)
    producer_line = f"{producer} {output_name}"
    if producer == "preview --out":
        producer_line += " function list"
    batch_file = tmp_path / "commands.idac"
    batch_file.write_text(f"{producer_line}\n{consumer}\n", encoding="utf-8")
    journal = tmp_path / "batch.json"

    assert (
        main(
            [
                "batch",
                "-c",
                str(database),
                str(batch_file),
                "--out",
                str(journal),
                "--fail-fast",
                *(["--lint"] if lint else []),
            ]
        )
        == 1
    )

    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["results"][0]["status"] == "failed"
    assert_output_conflict(
        payload["results"][0]["stderr"], declarations, producer.split()[-1], "--decl-file", input_line=2
    )
    assert declarations.read_text(encoding="utf-8") == "typedef int preserved_type;\n"
    assert all(not session.operations for session in recording_sessions)
    capsys.readouterr()


def test_batch_can_generate_a_missing_input_for_a_later_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    database.touch()
    batch_file = tmp_path / "commands.idac"
    batch_file.write_text(
        "function prototype show demo --out generated.h\nfunction prototype set demo --decl-file generated.h\n",
        encoding="utf-8",
    )
    journal = tmp_path / "batch.json"

    class PrototypeSession(RecordingSession):
        def execute_operation(self, op, params, *, preview, operation_label):
            self.operations.append(op)
            if op == "proto_get":
                return {"prototype": "int demo(void);"}
            assert op == "proto_set"
            assert params["decl"] == "int demo(void);\n"
            return {"changed": True}

    PrototypeSession.instances.clear()
    monkeypatch.setattr("idac.nexus.NexusSession", PrototypeSession)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(journal)]) == 0

    assert (tmp_path / "generated.h").read_text(encoding="utf-8") == "int demo(void);\n"
    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["commands_succeeded"] == 2
    capsys.readouterr()


def test_batch_preserves_close_failure_notes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "read.idac"
    out_path = tmp_path / "batch.json"
    database.touch()
    batch_file.write_text("database show\n", encoding="utf-8")

    class NotedCloseFailure(RecordingSession):
        def close(self) -> None:
            if self.closed:
                return
            self.closed = True
            error = NexusSessionError("autosave exploded", kind="save_failed")
            error.add_note("lease release also failed: connection refused")
            raise error

    NotedCloseFailure.instances.clear()
    monkeypatch.setattr("idac.nexus.NexusSession", NotedCloseFailure)

    assert main(["batch", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    finalization = json.loads(out_path.read_text(encoding="utf-8"))["finalization"]
    assert finalization["notes"] == ["lease release also failed: connection refused"]
    assert "batch finalization detail: lease release also failed" in capsys.readouterr().err


def test_batch_lint_rejects_mutating_child_output(
    tmp_path: Path,
    recording_sessions: list[RecordingSession],
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "sample.i64"
    batch_file = tmp_path / "mutate.idac"
    out_path = tmp_path / "lint.json"
    database.touch()
    batch_file.write_text("comment set 0x401000 entry --out step.json\n", encoding="utf-8")

    assert main(["batch", "--lint", "-c", str(database), str(batch_file), "--out", str(out_path)]) == 1
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["mode"] == "lint"
    assert "mutating batch child commands cannot set --out" in payload["errors"][0]["message"]
    assert all(not session.operations for session in recording_sessions)
    capsys.readouterr()


@pytest.mark.parametrize("interrupt", [False, True])
def test_batch_reports_gui_preview_uncertainty_in_journal_and_stderr(tmp_path, monkeypatch, capsys, interrupt):
    from tests.test_nexus_session import FakeDiscovered, FakeInstance, FakeRemoteError, FakeRuntime, fake_api

    gui = FakeInstance("gui", "gui")
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(gui)],
        dispatch_errors={"comment_set": KeyboardInterrupt() if interrupt else FakeRemoteError("comment_set")},
    )
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    monkeypatch.setattr("idac.nexus.load_nexus_api", lambda: fake_api(runtime))
    batch = tmp_path / "preview.idac"
    batch.write_text("preview comment set 0x401000 example\n")
    journal = tmp_path / "batch.json"
    assert main(["batch", "--instance", gui.record_id, str(batch), "--out", str(journal)]) == (130 if interrupt else 1)
    row = json.loads(journal.read_text())["results"][0]
    for message in (row["stderr"], capsys.readouterr().err):
        assert "in-memory changes" in message


def test_offline_lint_writes_journal_without_initializing_nexus(idac_cmd, tmp_path, monkeypatch):
    state = tmp_path / "uninitialized" / "nexus"
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(state))
    script = tmp_path / "apply.idac"
    script.write_text("misc rename 0x1000004b0 add_pair\n")
    journal = tmp_path / "lint.json"

    result = subprocess.run([*idac_cmd, "batch", script, "--lint", "--out", journal], capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    assert json.loads(journal.read_text())["commands_linted"] == 1
    assert not state.exists()


@pytest.mark.parametrize("destination", [".", "directory", "link"])
def test_batch_lint_rejects_directory_as_journal(tmp_path, monkeypatch, capsys, destination):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path / "nexus"))
    (tmp_path / "directory").mkdir()
    (tmp_path / "link").symlink_to("directory", target_is_directory=True)
    script = tmp_path / "review.idac"
    script.write_text("function list main\n")

    assert main(["batch", str(script), "--lint", "--out", destination]) == 1
    output = capsys.readouterr()
    assert output.err == f"[Errno {errno.EISDIR}] {os.strerror(errno.EISDIR)}: {destination!r}\n"
    assert not output.out
    assert not list(tmp_path.rglob(".idac-*.tmp"))


def test_batch_lint_flags_cached_readback_after_analysis(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path / "nexus"))
    batch = tmp_path / "readback.idac"
    batch.write_text("decompile main\nmisc reanalyze main\ndecompile main\ndecompile main --f5\n")
    journal = tmp_path / "lint.json"
    assert main(["batch", "--lint", str(batch), "--out", str(journal)]) == 0
    warnings = json.loads(journal.read_text())["warnings"]
    assert [(w["line"], "--f5" in w["message"]) for w in warnings] == [(3, True)]


def test_offline_lint_identifies_missing_mutation_journal(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path / "nexus"))
    batch = tmp_path / "rename.idac"
    batch.write_text("misc rename 0x1000 renamed\n")
    assert main(["batch", str(batch), "--lint"]) == 1
    row = json.loads(capsys.readouterr().out)["errors"][0]
    assert row["line"] == 1 and "wrapper --out" in row["message"]
