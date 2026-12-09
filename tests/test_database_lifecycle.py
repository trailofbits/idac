from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from idac.cli import main
from idac.cli.commands import database as database_commands
from idac.nexus import NexusSessionError
from tests.helpers import assert_output_conflict


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize(("command", "discard"), [("open", False), ("close", False), ("close", True)])
def test_lifecycle_points_to_legacy_migration_helper(command, discard, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    database = tmp_path / "sample.i64"
    database.touch()
    record_id = "123-abcdef"
    root = tmp_path / "idac-hosts"
    root.mkdir()
    digest = hashlib.sha256(record_id.encode()).hexdigest()
    registration = root / f"record-{digest}.json"
    registration.write_text(json.dumps({"host_id": "a" * 32}))
    monkeypatch.setattr("ida_nexus.find_database_owner", lambda *a, **kw: SimpleNamespace(record_id=record_id))
    monkeypatch.setattr(
        database_commands, "recover_unregistered_host", lambda *a, **kw: pytest.fail("legacy host entered recovery")
    )
    selector = [str(database)] if command == "open" else ["--instance", record_id]
    options = ["--discard"] if discard else []

    assert main(["database", command, *selector, *options]) == 1
    output = capsys.readouterr()
    migration = f"./scripts/close-legacy-host.py close --instance {record_id}" + (" --discard" if discard else "")
    assert f"`{migration}`" in output.err
    assert not output.out


@pytest.mark.parametrize("command", ["open", "close"])
@pytest.mark.parametrize(
    ("root_options", "command_options", "expected_timeout"),
    [
        ([], [], 600.0),
        (["--timeout", "0.5"], [], 0.5),
        ([], ["--timeout", "3"], 3.0),
        (["--timeout", "0.5"], ["--timeout", "3"], 3.0),
    ],
)
def test_lifecycle_forwards_timeout(
    command: str,
    root_options: list[str],
    command_options: list[str],
    expected_timeout: float,
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    database = tmp_path / "sample.i64"
    database.write_bytes(b"database sentinel")
    state = {"host_id": "a" * 32, "record_id": "host-record", "database": str(database), "status": "ready"}
    timeouts: list[float] = []

    def lifecycle_host(*args, **kwargs):
        timeouts.append(kwargs["timeout"])
        if command == "open":
            assert kwargs["idle_timeout"] == 600.0
            kwargs["on_ready"](state)
        return state

    monkeypatch.setattr(database_commands, "run_host", lifecycle_host)
    monkeypatch.setattr(database_commands, "stop_host", lifecycle_host)
    monkeypatch.setattr(database_commands, "host_status", lambda host_id: state)
    monkeypatch.setattr(
        database_commands,
        "HostedCommand",
        SimpleNamespace(for_instance=lambda record_id: SimpleNamespace(directory=tmp_path / state["host_id"])),
    )
    selector = [str(database)] if command == "open" else ["--instance", state["record_id"]]

    assert main([*root_options, "database", command, *selector, *command_options]) == 0
    assert timeouts == [expected_timeout]
    assert json.loads(capsys.readouterr().out)["record_id"] == state["record_id"]


def test_open_forwards_idle_timeout(tmp_path: Path, monkeypatch) -> None:
    database = tmp_path / "sample.i64"
    database.touch()

    def open_host(path, *, timeout, idle_timeout, on_ready):
        assert path == database
        assert idle_timeout == 0.5
        state = {"status": "ready", "record_id": "idle-worker"}
        on_ready(state)
        return {**state, "status": "stopped"}

    monkeypatch.setattr(database_commands, "run_host", open_host)
    assert main(["database", "open", str(database), "--idle-timeout", "0.5"]) == 0


@pytest.mark.parametrize("shutdown_error", [False, True])
def test_open_announces_ready_artifact_before_shutdown(
    tmp_path: Path, monkeypatch, capsys, shutdown_error: bool
) -> None:
    database = tmp_path / "sample.i64"
    database.touch()
    output = tmp_path / "ready.json"

    def open_host(path, *, timeout, idle_timeout, on_ready):
        on_ready({"status": "ready", "record_id": "hosted-worker", "database": str(path)})
        assert json.loads(output.read_text())["status"] == "ready"
        assert f"wrote result to {output}" in capsys.readouterr().err
        if shutdown_error:
            raise NexusSessionError("checkpoint failed", kind="host_stop_failed")
        return {"status": "stopped", "saved": True}

    monkeypatch.setattr(database_commands, "run_host", open_host)
    assert main(["database", "open", str(database), "--out", str(output)]) == int(shutdown_error)
    assert capsys.readouterr().err == ("checkpoint failed\n" if shutdown_error else "")


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_open_rejects_invalid_idle_timeout(value: str, tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["database", "open", str(tmp_path / "sample.i64"), "--idle-timeout", value])
    assert caught.value.code == 2


@pytest.mark.parametrize(
    ("protected", "alias"),
    [
        ("input", "direct"),
        ("packed", "symlink"),
        (".id0", "hardlink"),
        (".id1", "direct"),
        (".id2", "direct"),
        (".nam", "direct"),
        (".til", "direct"),
    ],
)
def test_open_rejects_known_output_alias_before_starting_host(
    protected: str, alias: str, tmp_path: Path, monkeypatch, capsys
) -> None:
    binary = tmp_path / "input.bin"
    database = Path(f"{binary}.i64")
    binary.write_bytes(b"binary sentinel")
    database.write_bytes(b"database sentinel")
    if protected == "input":
        output = binary
    elif protected == "packed":
        output = database
    else:
        output = database.with_suffix(protected)
        output.write_bytes(b"database component")
    original = output
    before = original.read_bytes()
    if alias != "direct":
        output = tmp_path / "output.json"
        if alias == "symlink":
            output.symlink_to(original)
        else:
            output.hardlink_to(original)

    def unexpected_start(*args, **kwargs):
        pytest.fail("an output collision must not start a host")

    monkeypatch.setattr(database_commands, "run_host", unexpected_start)

    assert main(["database", "open", str(binary), "--out", str(output)]) == 1
    assert_output_conflict(capsys.readouterr().err, original, "--out")
    assert original.read_bytes() == before
    assert binary.read_bytes() == b"binary sentinel"
    assert database.read_bytes() == b"database sentinel"


@pytest.mark.parametrize("command", ["open", "close"])
@pytest.mark.parametrize("protected", ["database", "idb_path", "exe_path"])
def test_lifecycle_output_preserves_resolved_host_files(
    command: str, protected: str, tmp_path: Path, monkeypatch, capsys
) -> None:
    paths = {
        "database": tmp_path / "original.bin",
        "idb_path": tmp_path / "relocated.i64",
        "exe_path": tmp_path / "input.bin",
    }
    for key, path in paths.items():
        path.write_bytes(key.encode())
    selected = tmp_path / "selected.i64"
    selected.write_bytes(b"selected database")
    state = {
        "host_id": "a" * 32,
        "record_id": "host-record",
        "status": "ready",
        **{key: str(path) for key, path in paths.items()},
    }
    output = tmp_path / "output.json"
    output.hardlink_to(paths[protected])

    def open_host(*args, **kwargs):
        kwargs["on_ready"](state)
        return state

    def unexpected_close(*args, **kwargs):
        pytest.fail("an output collision must not shut down a host")

    monkeypatch.setattr(database_commands, "run_host", open_host)
    monkeypatch.setattr(database_commands, "stop_host", unexpected_close)
    monkeypatch.setattr(database_commands, "host_status", lambda host_id: state)
    monkeypatch.setattr(
        database_commands,
        "HostedCommand",
        SimpleNamespace(for_instance=lambda record_id: SimpleNamespace(directory=tmp_path / state["host_id"])),
    )
    selector = [str(selected)] if command == "open" else ["--instance", state["record_id"]]

    assert main(["database", command, *selector, "--out", str(output)]) == 1
    assert_output_conflict(capsys.readouterr().err, paths[protected], "--out")
    for key, path in paths.items():
        assert path.read_bytes() == key.encode()
    assert selected.read_bytes() == b"selected database"


@pytest.mark.parametrize("command", ["open", "close"])
def test_lifecycle_can_write_an_unrelated_output(command: str, tmp_path: Path, monkeypatch, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.write_bytes(b"database sentinel")
    state = {"host_id": "a" * 32, "record_id": "host-record", "database": str(database), "status": "ready"}

    def open_host(*args, **kwargs):
        kwargs["on_ready"](state)
        return {**state, "status": "stopped"}

    monkeypatch.setattr(database_commands, "run_host", open_host)
    monkeypatch.setattr(database_commands, "stop_host", lambda *args, **kwargs: {**state, "status": "stopped"})
    monkeypatch.setattr(database_commands, "host_status", lambda host_id: state)
    monkeypatch.setattr(
        database_commands,
        "HostedCommand",
        SimpleNamespace(for_instance=lambda record_id: SimpleNamespace(directory=tmp_path / state["host_id"])),
    )
    output = tmp_path / "output.json"
    selector = [str(database)] if command == "open" else ["--instance", state["record_id"]]

    assert main(["database", command, *selector, "--out", str(output)]) == 0
    result = json.loads(output.read_text())
    assert result["record_id"] == state["record_id"]
    assert "host_id" not in result
    assert result["status"] == ("ready" if command == "open" else "stopped")
    assert database.read_bytes() == b"database sentinel"


def test_open_protects_original_input_path_even_when_the_file_is_missing(tmp_path: Path, monkeypatch, capsys) -> None:
    database = tmp_path / "sample.i64"
    database.write_bytes(b"database sentinel")
    binary = tmp_path / "missing.bin"
    state = {"host_id": "a" * 32, "database": str(database), "exe_path": str(binary), "status": "ready"}

    def open_host(*args, **kwargs):
        kwargs["on_ready"](state)
        return state

    monkeypatch.setattr(database_commands, "run_host", open_host)

    assert main(["database", "open", str(database), "--out", str(binary)]) == 1
    assert_output_conflict(capsys.readouterr().err, binary, "--out")
    assert not binary.exists()
    assert database.read_bytes() == b"database sentinel"


def test_batch_lint_protects_components_of_symlinked_database(tmp_path, capsys):
    binary = tmp_path / "input.bin"
    binary.touch()
    database = tmp_path / "relocated.i64"
    database.touch()
    Path(f"{binary}.i64").symlink_to(database)
    component = database.with_suffix(".til")
    component.write_bytes(b"IDA type library")
    batch = tmp_path / "commands.idac"
    batch.write_text("database show\n")

    assert main(["batch", "-c", str(binary), "--lint", str(batch), "--out", str(component)]) == 1
    assert_output_conflict(capsys.readouterr().err, component, "--out")
    assert component.read_bytes() == b"IDA type library"
