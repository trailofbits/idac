from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from ida_nexus import probe_database_state

from idac.host import HostedCommand
from tests.helpers import open_foreground_database, run_cli, run_cli_json

pytestmark = [pytest.mark.requires_ida, pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")]


# Use a long idle interval so the client can be descheduled freely between commands.
# The two idle tests advance the foreground owner and its clients together.
IDLE_INTERVAL = 86_400


@pytest.fixture
def idle_clock(tmp_path, idac_env):
    clock_dir = tmp_path / "clock"
    clock_dir.mkdir()
    # Each marker advances monotonic time by one idle interval in every idac
    # process. Real elapsed time still bounds lock acquisition and shutdown.
    (clock_dir / "sitecustomize.py").write_text(
        f"""\
import os
import time
from pathlib import Path

clock_dir = Path(__file__).parent
# IDA and Nexus worker processes keep their own real clocks.
os.environ["PYTHONPATH"] = os.pathsep.join(p for p in os.environ["PYTHONPATH"].split(os.pathsep) if p != str(clock_dir))
real_monotonic = time.monotonic

def monotonic():
    steps = sum((clock_dir / event).exists() for event in ("during-command", "after-command"))
    return real_monotonic() + steps * {IDLE_INTERVAL}

time.monotonic = monotonic
"""
    )
    idac_env["PYTHONPATH"] = os.pathsep.join((str(clock_dir), idac_env["PYTHONPATH"]))
    return clock_dir


@pytest.fixture
def hosted_database(idac_cmd, idac_env, copy_database, tiny_database):
    database = copy_database(tiny_database)
    with open_foreground_database(idac_cmd, idac_env, database) as (_owner, state):
        yield database, state


def test_discard_recovers_ready_worker_left_before_host_registration(idac_cmd, idac_env, copy_database, tiny_database):
    database = copy_database(tiny_database)
    packed = database.read_bytes()
    owner = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os
import signal
import sys
from ida_nexus import DatabaseHandle
from idac.cli import main

original_open = DatabaseHandle.open

def exit_after_open(cls, *args, **options):
    original_open(*args, **options)
    os.kill(os.getpid(), signal.SIGKILL)

DatabaseHandle.open = classmethod(exit_after_open)
raise SystemExit(main(["database", "open", sys.argv[1], "--timeout", "20"]))
""",
            str(database),
        ],
        env=idac_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert owner.returncode == -signal.SIGKILL, owner.stderr
    host_root = Path(idac_env["IDA_NEXUS_STATE_DIR"]) / "idac-hosts"
    [state_file] = host_root.glob("*/state.json")
    assert "record_id" not in json.loads(state_file.read_text())
    [worker] = run_cli_json(idac_cmd, idac_env, "targets", "list")
    assert worker["state"] == "ready"
    record = worker["record_id"]

    plain = run_cli(idac_cmd, idac_env, "database", "close", "--instance", record)
    assert plain.returncode == 1
    assert not list(host_root.glob("worker-*.json"))
    retired = run_cli_json(idac_cmd, idac_env, "database", "close", "--discard", "--instance", record, "--timeout", 25)
    assert retired["shutdown_outcome"] == "discarded"
    assert run_cli_json(idac_cmd, idac_env, "targets", "list") == []
    assert probe_database_state(str(database))["state"] == "packed"
    assert database.read_bytes() == packed


def test_targets_reports_dead_owner_while_client_holds_command_lock(
    idac_cmd, idac_env, copy_database, tiny_database, monkeypatch
) -> None:
    database = copy_database(tiny_database)
    with open_foreground_database(idac_cmd, idac_env, database) as (owner, state):
        monkeypatch.setenv("IDA_NEXUS_STATE_DIR", idac_env["IDA_NEXUS_STATE_DIR"])
        command = HostedCommand.for_instance(state["record_id"])
        assert command is not None
        command.acquire(timeout=5)
        try:
            (live,) = run_cli_json(idac_cmd, idac_env, "targets", "list")
            assert (live["record_id"], live["session_status"]) == (state["record_id"], "busy")
            owner.kill()
            owner.wait(timeout=10)
            (orphan,) = run_cli_json(idac_cmd, idac_env, "targets", "list")
            assert (orphan["record_id"], orphan["session_status"]) == (state["record_id"], "dead")
        finally:
            command.finish(uncertain=True)


@pytest.mark.parametrize("fault", ["release", "publication"])
def test_retry_acknowledged_discard_while_another_worker_owns_database(
    idac_cmd, idac_env, copy_database, tiny_database, fault
) -> None:
    database = copy_database(tiny_database)
    with open_foreground_database(idac_cmd, idac_env, database) as (owner, original):
        owner.kill()
        owner.wait(timeout=10)
        recover = """
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch
from ida_nexus import find_database_owner, wait_database_released
from idac.cli import main

record_id, path, fault = sys.argv[1:]
instance = find_database_owner(path)
assert instance.record_id == record_id
args = ["database", "close", "--instance", record_id, "--discard"]
if fault == "release":
    def interrupt_after_release(selected, *, timeout):
        assert selected.record_id == record_id
        assert wait_database_released(selected, timeout=timeout)
        raise SystemExit(42)
    with patch("ida_nexus.wait_database_released", interrupt_after_release):
        sys.exit(main(args))

replace = os.replace
refused = False
def publish(src, dst):
    global refused
    if not refused and Path(dst).name == "state.json" and "shutdown_outcome" in json.loads(Path(src).read_text()):
        refused = True
        raise OSError("cannot publish retirement")
    return replace(src, dst)
with patch.object(os, "replace", publish):
    code = main(args)
assert refused and wait_database_released(instance, timeout=15)
sys.exit(code)
"""
        result = subprocess.run(
            [sys.executable, "-c", recover, original["record_id"], str(database), fault],
            env=idac_env,
            capture_output=True,
            timeout=45,
        )
        assert result.returncode == (42 if fault == "release" else 1), result.stderr
        if fault == "publication":
            assert b"cannot publish retirement" in result.stderr
        with open_foreground_database(idac_cmd, idac_env, database) as (_, replacement):
            assert replacement["record_id"] != original["record_id"]
            assert probe_database_state(database)["state"] == "in_use"
            stopped = run_cli_json(
                idac_cmd, idac_env, "database", "close", "--instance", original["record_id"], "--discard"
            )
            assert stopped["record_id"] == original["record_id"]
            assert stopped["status"] == "stopped" and stopped["saved"] is False
            info = run_cli_json(idac_cmd, idac_env, "database", "show", "--instance", replacement["record_id"])
            assert info["database_path"] == str(database)


@pytest.mark.parametrize("waiting", [False, True], ids=["fresh-close", "waiting-close"])
@pytest.mark.parametrize("exit_before", ["shutdown", "cleanup refused", "verification"])
def test_retry_acknowledged_save_after_owner_exits(
    idac_cmd, idac_env, copy_database, tiny_database, exit_before, waiting
):
    database = copy_database(tiny_database)
    # The owner can exit abruptly or record its failure while the worker survives.
    launch = """
import os, sys
from unittest.mock import patch
from idac.cli import main

stage = sys.argv[1]
if sys.argv[2:4] == ["database", "open"]:
    target = "idac.host.verify_retired_database" if stage == "verification" else "idac.host.request_worker_discard"
    if stage == "cleanup refused":
        effect = [SystemExit(42), RuntimeError("retirement refused")]
    else:
        effect = lambda *a, **kw: os._exit(42)
    with patch(target, side_effect=effect):
        sys.exit(main(sys.argv[2:]))
sys.exit(main(sys.argv[2:]))
"""
    with open_foreground_database([sys.executable, "-c", launch, exit_before], idac_env, database) as (owner, original):
        record_id = original["record_id"]
        edit = """
import sys
from ida_nexus import DatabaseHandle, find_database_owner
worker = find_database_owner(sys.argv[1])
assert worker.record_id == sys.argv[2]
with DatabaseHandle.attach(worker, keepalive=300) as handle:
    code = f"import ida_bytes; result = ida_bytes.set_cmt(0x100000460, {sys.argv[3]!r}, False)"
    assert handle.execute_python(code)["result"]
"""
        editor = [sys.executable, "-c", edit, str(database), record_id]
        subprocess.run([*editor, "owner checkpoint"], env=idac_env, check=True, timeout=30)
        close = ("database", "close", "--instance", record_id)
        if waiting:
            stopped = run_cli_json(idac_cmd, idac_env, *close)
            assert stopped["status"] == "stopped" and stopped["saved"] is True
        else:
            owner.terminate()
        assert owner.wait(timeout=45) == 42
        if not waiting and exit_before != "verification":
            # The checkpoint succeeded, but the worker still holds the live database.
            assert probe_database_state(database)["state"] == "in_use"
            subprocess.run([*editor, "uncheckpointed orphan edit"], env=idac_env, check=True, timeout=30)
            recovered = run_cli_json(idac_cmd, idac_env, *close)
            assert recovered["status"] == "stopped" and recovered["saved"] is True
        with open_foreground_database(idac_cmd, idac_env, database) as (_, replacement):
            assert replacement["record_id"] != record_id
            for flags in (("--discard",), ()):
                stopped = run_cli_json(idac_cmd, idac_env, *close, *flags)
                assert stopped["status"] == "stopped" and stopped["saved"] is True
            comment = run_cli_json(
                idac_cmd, idac_env, "comment", "show", "0x100000460", "--instance", replacement["record_id"]
            )
            assert comment["comment"] == "owner checkpoint"


def test_idle_owner_renews_after_long_command_then_saves_and_closes(
    idac_cmd, idac_env, copy_database, tiny_database, idle_clock
) -> None:
    database = copy_database(tiny_database)
    with open_foreground_database(idac_cmd, idac_env, database, "--idle-timeout", str(IDLE_INTERVAL)) as (owner, state):
        record_id = state["record_id"]
        targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
        target = next(row for row in targets if row["record_id"] == record_id)
        assert target["session_idle_timeout"] == IDLE_INTERVAL
        assert 0 < target["session_idle_remaining"] <= IDLE_INTERVAL
        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(max_workers=1) as client:
            listener.settimeout(20)
            code = f"""
import socket
with socket.create_connection({listener.getsockname()!r}, timeout=20) as gate:
    result = gate.recv(1) == b"x"
"""
            request = client.submit(
                run_cli_json,
                idac_cmd,
                idac_env,
                "py",
                "exec",
                "--code",
                code,
                "--instance",
                record_id,
                "--timeout",
                str(2 * IDLE_INTERVAL),
            )
            connection, _ = listener.accept()
            with connection:
                (idle_clock / "during-command").touch()
                targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
                active = next(row for row in targets if row["record_id"] == record_id)
                assert active["session_status"] == "busy"
                connection.sendall(b"x")
            assert request.result()["result"] is True
        renewed = run_cli_json(idac_cmd, idac_env, "targets", "list")
        target = next(row for row in renewed if row["record_id"] == record_id)
        assert target["session_status"] == "ready" and 0 < target["session_idle_remaining"] <= IDLE_INTERVAL
        run_cli_json(idac_cmd, idac_env, "misc", "rename", "add", "idle_saved", "--instance", record_id)
        (idle_clock / "after-command").touch()
        stdout, stderr = owner.communicate(timeout=20)
        assert owner.returncode == 0, stderr
        assert stdout == ""
        assert probe_database_state(database)["state"] == "packed"
        stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", record_id)
        assert stopped["status"] == "stopped" and stopped["saved"] is True

    with open_foreground_database(idac_cmd, idac_env, database) as (_owner, state):
        readback = run_cli_json(
            idac_cmd, idac_env, "function", "metadata", "idle_saved", "--instance", state["record_id"]
        )
        assert readback["name"] == "idle_saved"
        assert not list(database.parent.glob(f"{database.name}.crash-*"))


@pytest.mark.parametrize("stop", ["idle", "hangup"])
def test_owner_discards_failed_preview_and_preserves_prior_checkpoint(
    idac_cmd, idac_env, copy_database, tiny_database, idle_clock, tmp_path: Path, stop
) -> None:
    database = copy_database(tiny_database)
    remote = tmp_path / "idle_preview.py"
    remote.write_text(
        """
def dispatch(db, op, params, preview):
    import ida_name
    address = int(params["address"], 0)
    assert ida_name.set_name(address, params["name"], ida_name.SN_FORCE)
    if preview:
        raise RuntimeError("simulated failed rollback")
    return {"changed": True}
""",
        encoding="utf-8",
    )
    with open_foreground_database(idac_cmd, idac_env, database, "--idle-timeout", str(IDLE_INTERVAL)) as (owner, state):
        initial = run_cli_json(idac_cmd, idac_env, "function", "metadata", "add", "--instance", state["record_id"])
        code = """
import sys
from idac.nexus import NexusSession, NexusSessionError
with NexusSession(instance_id=sys.argv[1], remote_module_path=sys.argv[2]) as session:
    session.execute_operation("name_set", {"address": sys.argv[3], "name": "idle_checkpoint"})
    try:
        session.execute_operation("name_set", {"address": sys.argv[3], "name": "idle_uncertain"}, preview=True)
    except NexusSessionError as exc:
        assert "simulated failed rollback" in str(exc)
    else:
        raise AssertionError("preview did not fail")
"""
        result = subprocess.run(
            [sys.executable, "-c", code, state["record_id"], str(remote), initial["address"]],
            env=idac_env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        if stop == "hangup":
            owner.send_signal(signal.SIGHUP)
        else:
            (idle_clock / "after-command").touch()
        _stdout, stderr = owner.communicate(timeout=20)
        assert owner.returncode == 0, stderr
        assert probe_database_state(database)["state"] == "packed"
        plain = run_cli(idac_cmd, idac_env, "database", "close", "--instance", state["record_id"])
        assert plain.returncode == 1 and "without a shutdown checkpoint" in plain.stderr
        stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", state["record_id"], "--discard")
        assert stopped["status"] == "stopped" and stopped["saved"] is False

    with open_foreground_database(idac_cmd, idac_env, database) as (_owner, state):
        readback = run_cli_json(
            idac_cmd, idac_env, "function", "metadata", initial["address"], "--instance", state["record_id"]
        )
        assert readback["name"] == "idle_checkpoint"
        assert not list(database.parent.glob(f"{database.name}.crash-*"))


@pytest.mark.parametrize("signal_name", ["SIGHUP", "SIGTERM", "SIGINT"])
def test_foreground_owner_signals_save_and_release_database(
    idac_cmd, idac_env, copy_database, tiny_database, signal_name
) -> None:
    database = copy_database(tiny_database)
    notes = database.with_suffix(".txt")
    notes.write_text("analysis notes")
    with open_foreground_database(idac_cmd, idac_env, database) as (owner, state):
        record_id = state["record_id"]
        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(max_workers=1) as client:
            listener.settimeout(20)
            # Leave an edit in IDA without issuing a client checkpoint. Only an owner save can persist it.
            code = """
import socket, sys
from idac.nexus import NexusSession
with NexusSession(instance_id=sys.argv[1]) as session:
    result = session.handle.execute_python(
        "import ida_name; ea = ida_name.get_name_ea(0, 'add'); "
        "result = ida_name.set_name(ea, 'foreground_saved', ida_name.SN_FORCE)"
    )
    assert result["result"]
    with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=20) as gate:
        assert gate.recv(1) == b"x"
"""
            request = client.submit(
                subprocess.run,
                [sys.executable, "-c", code, record_id, str(listener.getsockname()[1])],
                env=idac_env,
                text=True,
                capture_output=True,
                timeout=40,
            )
            connection, _ = listener.accept()
            with connection:
                owner.send_signal(getattr(signal, signal_name))
                busy = run_cli_json(idac_cmd, idac_env, "targets", "list")
                assert any(row["record_id"] == record_id and row["session_status"] == "busy" for row in busy)
                connection.sendall(b"x")
            finished = request.result()
            assert finished.returncode == 0, finished.stderr
        stdout, stderr = owner.communicate(timeout=30)
        assert owner.returncode == 0, stderr
        assert stdout == ""  # Readiness is emitted once, before the owner exits.
        assert probe_database_state(database)["state"] == "packed"
        stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", record_id)
        assert stopped["status"] == "stopped" and stopped["saved"] is True
        assert notes.read_text() == "analysis notes"
        targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
        assert not any(row["record_id"] == record_id for row in targets)

    with open_foreground_database(idac_cmd, idac_env, database) as (owner, state):
        readback = run_cli_json(
            idac_cmd, idac_env, "function", "metadata", "foreground_saved", "--instance", state["record_id"]
        )
        assert readback["name"] == "foreground_saved"
        stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", state["record_id"])
        assert stopped["status"] == "stopped" and stopped["saved"] is True
        stdout, stderr = owner.communicate(timeout=30)
        assert owner.returncode == 0, stderr
        assert stdout == ""
        assert not list(database.parent.glob(f"{database.name}.crash-*"))


def test_host_reuses_worker_and_serializes_whole_commands(hosted_database, idac_cmd, idac_env, tmp_path: Path) -> None:
    database, host = hosted_database
    record_id = host["record_id"]
    duplicate = run_cli(idac_cmd, idac_env, "database", "open", database)
    assert duplicate.returncode == 1 and f"--instance {record_id}" in duplicate.stderr
    initial = run_cli_json(idac_cmd, idac_env, "function", "metadata", "add", "--instance", record_id)
    marker = tmp_path / "between-requests"
    code = """
import sys, time
from pathlib import Path
from idac.nexus import NexusSession
with NexusSession(instance_id=sys.argv[1]) as session:
    session.execute_operation("name_set", {"identifier": sys.argv[2], "new_name": "host_intermediate"})
    Path(sys.argv[3]).touch()
    time.sleep(1)
    session.execute_operation("name_set", {"identifier": sys.argv[2], "new_name": "host_final"})
"""
    writer = subprocess.Popen(
        [sys.executable, "-c", code, record_id, initial["address"], str(marker)],
        env=idac_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not marker.exists() and writer.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists(), writer.communicate(timeout=5)
        # This read starts between the writer's RPCs and must see the completed
        # command, including its checkpoint, rather than the intermediate name.
        readback = run_cli_json(idac_cmd, idac_env, "function", "metadata", initial["address"], "--instance", record_id)
        stdout, stderr = writer.communicate(timeout=10)
        assert writer.returncode == 0, stderr or stdout
        assert readback["name"] == "host_final"
    finally:
        if writer.poll() is None:
            writer.kill()
            writer.communicate(timeout=10)
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
    assert any(row["record_id"] == record_id and row["session_status"] == "ready" for row in targets)
    stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", host["record_id"])
    assert stopped["status"] == "stopped" and stopped["saved"] is True
    assert not list(database.parent.glob(f"{database.name}.crash-*"))
    reopened = run_cli_json(idac_cmd, idac_env, "function", "metadata", "host_final", "-c", database)
    assert reopened["name"] == "host_final"


@pytest.mark.parametrize("kill_host", [False, True], ids=["live-host", "dead-host"])
def test_failed_preview_blocks_other_clients_and_discards_without_saving(
    hosted_database, idac_cmd, idac_env, tmp_path: Path, monkeypatch, kill_host: bool
) -> None:
    database, host = hosted_database
    record_id = host["record_id"]
    initial = run_cli_json(idac_cmd, idac_env, "function", "metadata", "add", "--instance", record_id)
    remote = tmp_path / "failed_preview.py"
    remote.write_text(
        """
def dispatch(db, op, params, preview):
    import ida_name
    ida_name.set_name(int(params["address"], 0), params["name"], ida_name.SN_FORCE)
    if preview:
        raise RuntimeError("failed rollback")
    return {"changed": True}
""",
        encoding="utf-8",
    )
    code = """
import sys
from idac.nexus import NexusSession, NexusSessionError
try:
    with NexusSession(instance_id=sys.argv[1], remote_module_path=sys.argv[2]) as session:
        session.execute_operation("name_set", {"address": sys.argv[3], "name": "host_saved"})
        session.execute_operation("name_set", {"address": sys.argv[3], "name": "host_unsaved"}, preview=True)
except NexusSessionError as exc:
    assert "failed rollback" in str(exc)
else:
    raise AssertionError("preview did not fail")
"""
    failed = subprocess.run(
        [sys.executable, "-c", code, record_id, str(remote), initial["address"]],
        env=idac_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert failed.returncode == 0, failed.stderr
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
    assert any(row["record_id"] == record_id and row["session_status"] == "recovery_required" for row in targets)
    for selector in (("--instance", record_id), ("-c", str(database))):
        blocked = run_cli(idac_cmd, idac_env, "database", "save", *selector)
        assert blocked.returncode == 1 and "recovery_required" in blocked.stderr
    blocked_stop = run_cli(idac_cmd, idac_env, "database", "close", "--instance", host["record_id"])
    assert blocked_stop.returncode == 1 and "--discard" in blocked_stop.stderr
    if kill_host:
        monkeypatch.setenv("IDA_NEXUS_STATE_DIR", idac_env["IDA_NEXUS_STATE_DIR"])
        command = HostedCommand.for_instance(record_id)
        assert command is not None
        owner_stat = (command.directory / "lifetime.lock").stat()
        owner_pids = []
        for line in Path("/proc/locks").read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) < 8 or fields[1] != "FLOCK":
                continue
            major, minor, inode = fields[5].split(":")
            if (
                int(major, 16) == os.major(owner_stat.st_dev)
                and int(minor, 16) == os.minor(owner_stat.st_dev)
                and int(inode) == owner_stat.st_ino
            ):
                owner_pids.append(int(fields[4]))
        assert len(owner_pids) == 1 and owner_pids[0] != os.getpid()
        os.kill(owner_pids[0], signal.SIGKILL)
        blocked_stop = run_cli(idac_cmd, idac_env, "database", "close", "--instance", record_id)
        assert blocked_stop.returncode == 1 and "--discard" in blocked_stop.stderr
    stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", host["record_id"], "--discard")
    assert stopped["status"] == "stopped" and stopped["saved"] is False
    readback = run_cli_json(idac_cmd, idac_env, "function", "metadata", initial["address"], "-c", database)
    assert readback["name"] == "host_saved"


def test_cancelled_client_cannot_checkpoint_an_unconfirmed_edit(hosted_database, idac_cmd, idac_env):
    database, host = hosted_database
    record_id = host["record_id"]
    code = """
import sys
from asyncio import CancelledError
from unittest.mock import patch
from idac.nexus import NexusSession

set_comment = "import ida_bytes; result = ida_bytes.set_cmt(0x100000460, %r, False)"
try:
    with NexusSession(instance_id=sys.argv[1]) as session:
        assert session.execute_python(set_comment % "prior checkpoint")["result"]
        handle = session.handle
        execute = handle.execute_python
        def cancel_after_reply(*args, **kwargs):
            assert execute(*args, **kwargs)["result"]
            raise CancelledError("caller stopped")
        with patch.object(handle, "execute_python", cancel_after_reply):
            session.execute_python(set_comment % "unconfirmed edit")
except CancelledError:
    pass
else:
    raise AssertionError("expected cancellation")
"""
    subprocess.run([sys.executable, "-c", code, record_id], env=idac_env, check=True, timeout=30)
    blocked = run_cli(idac_cmd, idac_env, "database", "save", "--instance", record_id)
    assert blocked.returncode == 1 and "recovery_required" in blocked.stderr
    run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", record_id, "--discard")
    reopened = run_cli_json(idac_cmd, idac_env, "comment", "show", "0x100000460", "-c", database)
    assert reopened["comment"] == "prior checkpoint"


def test_killed_client_requires_discard_before_another_save(
    hosted_database, idac_cmd, idac_env, tmp_path: Path
) -> None:
    database, host = hosted_database
    marker = tmp_path / "client-active"
    code = """
import sys, time
from pathlib import Path
from idac.nexus import NexusSession
with NexusSession(instance_id=sys.argv[1]) as session:
    session.execute_operation("name_set", {"identifier": "add", "new_name": "killed_unsaved"})
    Path(sys.argv[2]).touch()
    time.sleep(60)
"""
    client = subprocess.Popen(
        [sys.executable, "-c", code, host["record_id"], str(marker)],
        env=idac_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not marker.exists() and client.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists(), client.communicate(timeout=5)
    finally:
        if client.poll() is None:
            client.kill()
        client.communicate(timeout=10)
    blocked = run_cli(idac_cmd, idac_env, "database", "save", "--instance", host["record_id"])
    assert blocked.returncode == 1 and "recovery_required" in blocked.stderr
    stopped = run_cli_json(idac_cmd, idac_env, "database", "close", "--instance", host["record_id"], "--discard")
    assert stopped["status"] == "stopped"
    readback = run_cli_json(idac_cmd, idac_env, "function", "metadata", "add", "-c", database)
    assert readback["name"] == "add"


def test_host_refuses_to_adopt_existing_worker(idac_cmd, idac_env, copy_database, tiny_database) -> None:
    database = copy_database(tiny_database)
    run_cli_json(idac_cmd, idac_env, "database", "show", "-c", database)
    result = run_cli(idac_cmd, idac_env, "database", "open", database)
    assert result.returncode == 1 and "already has a worker" in result.stderr


def test_host_output_cannot_replace_database(hosted_database, idac_cmd, idac_env) -> None:
    database, state = hosted_database
    before = database.read_bytes()
    for command in (("open", str(database)), ("close", "--instance", state["record_id"])):
        rejected = run_cli(idac_cmd, idac_env, "database", *command, "--out", database)
        assert rejected.returncode == 1 and "--out" in rejected.stderr
        assert database.read_bytes() == before
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
    assert any(row["record_id"] == state["record_id"] and row["session_status"] == "ready" for row in targets)


def test_two_databases_keep_target_identity_after_switch_and_reopen(
    idac_cmd, idac_env, tiny_database, handler_hierarchy_database, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    tiny = tmp_path / "tiny" / "analysis.i64"
    handlers = tmp_path / "handlers" / "analysis.i64"
    for database, source in [(tiny, tiny_database), (handlers, handler_hierarchy_database)]:
        database.parent.mkdir()
        shutil.copyfile(source, database)

    read = ["comment", "show", "main", "--scope", "function"]
    write = ["comment", "set", "main"]
    with open_foreground_database(idac_cmd, idac_env, handlers) as (_, handler_session):
        with open_foreground_database(idac_cmd, idac_env, tiny) as (_, tiny_session):
            targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
            assert {r["record_id"]: r["idb_path"] for r in targets} == {
                handler_session["record_id"]: str(handlers),
                tiny_session["record_id"]: str(tiny),
            }
            for record, note in [(tiny_session, "integer fixture"), (handler_session, "class fixture")]:
                run_cli_json(idac_cmd, idac_env, "--instance", record["record_id"], *write, note, "--scope", "function")
            rejected = run_cli(idac_cmd, idac_env, *write, "ambiguous", "--scope", "function")
            assert rejected.returncode != 0 and "multiple READY" in rejected.stderr
            assert (
                run_cli_json(idac_cmd, idac_env, "--instance", tiny_session["record_id"], *read)["comment"]
                == "integer fixture"
            )

        stale = run_cli(
            idac_cmd, idac_env, "--instance", tiny_session["record_id"], *write, "stale", "--scope", "function"
        )
        assert stale.returncode != 0
        assert run_cli_json(idac_cmd, idac_env, *read)["comment"] == "class fixture"
        with open_foreground_database(idac_cmd, idac_env, tiny) as (_, reopened):
            assert reopened["record_id"] != tiny_session["record_id"]
            assert (
                run_cli_json(idac_cmd, idac_env, "--instance", reopened["record_id"], *read)["comment"]
                == "integer fixture"
            )
    with open_foreground_database(idac_cmd, idac_env, handlers) as (_, reopened):
        assert (
            run_cli_json(idac_cmd, idac_env, "--instance", reopened["record_id"], *read)["comment"] == "class fixture"
        )
