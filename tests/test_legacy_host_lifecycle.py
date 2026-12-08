from __future__ import annotations

import hashlib
import http.client
import json
import os
import runpy
import subprocess
import sys
import time
from io import BytesIO
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "plugins/idac/skills/idac/scripts/close-legacy-host.py"
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


@pytest.mark.parametrize("proof", ["acknowledgement", "fingerprint", "absent fingerprint", "intent only"])
@pytest.mark.parametrize("discard", [False, True])
def test_legacy_discard_requires_clean_files_and_preserves_unconfirmed_session(tmp_path, proof, discard):
    database = tmp_path / "sample.i64"
    database.write_bytes(b"packed checkpoint")
    component = database.with_suffix(".id0")
    component.write_bytes(b"unpacked database data")
    record = "123-abcdef"
    host_id = "a" * 32
    hosts = tmp_path / "idac-hosts"
    directory = hosts / host_id
    directory.mkdir(parents=True)
    (directory / "owner.lock").touch()
    registration = hosts / f"record-{hashlib.sha256(record.encode()).hexdigest()}.json"
    registration.write_text(json.dumps({"host_id": host_id}))
    state_file = directory / "state.json"
    info = database.stat()
    state = {
        "database": str(database),
        "discard": True,
        "discard_acknowledged": proof == "acknowledgement",
        "host_id": host_id,
        "idb_path": str(database),
        "record_id": record,
        "status": "stopping",
    }
    if proof == "absent fingerprint":
        database.unlink()
        state["discard_checkpoint"] = None
    elif proof != "intent only":
        state["discard_checkpoint"] = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]
    state_file.write_text(json.dumps(state))

    def run(*args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            env={**os.environ, "IDA_NEXUS_STATE_DIR": str(tmp_path)},
            capture_output=True,
            text=True,
            check=False,
        )

    listed = run("list")
    assert listed.returncode == 0, listed.stderr
    [session] = json.loads(listed.stdout)
    assert (session["record_id"], session["status"]) == (record, "dead")
    options = ["--discard"] if discard else []
    attempt = run("close", *options)
    assert attempt.returncode == 1
    assert "unpacked components" in attempt.stderr and str(component) in attempt.stderr
    assert json.loads(state_file.read_text()) == state

    component.unlink()
    retired = run("close", *options)
    if proof in {"intent only", "absent fingerprint"}:
        assert retired.returncode == 1
        assert "without a recorded discard checkpoint" in retired.stderr
    else:
        stopped = json.loads(state_file.read_text())
        assert stopped["status"] == "stopped" and stopped["saved"] is False
        if discard:
            assert retired.returncode == 0, retired.stderr
            assert json.loads(retired.stdout) == stopped
        else:
            assert retired.returncode == 1
            assert "without a confirmed shutdown checkpoint" in retired.stderr
            assert "Reopen with" not in retired.stderr
            assert retired.stdout == ""
        repeat = run("close", "--instance", record)
        assert repeat.returncode == 1
        assert "without a confirmed shutdown checkpoint" in repeat.stderr
        assert repeat.stdout == ""
    if proof == "absent fingerprint":
        assert not database.exists()
    else:
        assert database.read_bytes() == b"packed checkpoint"


@pytest.mark.parametrize("error", ["instance_busy", "instance_shared"])
def test_legacy_discard_acknowledgement_survives_peer_checkpoint(tmp_path, monkeypatch, error):
    discard_orphan = runpy.run_path(str(SCRIPT))["discard_orphan"]
    state_file = tmp_path / "state.json"
    database = tmp_path / "sample.i64"
    database.write_bytes(b"initial checkpoint")
    state = {
        "record_id": "123-abcdef",
        "pid": 123,
        "started_at": 1.0,
        "idb_path": str(database),
        "host_id": "a" * 32,
    }
    registry = {
        **state,
        "version": 10,
        "backend": "idalib",
        "managed": True,
        "port": 42000,
        "token": "fixture-token",
    }
    (tmp_path / "123-abcdef.json").write_text(json.dumps(registry))
    read_bytes = Path.read_bytes

    def read_environment(path):
        if path == Path("/proc/123/environ"):
            return f"IDAC_HOST_ID={state['host_id']}\0".encode()
        return read_bytes(path)

    class Response(BytesIO):
        def __init__(self, status, content):
            super().__init__(content)
            self.status = status

    shutdowns = 0

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def close(self):
            pass

        def request(self, method, path, *args, **kwargs):
            self.path = path

        def getresponse(self):
            nonlocal shutdowns
            if self.path.startswith("/health?"):
                return Response(200, b"event: health\ndata: " + json.dumps(registry).encode() + b"\n")
            if self.path == "/release_lease":
                return Response(200, b"{}")
            assert self.path == "/shutdown_database"
            shutdowns += 1
            if shutdowns == 1:
                return Response(409, json.dumps({"error": {"code": error}}).encode())
            # The peer saves after the retry's fingerprint was sampled.
            database.write_bytes(b"peer checkpoint")
            return Response(200, b'{"result": {"shutting_down": true, "save": false}}')

    monkeypatch.setattr(Path, "read_bytes", read_environment)
    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    monkeypatch.setitem(discard_orphan.__globals__, "worker_released", lambda _: shutdowns == 2)
    monkeypatch.setitem(discard_orphan.__globals__, "POLL", 0)

    stopped = discard_orphan(state_file, state, tmp_path, time.monotonic() + 3)
    assert shutdowns == 2
    assert database.read_bytes() == b"peer checkpoint"
    assert stopped["discard_acknowledged"] is True
    assert stopped["status"] == "stopped" and stopped["saved"] is False
    assert json.loads(state_file.read_text()) == stopped
