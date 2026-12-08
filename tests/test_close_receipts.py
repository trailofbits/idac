from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from idac.host_state import HOST_PROTOCOL_VERSION

LEGACY_CLOSE = Path(__file__).resolve().parents[1] / "plugins/idac/skills/idac/scripts/close-legacy-host.py"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize("backend", ["current", "legacy"])
@pytest.mark.parametrize(
    ("intent", "receipt", "files", "successful_backends"),
    [
        ("save", "discarded", "packed", ()),
        ("save", "discarded", "missing", ()),
        ("save", "saved", "packed", ("current", "legacy")),
        ("save", "saved", "missing", ("current",)),
        ("save", "saved", "unpacked", ("current",)),
        ("discard", "discarded", "missing", ("current", "legacy")),
        ("discard", "discarded", "unpacked", ("current",)),
        ("discard", "saved", "packed", ("current", "legacy")),
    ],
)
def test_close_replays_stopped_receipt(
    backend: str,
    intent: str,
    receipt: str,
    files: str,
    successful_backends: tuple[str, ...],
    idac_cmd: list[str],
    tmp_path: Path,
) -> None:
    record_id = "123-abcdef"
    host_id = "a" * 32
    hosts = tmp_path / "idac-hosts"
    host = hosts / host_id
    host.mkdir(parents=True)
    database = tmp_path / "sample.i64"
    if files != "missing":
        database.write_bytes(b"packed checkpoint")
    if files == "unpacked":
        database.with_suffix(".id0").touch()
    state = {
        "status": "stopped",
        "host_id": host_id,
        "record_id": record_id,
        "database": str(database),
        "idb_path": str(database),
        "saved": receipt == "saved",
    }
    digest = hashlib.sha256(record_id.encode()).hexdigest()
    if backend == "current":
        state.update(idle_timeout=300.0, shutdown_outcome=receipt)
        registration = hosts / f"worker-{digest}.json"
        registration.write_text(json.dumps({"host_id": host_id, "protocol_version": HOST_PROTOCOL_VERSION}))
        (host / "lifetime.lock").touch()
        command = [*idac_cmd, "database", "close"]
    else:
        registration = hosts / f"record-{digest}.json"
        registration.write_text(json.dumps({"host_id": host_id}))
        command = [sys.executable, str(LEGACY_CLOSE), "close"]
    (host / "state.json").write_text(json.dumps(state))

    command.extend(["--instance", record_id])
    if intent == "discard":
        command.append("--discard")
    result = subprocess.run(
        command,
        env={**os.environ, "IDA_NEXUS_STATE_DIR": str(tmp_path)},
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if backend in successful_backends:
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["status"] == "stopped"
        assert payload["record_id"] == record_id
        assert payload["saved"] is (receipt == "saved")
    else:
        assert result.returncode == 1
        assert result.stdout == ""
        assert result.stderr
