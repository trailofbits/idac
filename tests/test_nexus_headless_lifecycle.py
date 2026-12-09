from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path

import pytest

from tests.helpers import (
    open_foreground_database,
    run_cli_json,
    run_nexus,
    run_nexus_json,
    run_preview_json,
    shutdown_nexus_worker_without_save,
)


def test_cli_runs_hcli_and_opens_an_idalib_database(idac_cmd, idac_env, copy_database, tiny_database, tmp_path):
    database = copy_database(tiny_database)
    env = {**idac_env, "IDA_NEXUS_IDALIB_ONLY": "1"}
    env.pop("PYTHONPATH", None)
    env.pop("VIRTUAL_ENV", None)
    doctor = subprocess.run(
        [*idac_cmd, "doctor", "--json"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30
    )
    checks = json.loads(doctor.stdout)["checks"]
    plugin = next(check for check in checks if check["component"] == "gui" and check["name"] == "plugin")
    assert plugin["status"] in {"ok", "warn"}, plugin
    if env.get("IDAC_NIX_PLUGIN_DIR"):
        assert plugin["status"] == "ok", plugin
    opened = subprocess.run(
        [*idac_cmd, "database", "show", "-c", str(database), "--json"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout)["database_path"] == str(database)


@pytest.mark.parametrize("entry_point", ["package", "dev-shell"])
def test_nix_loads_locked_nexus_in_idat(entry_point, idac_env, copy_database, tiny_database):
    plugin_dir = os.environ.get("IDAC_NIX_PLUGIN_DIR")
    if not plugin_dir:
        pytest.skip("requires the Nix development shell")
    plugin = Path(plugin_dir, "plugins", "ida-nexus", "ida-plugin.json")
    assert json.loads(plugin.read_text())["plugin"]["version"] == version("ida-nexus")
    database = copy_database(tiny_database)
    env = dict(idac_env)
    env.pop("IDA_NEXUS_IDALIB_ONLY", None)
    python_env = Path(os.environ["IDAPYTHON_VENV_EXECUTABLE"]).parent.parent
    if entry_point == "package":
        executable = os.environ.get("IDAC_TEST_EXECUTABLE")
        if not executable:
            pytest.skip("requires the built Nix package")
        idac_cmd = [executable]
        if install_dir := env.pop("IDADIR", None):
            config = Path(env["IDAUSR"], "ida-config.json")
            config.write_text(json.dumps({"Paths": {"ida-install-dir": install_dir}}), encoding="utf-8")
        for name in ("HCLI_IDAUSR", "IDAPYTHON_VENV_EXECUTABLE", "IDAC_NIX_PLUGIN_DIR", "PYTHONPATH"):
            env.pop(name, None)
    else:
        idac_cmd = [sys.executable, "-m", "idac"]
        env["IDAUSR"] = os.pathsep.join((env["IDAUSR"], plugin_dir))

    with open_foreground_database(idac_cmd, env, database) as (_, session):
        record_id = session["record_id"]
        targets = run_cli_json(idac_cmd, env, "targets", "list")
        target = next(row for row in targets if row["record_id"] == record_id)
        assert target["backend"] == "idat"
        result = run_cli_json(
            idac_cmd,
            env,
            "py",
            "exec",
            "--stdin",
            "--instance",
            record_id,
            input_text=(
                "import ida_nexus\n"
                "import ida_diskio\n"
                "from importlib.metadata import version\n"
                'result = (version("ida-nexus"), ida_nexus.__file__, list(ida_diskio.get_ida_subdirs("plugins")), '
                "ida_diskio.get_user_idadir())\n"
            ),
        )["result"]
        assert result[0] == version("ida-nexus")
        assert Path(result[1]).is_relative_to(python_env)
        manifests = (Path(directory, "ida-nexus", "ida-plugin.json") for directory in result[2])
        assert next(manifest for manifest in manifests if manifest.is_file()) == plugin
        assert result[3] == idac_env["IDAUSR"]


def test_rejected_reader_preserves_another_clients_unsaved_edit(idac_cmd, idac_env, copy_database, tiny_database):
    database = copy_database(tiny_database)
    seed = """
import sys
from ida_nexus import DatabaseHandle, DatabaseOpenOptions
with DatabaseHandle.open(sys.argv[1], options=DatabaseOpenOptions(keepalive=300)) as handle:
    edit = "import ida_bytes; result = ida_bytes.set_cmt(0x100000460, 'pending edit', False)"
    assert handle.execute_python(edit)["result"]
    print(handle.instance.record_id)
"""
    editor = subprocess.run(
        [sys.executable, "-c", seed, str(database)], env=idac_env, capture_output=True, text=True, timeout=120
    )
    assert editor.returncode == 0, editor.stderr
    record_id = editor.stdout.strip()
    # Only this reader requires a newer runtime. The independent reader below uses the installed requirements.
    reject = """
import sys
from unittest.mock import patch
from idac.cli import main
with patch("idac.compatibility.MINIMUM_IDA_VERSION", (999, 0)):
    sys.exit(main(["database", "show", *sys.argv[1:]]))
"""
    for selector in (("--instance", record_id), ("-c", str(database))):
        reader = subprocess.run(
            [sys.executable, "-c", reject, *selector], env=idac_env, capture_output=True, text=True, timeout=60
        )
        assert reader.returncode == 1 and "unsupported remote IDA environment" in reader.stderr
        comment = run_cli_json(idac_cmd, idac_env, "comment", "show", "0x100000460", "--instance", record_id)
        assert comment["comment"] == "pending edit"
    shutdown_nexus_worker_without_save(database, idac_env)
    # The same rejection on a fresh path must retire the worker this reader actually launched.
    failed_open = subprocess.run(
        [sys.executable, "-c", reject, "-c", str(database)], env=idac_env, capture_output=True, text=True, timeout=60
    )
    assert failed_open.returncode == 1 and "unsupported remote IDA environment" in failed_open.stderr
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
    assert all(row["idb_path"] != str(database) for row in targets)
    reopened = run_nexus_json(idac_cmd, idac_env, database, "comment", "show", "0x100000460")
    assert reopened["comment"] != "pending edit"


def test_interrupt_during_remote_probe_releases_new_database(idac_env, copy_database, tiny_database):
    database = copy_database(tiny_database)
    # Keep the real compatibility response outstanding until this client receives SIGINT.
    script = r"""
import os
import signal
import sys
from pathlib import Path

from ida_nexus import find_database_owner, probe_database_state
from idac import nexus
from idac.cli import main

database = Path(sys.argv[1])
received = database.with_suffix(".interrupted")


def interrupt(signum, frame):
    received.touch()
    signal.default_int_handler(signum, frame)


signal.signal(signal.SIGINT, interrupt)
nexus.REMOTE_ENVIRONMENT_CODE += f'''
import os, signal, time
from pathlib import Path
os.kill({os.getpid()}, signal.SIGINT)
while not Path({str(received)!r}).exists():
    time.sleep(0.01)
'''
assert main(["database", "show", "-c", str(database), "--timeout", "10"]) == 130
assert received.is_file()
assert find_database_owner(database) is None
assert probe_database_state(database)["state"] == "packed"
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(database)], env=idac_env, capture_output=True, text=True, timeout=90
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_headless_autosave_survives_worker_shutdown_and_fresh_reopen(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    mutation = run_nexus_json(idac_cmd, idac_env, database, "misc", "rename", "add", "lifecycle_saved")

    assert mutation["changed"] is True
    retired = shutdown_nexus_worker_without_save(database, idac_env)

    readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "lifecycle_saved")
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "lifecycle_saved"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != retired["record_id"]


def test_headless_preview_is_absent_after_worker_shutdown_and_fresh_reopen(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    proc, preview = run_preview_json(
        idac_cmd,
        idac_env,
        database,
        tmp_path / "lifecycle-preview.json",
        "misc",
        "rename",
        "add",
        "lifecycle_preview",
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert preview["after"]["name"] == "lifecycle_preview"
    assert preview["undo"] == {"status": "ok", "mode": "rollback", "persisted": False}
    live_readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    assert live_readback["name"] == "add"
    retired = shutdown_nexus_worker_without_save(database, idac_env)

    readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "add"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != retired["record_id"]


@pytest.mark.parametrize("reply", ["exception", "persisted"])
def test_failed_headless_preview_discards_worker_after_checkpointing_prior_success(
    reply: str,
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    initial = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    address = initial["address"]
    remote_module = tmp_path / "failed_preview_remote.py"
    remote_module.write_text(
        """
def dispatch(db, op, params, preview):
    import ida_name

    address = int(params["address"], 0)
    if not ida_name.set_name(address, params["name"], ida_name.SN_FORCE):
        raise RuntimeError("test mutation failed")
    if preview:
        if params["reply"] == "persisted":
            return {"preview": True, "persisted": True, "preview_mode": "undo", "before": {}, "after": {}, "result": {}}
        raise RuntimeError("simulated preview rollback failure")
    return {"name": params["name"]}
""".lstrip(),
        encoding="utf-8",
    )
    committed_name = "lifecycle_before_failed_preview"
    discarded_name = "lifecycle_failed_preview"
    lifecycle_code = r"""
import json
import sys

from idac.nexus import NexusSession, NexusSessionError

database, remote_module, address, committed_name, discarded_name, reply = sys.argv[1:]
session = NexusSession(database, timeout=30.0, remote_module_path=remote_module)
session.execute_operation("name_set", {"address": address, "name": committed_name})
record_id = session.handle.instance.record_id
try:
    session.execute_operation(
        "comment_set",
        {"address": address, "name": discarded_name, "reply": reply},
        preview=True,
    )
except NexusSessionError as exc:
    error = str(exc)
else:
    raise AssertionError("the simulated failed preview unexpectedly succeeded")
finally:
    session.close()
print(json.dumps({"record_id": record_id, "error": error}))
"""
    lifecycle = subprocess.run(
        [
            sys.executable,
            "-c",
            lifecycle_code,
            str(database),
            str(remote_module),
            address,
            committed_name,
            discarded_name,
            reply,
        ],
        check=False,
        capture_output=True,
        text=True,
        env=idac_env,
        timeout=45,
    )
    assert lifecycle.returncode == 0, lifecycle.stderr or lifecycle.stdout
    retired = json.loads(lifecycle.stdout)
    expected_error = (
        "invalid mutation preview response" if reply == "persisted" else "simulated preview rollback failure"
    )
    assert expected_error in retired["error"]

    readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", committed_name)
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == committed_name
    assert readback["name"] != discarded_name
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != retired["record_id"]


def test_binary_created_database_autosave_survives_fresh_reopen(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    tmp_path: Path,
) -> None:
    build_dir = tmp_path / "build"
    build_env = dict(os.environ)
    build_env["FIXTURES_BUILD_DIR"] = str(build_dir)
    build = subprocess.run(
        ["bash", "fixtures/scripts/build_tiny.sh"],
        check=False,
        capture_output=True,
        text=True,
        env=build_env,
    )
    assert build.returncode == 0, build.stderr or build.stdout
    binary = build_dir / "tiny"
    assert binary.is_file()

    mutation = run_nexus_json(
        idac_cmd,
        idac_env,
        binary,
        "misc",
        "rename",
        "add",
        "binary_lifecycle_saved",
        "--timeout",
        "120",
    )
    assert mutation["changed"] is True
    database = Path(f"{binary}.i64")
    assert database.is_file()
    retired = shutdown_nexus_worker_without_save(binary, idac_env)

    readback = run_nexus_json(
        idac_cmd,
        idac_env,
        binary,
        "function",
        "metadata",
        "binary_lifecycle_saved",
        "--timeout",
        "120",
    )
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "binary_lifecycle_saved"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != retired["record_id"]


def test_timed_out_python_mutation_is_saved_and_lease_is_released(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    initial = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    address = initial["address"]
    code = (
        f"ida_name.set_name({int(address, 16)}, 'lifecycle_timeout_saved', ida_name.SN_FORCE)\nwhile True:\n    pass\n"
    )

    timed_out = subprocess.run(
        [
            *idac_cmd,
            "py",
            "exec",
            "--code",
            code,
            "-c",
            str(database),
            "--timeout",
            "1",
            "--format",
            "json",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=idac_env,
        timeout=20,
    )

    assert timed_out.returncode == 1
    assert "timed out" in timed_out.stderr.lower()
    retired = shutdown_nexus_worker_without_save(database, idac_env)

    readback = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "metadata",
        "lifecycle_timeout_saved",
    )
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "lifecycle_timeout_saved"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != retired["record_id"]


def test_unencodable_python_reply_cannot_checkpoint_the_edit(idac_cmd, idac_env, copy_database, tiny_database):
    database = copy_database(tiny_database)
    initial = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    code = (
        f"assert ida_name.set_name({int(initial['address'], 16)}, 'unconfirmed_edit', ida_name.SN_FORCE)\n"
        "result = float('nan')"
    )

    failed = run_nexus(idac_cmd, idac_env, database, "py", "exec", "--code", code, "--timeout", "10")
    assert failed.returncode == 1
    assert "Nexus results must be valid JSON" in failed.stderr
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list")
    surviving = [row for row in targets if row["idb_path"] == str(database) and row["state"] == "ready"]
    if surviving:
        # Reopen from disk even if idac incorrectly left the original worker running.
        shutdown_nexus_worker_without_save(database, idac_env)
    fresh = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", initial["address"])

    assert fresh["name"] == initial["name"]
    assert not surviving


def test_interrupted_python_discards_uncertain_worker_and_exits_cleanly(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    initial = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    address = initial["address"]
    started_marker = tmp_path / "interrupt-operation-started"
    code = (
        f"ida_name.set_name({int(address, 16)}, 'discarded_interrupt', ida_name.SN_FORCE)\n"
        f"with open({str(started_marker)!r}, 'w') as marker:\n    marker.write('started')\n"
        "while True:\n    pass\n"
    )
    process = subprocess.Popen(
        [
            *idac_cmd,
            "py",
            "exec",
            "--code",
            code,
            "-c",
            str(database),
            "--timeout",
            "10",
            "--format",
            "json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=idac_env,
    )
    interrupted_record: dict[str, object] | None = None
    release_watcher: subprocess.Popen[str] | None = None
    watcher_stdout = ""
    watcher_stderr = ""
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and process.poll() is None and not started_marker.is_file():
            time.sleep(0.1)

        assert started_marker.is_file(), "the interrupted operation never reached its mutation marker"
        assert started_marker.read_text(encoding="utf-8") == "started"
        targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "2")
        matches = [
            row
            for row in targets
            if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
        ]
        if matches:
            interrupted_record = matches[0]
        assert interrupted_record is not None, "the Nexus worker never became discoverable"

        watcher_marker = tmp_path / "interrupt-release-watcher-started"
        watcher_code = r"""
import json
import sys
from pathlib import Path

from ida_nexus import find_database_owner, wait_database_released

instance = find_database_owner(sys.argv[1], timeout=5.0)
if instance is None:
    raise RuntimeError("the interrupted worker has no database owner")
Path(sys.argv[2]).write_text(instance.record_id, encoding="utf-8")
released = wait_database_released(instance, timeout=30.0)
print(json.dumps({"record_id": instance.record_id, "released": released}))
"""
        release_watcher = subprocess.Popen(
            [sys.executable, "-c", watcher_code, str(database), str(watcher_marker)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=idac_env,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and release_watcher.poll() is None and not watcher_marker.is_file():
            time.sleep(0.05)
        assert watcher_marker.is_file(), "the worker-release watcher never recorded the interrupted worker"
        assert watcher_marker.read_text(encoding="utf-8") == interrupted_record["record_id"]

        os.kill(process.pid, signal.SIGINT)
        stdout, stderr = process.communicate(timeout=20)
        watcher_stdout, watcher_stderr = release_watcher.communicate(timeout=35)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)
        if release_watcher is not None and release_watcher.poll() is None:
            release_watcher.kill()
            release_watcher.communicate(timeout=5)

    assert process.returncode == 130
    assert stdout == ""
    assert "interrupted" in stderr.lower()
    assert "Traceback" not in stderr
    assert release_watcher is not None and release_watcher.returncode == 0, watcher_stderr
    release_result = json.loads(watcher_stdout)
    assert release_result == {"record_id": interrupted_record["record_id"], "released": True}

    readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "add"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != interrupted_record["record_id"]


def test_crashed_headless_worker_fails_once_and_fresh_command_recovers(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    process = subprocess.Popen(
        [
            *idac_cmd,
            "py",
            "exec",
            "--code",
            "while True:\n    pass\n",
            "-c",
            str(database),
            "--timeout",
            "30",
            "--format",
            "json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=idac_env,
    )
    crashed_record: dict[str, object] | None = None
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and process.poll() is None:
            targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "2")
            matches = [
                row
                for row in targets
                if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
            ]
            if matches:
                crashed_record = matches[0]
                break
            time.sleep(0.1)

        assert crashed_record is not None, "the Nexus worker never became discoverable"
        pid = crashed_record["pid"]
        assert isinstance(pid, int) and pid > 0
        os.kill(pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=15)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)

    assert process.returncode not in {None, 0}
    assert stderr.strip() or stdout.strip()

    readback = run_nexus_json(idac_cmd, idac_env, database, "function", "metadata", "add")
    targets = run_cli_json(idac_cmd, idac_env, "targets", "list", "--timeout", "10")
    reopened = [
        row
        for row in targets
        if isinstance(row, dict) and row.get("backend") == "idalib" and row.get("idb_path") == str(database)
    ]

    assert readback["name"] == "add"
    assert len(reopened) == 1
    assert reopened[0]["record_id"] != crashed_record["record_id"]


@pytest.mark.parametrize(
    "outcome",
    [
        "still-running",
        "discard-deadline",
        "attach-outage",
        "checkpoint-interrupted",
        "lease-lost",
        "accepted-crash",
        "accepted-reply-lost",
        "reopened",
        "reopened-reply-lost",
        pytest.param("crash", marks=pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="requires SIGKILL")),
    ],
)
def test_discard_outcomes_match_database_on_reopen(
    idac_cmd, idac_env, copy_database, tiny_database: Path, outcome: str
) -> None:
    database = copy_database(tiny_database)
    address = "0x100000460"
    before = run_nexus_json(idac_cmd, idac_env, database, "comment", "show", address)
    # The client and fresh reader share only the
    # isolated Nexus runtime and the database under test.
    client = """
import os
import signal
import sys
import time
from asyncio import CancelledError
from dataclasses import replace
from unittest.mock import patch
import ida_nexus
from idac import nexus


path, address, outcome = sys.argv[1:]
replacement = None
def wait(instance, *, timeout):
    global replacement
    if outcome == "crash" and ida_nexus.probe_database_state(path)["state"] == "in_use":
        assert instance.managed and instance.idb_path == path
        os.kill(instance.pid, signal.SIGKILL)
    released = ida_nexus.wait_database_released(instance, timeout=timeout)
    if released and outcome.startswith("reopened") and replacement is None:
        replacement = ida_nexus.DatabaseHandle.open(path)
        assert replacement.instance.record_id != instance.record_id
        assert ida_nexus.probe_database_state(path)["state"] == "in_use"
    return released

nexus.KEEPALIVE_SECONDS = 10 if outcome == "discard-deadline" else 0.3
session = nexus.NexusSession(path, api=replace(nexus.load_nexus_api(), wait_database_released=wait))
handle = session.handle
marker = "discard must not checkpoint this comment"
edit = (
    f"import ida_bytes; result = ida_bytes.set_cmt({address}, {marker!r}, False) "
    f"and ida_bytes.get_cmt({address}, False)"
)
assert handle.execute_python(edit)["result"] == marker
try:
    session.execute_operation("name_set", {"target": "absent_for_test", "name": "renamed"}, preview=True)
except nexus.NexusSessionError:
    pass
else:
    raise AssertionError("expected preview to fail")

real_shutdown = ida_nexus.DatabaseHandle.shutdown_database
real_attach = ida_nexus.DatabaseHandle.attach
first_attach = time.monotonic()
def attach(instance, **kwargs):
    if outcome == "attach-outage" and time.monotonic() - first_attach <= 2 * nexus.KEEPALIVE_SECONDS:
        raise ida_nexus.NexusConnectionError("cannot acquire discard lease") from BrokenPipeError()
    return real_attach(instance, **kwargs)

first_attempt = None
interrupt = CancelledError("checkpoint inspection interrupted")
real_stat = os.stat
interrupted = False
def inspect(database, *args, **kwargs):
    global interrupted
    watching = outcome == "checkpoint-interrupted" and not interrupted
    if watching and isinstance(database, (str, os.PathLike)) and os.fspath(database) == path:
        interrupted = True
        raise interrupt
    return real_stat(database, *args, **kwargs)

def deliver(self, *, save):
    global first_attempt
    if first_attempt is None:
        first_attempt = time.monotonic()
    assert save is False
    assert ida_nexus.probe_database_state(path)["state"] == "in_use"
    if outcome in {"attach-outage", "reopened", "checkpoint-interrupted"}:
        return real_shutdown(self, save=False)
    if outcome == "discard-deadline":
        raise ida_nexus.RemoteError("instance_busy", "worker is still busy", 409)
    if outcome == "still-running" and time.monotonic() - first_attempt > 2 * nexus.KEEPALIVE_SECONDS:
        assert self.connected
        return real_shutdown(self, save=False)
    if outcome == "lease-lost":
        # No shutdown request arrives. Loss of the last lease lets Nexus save at idle expiry.
        self.close()
    if outcome.startswith("accepted") or outcome == "reopened-reply-lost":
        if outcome == "accepted-crash":
            # Crash during native teardown, after Nexus has accepted the request.
            from pathlib import Path
            assert Path(self.instance.idb_path).resolve() == Path(path).resolve()
            self.execute_python("import idapro, os; idapro.close_database = lambda *a, **kw: os._exit(42)")
        reply = real_shutdown(self, save=save)
        assert reply == {"shutting_down": True, "save": False}
        if outcome == "accepted-crash":
            return reply
    raise ida_nexus.NexusConnectionError("shutdown request or reply lost") from BrokenPipeError()

with (
    patch.object(ida_nexus.DatabaseHandle, "attach", staticmethod(attach)),
    patch.object(ida_nexus.DatabaseHandle, "shutdown_database", deliver),
    patch.object(os, "stat", inspect),
    patch.object(nexus, "DISCARD_TIMEOUT_SECONDS", 0.1 if outcome == "discard-deadline" else 10),
):
    try:
        session.close()
    except CancelledError as exc:
        assert outcome == "checkpoint-interrupted" and exc is interrupt
    except nexus.NexusSessionError as exc:
        if outcome in {"crash", "accepted-crash"}:
            assert exc.kind == "database_crashed_error", exc
        elif outcome == "lease-lost":
            assert "packed checkpoint changed" in str(exc)
        elif outcome == "reopened-reply-lost":
            assert "database state is in_use" in str(exc)
        elif outcome == "discard-deadline":
            assert exc.kind == "discard_timeout" and exc.details["record_id"] == handle.instance.record_id
        else:
            raise
    else:
        assert outcome in {"accepted-reply-lost", "still-running", "attach-outage", "reopened"}, outcome

if outcome == "discard-deadline":
    # Recover the exact worker promptly without waiting for Nexus to save on idle expiry.
    with real_attach(handle.instance, keepalive=10) as recovery:
        shutdown = real_shutdown(recovery, save=False)
        assert shutdown == {"shutting_down": True, "save": False}
    assert ida_nexus.wait_database_released(handle.instance, timeout=5)
if replacement is not None:
    from tests.helpers import shutdown_fixture_worker
    comment = replacement.execute_python(f"import ida_bytes; result = ida_bytes.get_cmt({address}, False)")
    assert comment["result"] != marker
    shutdown_fixture_worker(replacement, save=False, timeout=15)
if outcome in {"crash", "accepted-crash"}:
    assert ida_nexus.probe_database_state(path)["state"] == "crashed"
else:
    assert ida_nexus.probe_database_state(path)["state"] == "packed"
    assert ida_nexus.find_database_owner(path, timeout=5) is None
"""
    proc = subprocess.run(
        [sys.executable, "-c", client, str(database), address, outcome],
        cwd=Path(__file__).resolve().parents[1],
        env={**idac_env, "IDA_NEXUS_IDALIB_ONLY": "1"},
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    readback = run_nexus_json(idac_cmd, idac_env, database, "comment", "show", address)
    if outcome == "lease-lost":
        assert "discard must not checkpoint this comment" in readback.values()
    else:
        assert readback == before


def test_standalone_launch_from_a_host_environment_opens_its_own_database(
    idac_cmd, idac_env, copy_database, tiny_database
):
    database = copy_database(tiny_database)
    env = {**idac_env, "IDAC_HOST_ID": "a" * 32, "IDAC_LAUNCH_ID": "parent"}
    result = run_nexus_json(idac_cmd, env, database, "database", "show")
    assert result["database_path"] == str(database)
