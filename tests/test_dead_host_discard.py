from __future__ import annotations

import json
import os
import sys
from asyncio import CancelledError
from pathlib import Path
from types import SimpleNamespace

import ida_nexus
import pytest

import idac.host as host
import idac.nexus as nexus
from idac.host import HostLock, _write_state, host_status, stop_host
from idac.nexus import NexusSessionError

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


@pytest.fixture
def orphaned_worker(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    (directory / "lifetime.lock").touch()
    instance = SimpleNamespace(
        record_id="owned-worker",
        pid=123,
        backend="idalib",
        managed=True,
        started_at=1.0,
        idb_path=str(tmp_path / "tiny.i64"),
    )
    worker = SimpleNamespace(
        directory=directory,
        instance=instance,
        host_id=directory.name,
        attached=False,
        retired=False,
        released=False,
        keepalive=None,
        database_released=True,
    )
    state = {
        "host_id": directory.name,
        "database": instance.idb_path,
        "status": "recovery_required",
        "idle_timeout": 300,
        "idle_deadline": 42,
        "packed_before_close": False,
        "record_id": instance.record_id,
        "pid": instance.pid,
        "started_at": instance.started_at,
        "idb_path": instance.idb_path,
    }
    _write_state(directory, state)
    discovered = SimpleNamespace(instance=instance, state=ida_nexus.InstanceState.READY)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [discovered])

    def assert_recovery_locked() -> None:
        for name in ("command.lock", "lifetime.lock"):
            lock = HostLock(directory / name)
            acquired = lock.acquire()
            lock.release()
            assert not acquired, f"{name} released before worker retirement completed"

    class Handle:
        def execute_python(self, *args, **kwargs):
            return {"result": worker.host_id}

        def shutdown_database(self, *, save):
            assert_recovery_locked()
            assert save is False
            worker.retired = True

        def close(self):
            worker.released = True

    def attach(selected, *, keepalive):
        assert selected is instance
        worker.attached = True
        worker.keepalive = keepalive
        handle = Handle()
        handle.instance = instance
        return handle

    def wait_database_released(selected, *, timeout):
        assert selected is instance
        assert_recovery_locked()
        return worker.database_released

    monkeypatch.setattr(ida_nexus, "DatabaseHandle", SimpleNamespace(attach=attach))
    monkeypatch.setattr(ida_nexus, "wait_database_released", wait_database_released)
    return worker, state, discovered


@pytest.mark.parametrize(
    "status,backend", [("ready", "idalib"), ("busy", "idalib"), ("recovery_required", "idat"), ("failed", "idalib")]
)
def test_dead_host_discard_retires_worker_and_records_completion(orphaned_worker, status: str, backend: str) -> None:
    worker, state, _ = orphaned_worker
    state["status"] = status
    worker.instance.backend = backend
    _write_state(worker.directory, state)
    result = stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert result["status"] == "stopped" and result["saved"] is False
    assert worker.retired and worker.released
    assert host_status(worker.directory.name) == result


def test_dead_host_requires_explicit_discard(orphaned_worker) -> None:
    worker, _, _ = orphaned_worker
    with pytest.raises(NexusSessionError, match="use --discard"):
        stop_host(worker.directory.name, timeout=0.1)
    assert not worker.attached and not worker.retired


@pytest.mark.parametrize("previously_packed", [False, True])
def test_orphan_discard_survives_interrupted_checkpoint_inspection(orphaned_worker, monkeypatch, previously_packed):
    worker, state, _ = orphaned_worker
    path = Path(worker.instance.idb_path)
    path.write_bytes(b"confirmed edit")
    state["packed_before_close"] = previously_packed
    _write_state(worker.directory, state)
    interruption = CancelledError("file inspection cancelled")
    stat = os.stat

    def inspect(target, *args, **kwargs):
        if target in (path, str(path)) and worker.attached and not worker.retired:
            raise interruption
        return stat(target, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", inspect)
        with pytest.raises(CancelledError) as caught:
            stop_host(worker.directory.name, discard=True, timeout=1)
    assert caught.value is interruption
    assert worker.retired and worker.released, "interrupted inspection abandoned an owned worker"
    stopped = stop_host(worker.directory.name, discard=True, timeout=1)
    assert stopped["status"] == "stopped" and stopped["shutdown_outcome"] == "discarded"
    assert path.read_bytes() == b"confirmed edit"


@pytest.mark.parametrize("evidence", ["new database", "previously packed", "unavailable"])
def test_interrupted_inspection_of_missing_database(orphaned_worker, monkeypatch, evidence):
    worker, state, _ = orphaned_worker
    path = Path(worker.instance.idb_path)
    assert not path.exists()
    state["packed_before_close"] = evidence == "previously packed"
    _write_state(worker.directory, state)
    stat = os.stat
    cancelled = CancelledError("file inspection cancelled")
    interrupted = False

    def inspect(target, *args, **kwargs):
        nonlocal interrupted
        if (
            target in (path, str(path))
            and worker.attached
            and not worker.retired
            and (not interrupted or evidence == "unavailable")
        ):
            interrupted = True
            raise cancelled
        return stat(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", inspect)
    with pytest.raises(CancelledError) as caught:
        stop_host(worker.directory.name, discard=True, timeout=1)
    assert caught.value is cancelled and worker.retired
    if evidence == "new database":
        assert stop_host(worker.directory.name, discard=True, timeout=1)["status"] == "stopped"
    else:
        with pytest.raises(NexusSessionError, match="database state is missing"):
            stop_host(worker.directory.name, discard=True, timeout=1)
        assert host_status(worker.directory.name)["status"] != "stopped"


def test_orphan_recovery_keeps_discard_and_lease_errors(orphaned_worker, monkeypatch):
    worker, _, _ = orphaned_worker
    attach = ida_nexus.DatabaseHandle.attach

    def fail_shutdown(*, save):
        raise ida_nexus.NexusConnectionError("worker rejected discard")

    def fail_release():
        raise ida_nexus.NexusConnectionError("lease release refused")

    def attach_failing_worker(*args, **kwargs):
        handle = attach(*args, **kwargs)
        handle.shutdown_database = fail_shutdown
        handle.close = fail_release
        return handle

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", attach_failing_worker)
    with pytest.raises(NexusSessionError, match="worker rejected discard") as failure:
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert any("lease release refused" in note for note in failure.value.__notes__)
    assert host_status(worker.directory.name)["status"] != "stopped"


def test_dead_host_keeps_an_already_accepted_discard(orphaned_worker) -> None:
    worker, state, _ = orphaned_worker
    state.update(status="stopping", discard=True)
    _write_state(worker.directory, state)
    with pytest.raises(NexusSessionError) as rejected:
        stop_host(worker.directory.name, timeout=0.1)
    assert rejected.value.kind == "host_not_saved"
    assert worker.retired and worker.released
    result = host_status(worker.directory.name)
    assert result["status"] == "stopped" and result["shutdown_outcome"] == "discarded"


def test_orphan_discard_preserves_shutdown_failure_for_save_request(orphaned_worker) -> None:
    worker, state, _ = orphaned_worker
    state.update(status="stopping", discard=True, shutdown_error="checkpoint failed")
    _write_state(worker.directory, state)

    with pytest.raises(NexusSessionError, match="host shutdown failed: checkpoint failed"):
        stop_host(worker.directory.name, timeout=0.1)

    assert worker.retired and worker.released
    result = stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert result["status"] == "stopped" and result["saved"] is False


@pytest.mark.parametrize(
    ("field", "value"),
    [("record_id", "replacement"), ("pid", 456), ("backend", "gui"), ("managed", False), ("started_at", 2.0)],
)
def test_dead_host_never_adopts_a_different_worker(orphaned_worker, field: str, value: object) -> None:
    worker, _, _ = orphaned_worker
    setattr(worker.instance, field, value)
    with pytest.raises(NexusSessionError):
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert not worker.attached and not worker.retired


def test_dead_host_requires_exact_ready_record(orphaned_worker) -> None:
    worker, _, discovered = orphaned_worker
    discovered.state = ida_nexus.InstanceState.BLOCKED
    with pytest.raises(NexusSessionError, match="no longer READY"):
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert not worker.attached and not worker.retired


def test_dead_host_rejects_another_launch_identity_without_zero_keepalive(orphaned_worker) -> None:
    worker, _, _ = orphaned_worker
    worker.host_id = "b" * 32
    with pytest.raises(NexusSessionError, match="belongs to another host"):
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert worker.released and not worker.retired
    assert worker.keepalive > 0


def test_dead_host_discard_waits_for_command_lock(orphaned_worker) -> None:
    worker, _, _ = orphaned_worker
    command = HostLock(worker.directory / "command.lock")
    assert command.acquire()
    try:
        with pytest.raises(NexusSessionError, match="active idac command"):
            stop_host(worker.directory.name, discard=True, timeout=0.01)
        assert not worker.attached
    finally:
        command.release()


@pytest.mark.parametrize("remaining_owner", ["original", "none"])
def test_acknowledged_discard_retry_waits_for_original_record(
    orphaned_worker, monkeypatch, remaining_owner: str
) -> None:
    worker, _, discovered = orphaned_worker
    worker.database_released = False
    with pytest.raises(NexusSessionError, match="did not release"):
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert worker.retired and worker.released
    pending = host_status(worker.directory.name)
    assert pending["status"] != "stopped" and pending["shutdown_outcome"] == "discarded"
    worker.attached = False
    discovered.state = ida_nexus.InstanceState.BLOCKED
    if remaining_owner != "original":
        monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    else:
        with pytest.raises(NexusSessionError, match="did not release"):
            stop_host(worker.directory.name, timeout=0.1)
        assert host_status(worker.directory.name)["status"] != "stopped"
    worker.database_released = True
    result = stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert result["status"] == "stopped" and result["saved"] is False
    assert worker.attached is False


@pytest.mark.parametrize("acknowledged", [False, True])
def test_orphan_discard_retry_requires_previous_checkpoint(orphaned_worker, monkeypatch, acknowledged):
    worker, _, _ = orphaned_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"packed checkpoint")
    if acknowledged:
        worker.database_released = False
        with pytest.raises(NexusSessionError, match="did not release"):
            stop_host(worker.directory.name, discard=True, timeout=0.1)
        monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    else:
        attach = ida_nexus.DatabaseHandle.attach

        def rejected(*args, **kwargs):
            handle = attach(*args, **kwargs)

            def shutdown(*, save):
                raise ida_nexus.RemoteError("shutdown_failed", "rejected shutdown", 409)

            handle.shutdown_database = shutdown
            return handle

        with monkeypatch.context() as first_attempt:
            first_attempt.setattr(ida_nexus.DatabaseHandle, "attach", rejected)
            with pytest.raises(NexusSessionError, match="rejected shutdown"):
                stop_host(worker.directory.name, discard=True, timeout=0.1)

    database.unlink()
    with pytest.raises(NexusSessionError, match="database state is missing"):
        stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert host_status(worker.directory.name)["status"] != "stopped"


@pytest.mark.parametrize("refuse_again", [False, True])
def test_checkpoint_created_while_discard_is_refused_remains_required(orphaned_worker, monkeypatch, refuse_again):
    worker, _, _ = orphaned_worker
    database = Path(worker.instance.idb_path)
    assert not database.exists()
    attach = ida_nexus.DatabaseHandle.attach
    attempts = 0

    def attach_worker(*args, **kwargs):
        handle = attach(*args, **kwargs)
        retire = handle.shutdown_database

        def shutdown(*, save):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                database.write_bytes(b"another client's checkpoint")
                raise ida_nexus.RemoteError("instance_shared", "another client is saving", 409)
            database.unlink(missing_ok=True)
            if attempts == 2 and refuse_again:
                raise ida_nexus.RemoteError("shutdown_failed", "shutdown refused", 409)
            return retire(save=save)

        handle.shutdown_database = shutdown
        return handle

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", attach_worker)
    if refuse_again:
        with pytest.raises(NexusSessionError, match="shutdown refused"):
            stop_host(worker.directory.name, discard=True, timeout=1)
        assert not worker.retired
    with pytest.raises(NexusSessionError, match="database state is missing"):
        stop_host(worker.directory.name, discard=True, timeout=1)
    assert worker.retired and host_status(worker.directory.name)["status"] != "stopped"
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    with pytest.raises(NexusSessionError, match="database state is missing"):
        stop_host(worker.directory.name, discard=True, timeout=1)
    database.touch()
    assert stop_host(worker.directory.name, discard=True, timeout=1)["status"] == "stopped"


@pytest.mark.parametrize("checkpoint_at", ["entry", "refusal"])
@pytest.mark.parametrize(
    "write_fault,error_type",
    [
        pytest.param(None, None, id="clean"),
        pytest.param("before", OSError, id="before"),
        pytest.param("after", OSError, id="after"),
        pytest.param("before", CancelledError, id="cancel-before"),
        pytest.param("after", CancelledError, id="cancel-after"),
    ],
)
@pytest.mark.parametrize("file_survives", [False, True])
def test_lifecycle_schedules_checkpoint_publication(
    orphaned_worker, monkeypatch, checkpoint_at, write_fault, error_type, file_survives
):
    """Cut the first durable checkpoint observation, then finish close as a fresh caller."""
    worker, _, _ = orphaned_worker
    database = Path(worker.instance.idb_path)
    if checkpoint_at == "entry":
        database.write_bytes(b"saved by another client")
    replace = os.replace
    attach = ida_nexus.DatabaseHandle.attach
    attempted_publication = False
    requests = 0

    def publish(src, dst):
        nonlocal attempted_publication
        if (
            not attempted_publication
            and Path(dst) == worker.directory / "state.json"
            and json.loads(Path(src).read_text()).get("packed_before_close")
        ):
            attempted_publication = True
            if write_fault == "before":
                raise error_type("publication interrupted")
            replace(src, dst)
            if write_fault == "after":
                raise error_type("publication interrupted")
            return
        replace(src, dst)

    def attach_first_caller(*args, **kwargs):
        handle = attach(*args, **kwargs)

        def refuse(*, save):
            nonlocal requests
            requests += 1
            if checkpoint_at == "refusal" and requests == 1:
                database.write_bytes(b"saved by another client")
                raise ida_nexus.RemoteError("instance_shared", "another client is saving", 409)
            raise ida_nexus.RemoteError("shutdown_failed", "worker still running", 409)

        handle.shutdown_database = refuse
        return handle

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", publish)
        patch.setattr(ida_nexus.DatabaseHandle, "attach", attach_first_caller)
        with pytest.raises(error_type or NexusSessionError) as failed:
            stop_host(worker.directory.name, discard=True, timeout=1)
    assert ("publication interrupted" if write_fault else "worker still running") in str(failed.value)
    assert attempted_publication and not worker.retired and worker.released
    if not file_survives:
        database.unlink()
    try:
        stop_host(worker.directory.name, discard=True, timeout=1)
    except NexusSessionError as exc:
        assert "database state is missing" in str(exc)
        accepted = False
    else:
        accepted = True
    assert accepted == file_survives, "fresh close lost the checkpoint requirement across a failed publication"
    assert (host_status(worker.directory.name)["status"] == "stopped") == accepted
    assert worker.retired
    if not file_survives:
        monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
        database.write_bytes(b"saved by another client")
        assert stop_host(worker.directory.name, discard=True, timeout=1)["shutdown_outcome"] == "discarded"


@pytest.mark.parametrize("owner", ["unidentified", "original", "replacement_without_checkpoint"])
def test_acknowledged_discard_rejects_insufficient_evidence_at_a_locked_path(orphaned_worker, monkeypatch, owner):
    import fcntl

    worker, state, _ = orphaned_worker
    database = Path(worker.instance.idb_path)
    state.update(status="stopping", discard=True, shutdown_outcome="discarded", packed_before_close=True)
    _write_state(worker.directory, state)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    if owner == "replacement_without_checkpoint":
        current = SimpleNamespace(record_id="replacement")
        expected = "packed database is missing"
    else:
        database.touch()
        current = worker.instance if owner == "original" else None
        expected = "database state is in_use"
    monkeypatch.setattr(ida_nexus, "find_database_owner", lambda *args, **kwargs: current)
    with database.with_suffix(".id0").open("wb") as component:
        fcntl.flock(component, fcntl.LOCK_EX)
        with pytest.raises(NexusSessionError, match=expected):
            stop_host(worker.directory.name, discard=True, timeout=0.1)
    assert host_status(worker.directory.name)["status"] != "stopped"


@pytest.mark.parametrize("publication", ["immediate", "delayed", "unidentified"])
@pytest.mark.parametrize("initial_packed", [False, True])
@pytest.mark.parametrize("final_packed", [False, True])
@pytest.mark.parametrize("final_lock", ["held", "closed", "abandoned"])
@pytest.mark.parametrize("require_packed", [False, True])
def test_lifecycle_schedules_successor_discovery(
    orphaned_worker, monkeypatch, initial_packed, final_packed, final_lock, require_packed, publication
):
    import fcntl

    worker, state, _ = orphaned_worker
    database = Path(worker.instance.idb_path)
    if initial_packed:
        database.touch()
    state.update(status="stopping", discard=True, shutdown_outcome="discarded", packed_before_close=require_packed)
    _write_state(worker.directory, state)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    successor = SimpleNamespace(record_id="successor")
    sidecar = database.with_suffix(".id0")
    now = 0.0
    lookups = 0

    def advance(seconds):
        nonlocal now
        now += seconds

    monkeypatch.setattr(nexus, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    with sidecar.open("wb") as component:
        fcntl.flock(component, fcntl.LOCK_EX)

        def find_successor(*args, **kwargs):
            nonlocal lookups
            lookups += 1
            if lookups == 1 and publication == "delayed":
                return None
            if final_packed:
                database.touch()
            else:
                database.unlink(missing_ok=True)
            if final_lock != "held":
                fcntl.flock(component, fcntl.LOCK_UN)
                if final_lock == "closed":
                    sidecar.unlink(missing_ok=True)
            return None if publication == "unidentified" else successor

        monkeypatch.setattr(ida_nexus, "find_database_owner", find_successor)
        try:
            stop_host(worker.directory.name, discard=True, timeout=1)
        except NexusSessionError:
            accepted = False
        else:
            accepted = True
        clean_or_identified = final_lock == "closed" or (final_lock == "held" and publication != "unidentified")
        assert accepted == (clean_or_identified and (final_packed or not require_packed)), (
            "close used stale handoff evidence"
        )
        assert (host_status(worker.directory.name)["status"] == "stopped") == accepted
        assert lookups and not worker.attached

    # A fresh close after the successor completes should observe the recorded outcome.
    sidecar.unlink(missing_ok=True)
    database.touch()
    assert stop_host(worker.directory.name, discard=True, timeout=1)["shutdown_outcome"] == "discarded"
    assert not worker.attached


@pytest.mark.parametrize("caller", ["waiting", "arriving during cleanup"])
@pytest.mark.parametrize("owner_exit", ["before poll", "after poll", "still running"])
@pytest.mark.parametrize("evidence", ["saved checkpoint", "acknowledged discard", "unconfirmed save", "save failure"])
def test_lifecycle_schedules_close_during_owner_failure(orphaned_worker, monkeypatch, caller, owner_exit, evidence):
    worker, state, _ = orphaned_worker
    state["status"] = "ready"
    _write_state(worker.directory, state)
    owner = HostLock(worker.directory / "lifetime.lock")
    now = 0.0
    failed = False
    discard = evidence == "acknowledged discard"

    def owner_fails():
        nonlocal failed
        failed = True
        state.update(status="failed", error="owner interrupted", discard=discard)
        if evidence == "saved checkpoint":
            Path(worker.instance.idb_path).write_bytes(b"confirmed owner edit")
            state.update(saved=True, packed_before_close=True)
        elif evidence in {"acknowledged discard", "save failure"}:
            state["shutdown_outcome"] = "discarded"
            monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
            if evidence == "save failure":
                state["shutdown_error"] = "save refused"
        _write_state(worker.directory, state)
        if owner_exit == "before poll":
            owner.release()

    def advance(seconds):
        nonlocal now
        now += seconds
        if not failed:
            owner_fails()
        elif owner_exit == "after poll":
            owner.release()

    assert owner.acquire()
    try:
        monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
        if caller != "waiting":
            owner_fails()
        if owner_exit == "still running" or evidence in {"unconfirmed save", "save failure"}:
            with pytest.raises(NexusSessionError) as caught:
                stop_host(worker.directory.name, discard=discard, timeout=1)
            if owner_exit == "still running":
                assert caught.value.kind == "host_stop_timeout" and now == 1
            elif evidence == "save failure":
                assert "save refused" in str(caught.value)
                assert host_status(worker.directory.name)["status"] == "stopped"
            else:
                assert caught.value.kind == "host_uncertain"
            assert not worker.attached
        else:
            result = stop_host(worker.directory.name, discard=discard, timeout=1)
            assert result["status"] == "stopped" and result["saved"] == (evidence == "saved checkpoint")
            assert worker.retired == worker.attached == (evidence == "saved checkpoint")
            if evidence == "saved checkpoint":
                assert Path(worker.instance.idb_path).read_bytes() == b"confirmed owner edit"
    finally:
        owner.release()


@pytest.mark.parametrize("slow_phase", [None, "discovery", "identity", "shutdown", "release", "busy"])
@pytest.mark.parametrize("owner_exits_during_close", [False, True])
def test_lifecycle_schedules_recovery_budget(
    orphaned_worker, monkeypatch, request, slow_phase, owner_exits_during_close
):
    worker, _, _ = orphaned_worker
    now = 0.0
    calls = []
    owner = HostLock(worker.directory / "lifetime.lock")
    if owner_exits_during_close:
        assert owner.acquire()
        request.addfinalizer(owner.release)

    def spend(phase, timeout=None):
        nonlocal now
        calls.append(phase)
        assert now < 1.0, f"{phase} started after the close deadline"
        if timeout is not None:
            assert 0 < timeout <= 1.0 - now + 1e-9, f"{phase} received a fresh budget"
        now += 1.0 if slow_phase == phase else 0.125

    def advance(seconds):
        nonlocal now
        now += seconds
        owner.release()

    clock = SimpleNamespace(monotonic=lambda: now, sleep=advance)
    monkeypatch.setattr(host, "time", clock)
    monkeypatch.setattr(nexus, "time", clock)
    discover = ida_nexus.discover_databases
    attach = ida_nexus.DatabaseHandle.attach

    def discover_worker(*, timeout):
        spend("discovery", timeout)
        return discover(timeout=timeout)

    def attach_worker(*args, **kwargs):
        spend("attach")
        handle = attach(*args, **kwargs)
        identity, shutdown = handle.execute_python, handle.shutdown_database

        def identify(*args, timeout, **kwargs):
            spend("identity", timeout)
            return identity(*args, **kwargs)

        def request_shutdown(**kwargs):
            nonlocal now
            spend("shutdown")
            if slow_phase == "busy":
                now = 0.99
                raise ida_nexus.RemoteError("instance_busy", "worker is busy", 409)
            return shutdown(**kwargs)

        handle.execute_python, handle.shutdown_database = identify, request_shutdown
        return handle

    def released(instance, *, timeout):
        spend("release", timeout)
        return True

    verify = host.verify_retired_database

    def verify_files(*args, timeout, **kwargs):
        spend("file verification", timeout)
        return verify(*args, timeout=timeout, **kwargs)

    monkeypatch.setattr(ida_nexus, "discover_databases", discover_worker)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", attach_worker)
    monkeypatch.setattr(ida_nexus, "wait_database_released", released)
    monkeypatch.setattr(host, "verify_retired_database", verify_files)
    if slow_phase is None:
        assert stop_host(worker.directory.name, discard=True, timeout=1)["status"] == "stopped"
    else:
        with pytest.raises(NexusSessionError):
            stop_host(worker.directory.name, discard=True, timeout=1)
        assert ("shutdown" if slow_phase == "busy" else slow_phase) in calls
        assert worker.released == worker.attached
        status = host_status(worker.directory.name)["status"]
        assert (status == "stopped") is (slow_phase == "file verification")
        if worker.retired:
            assert host_status(worker.directory.name)["shutdown_outcome"] == "discarded"
