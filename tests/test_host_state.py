from __future__ import annotations

import json
import os
import sys
from asyncio import CancelledError
from contextlib import ExitStack, suppress
from pathlib import Path
from types import SimpleNamespace

import pytest

import idac.host as host
from idac.host import HostedCommand, HostLock, _write_state, host_status, stop_host
from idac.nexus import NexusSessionError

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


@pytest.fixture
def host_state(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    owner = HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    try:
        yield directory
    finally:
        owner.release()


@pytest.mark.parametrize("discard", [False, True])
def test_shutdown_retry_cannot_change_pending_discard_decision(host_state: Path, discard: bool) -> None:
    _write_state(
        host_state,
        {
            "idle_timeout": 300,
            "host_id": host_state.name,
            "database": "sample.i64",
            "status": "stopping",
            "discard": True,
        },
    )
    # Simulate an owner that has not yet processed its accepted stop request.
    # Retrying with default save semantics must still leave discard pending.
    with pytest.raises(NexusSessionError, match="shutdown still pending"):
        stop_host(host_state.name, discard=discard, timeout=0.01)
    assert host_status(host_state.name)["discard"] is True


@pytest.mark.parametrize(
    "record",
    [
        pytest.param(b'{"status":', id="truncated-json"),
        {"status": "unknown"},
        {"status": "dead"},
        {"status": "ready"},
        {"status": "stopping"},
        {"status": "stopping", "discard": 0},
        {"status": "stopped", "saved": True},
        {"status": "stopped", "shutdown_outcome": "saved", "saved": 1},
        {"status": "stopped", "shutdown_outcome": "discarded", "saved": True},
        {"status": "ready", "idle_deadline": float("nan")},
        {"status": "ready", "idle_deadline": float("inf")},
        {"status": "busy", "idle_timeout": -1},
    ],
)
def test_close_rejects_invalid_record_without_replacing_it(host_state: Path, record: dict[str, object] | bytes) -> None:
    state_file = host_state / "state.json"
    before = (
        record
        if isinstance(record, bytes)
        else json.dumps({"host_id": host_state.name, "database": "sample.i64", "idle_timeout": 300, **record}).encode()
    )
    state_file.write_bytes(before)
    with pytest.raises(NexusSessionError) as caught:
        stop_host(host_state.name, timeout=0.01)
    assert caught.value.kind == "host_state_error"
    assert state_file.read_bytes() == before


def test_abandoned_command_blocks_save_and_requires_discard(host_state: Path) -> None:
    _write_state(
        host_state, {"host_id": host_state.name, "database": "sample.i64", "status": "busy", "idle_timeout": 300}
    )
    command = HostedCommand(host_state.name)
    with pytest.raises(NexusSessionError, match="recovery_required"):
        command.acquire(timeout=0.01)
    with pytest.raises(NexusSessionError, match="--discard"):
        stop_host(host_state.name, timeout=0.01)
    assert host_status(host_state.name)["status"] == "recovery_required"


def test_missing_lifetime_registration_fails_closed(host_state: Path) -> None:
    (host_state / "lifetime.lock").unlink()
    for action in (lambda: host_status(host_state.name), lambda: HostedCommand(host_state.name).acquire(0)):
        with pytest.raises(NexusSessionError, match="missing host lock"):
            action()
    assert not (host_state / "lifetime.lock").exists()


@pytest.mark.parametrize("cut", ["read_state", "before_busy", "after_busy"])
def test_owner_loss_during_admission_rejects_the_client(tmp_path, monkeypatch, cut) -> None:
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    _write_state(
        directory,
        {
            "host_id": directory.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300,
            "idle_deadline": 42,
        },
    )
    owner = HostLock(directory / "lifetime.lock")
    command = HostedCommand(directory.name)
    read_state = host._read_state

    def read_at_cut(path):
        if cut == "read_state":
            owner.release()
        return read_state(path)

    def write_at_cut(path, state):
        if cut == "before_busy":
            owner.release()
        _write_state(path, state)
        if cut == "after_busy":
            owner.release()

    monkeypatch.setattr(host, "_read_state", read_at_cut)
    monkeypatch.setattr(host, "_write_state", write_at_cut)
    assert owner.acquire()
    try:
        with pytest.raises(NexusSessionError) as caught:
            command.acquire(0)
        assert caught.value.kind == "host_dead"
        assert command.lock.fd is None
        assert host_status(directory.name)["status"] == "dead"
        assert command.lock.acquire()
    finally:
        command.lock.release()
        owner.release()


def test_status_observes_shutdown_completed_during_owner_probe(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    state = {
        "idle_timeout": 300,
        "host_id": directory.name,
        "database": "sample.i64",
        "status": "stopping",
        "discard": False,
    }
    _write_state(directory, state)
    owner = HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    acquire = HostLock.acquire

    def finish_then_check_lock(lock, timeout=0.0, **options):
        if lock.path == owner.path:
            _write_state(directory, {**state, "status": "stopped", "shutdown_outcome": "saved", "saved": True})
            owner.release()
        return acquire(lock, timeout, **options)

    monkeypatch.setattr(HostLock, "acquire", finish_then_check_lock)
    try:
        stopped = host_status(directory.name)
        assert stopped["status"] == "stopped" and stopped["saved"] is True
    finally:
        owner.release()


def test_concurrent_status_readers_cannot_stand_in_for_a_dead_owner(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    _write_state(
        directory,
        {
            "host_id": directory.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300,
            "idle_deadline": 42,
        },
    )
    (directory / "lifetime.lock").touch()
    reader = HostLock(directory / "lifetime.lock")
    assert reader.acquire(shared=True)
    try:
        assert host_status(directory.name)["status"] == "dead"
        with pytest.raises(NexusSessionError, match="host process is gone"):
            HostedCommand(directory.name).acquire(0)
    finally:
        reader.release()


@pytest.mark.parametrize("outcome", ["host_dead", "host_busy"])
@pytest.mark.parametrize("close_error", [OSError, CancelledError])
def test_rejected_admission_preserves_outcome(tmp_path, monkeypatch, outcome, close_error):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    _write_state(
        directory,
        {
            "host_id": directory.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300,
            "idle_deadline": 0,
        },
    )
    owner = HostLock(directory / "lifetime.lock")
    owner.path.touch()
    active = HostLock(directory / "command.lock")
    with ExitStack() as stack:
        if outcome == "host_busy":
            for lock in (owner, active):
                assert lock.acquire()
                stack.callback(lock.release)

        command = HostedCommand(directory.name)
        with pytest.raises(NexusSessionError) as clean:
            command.acquire(0)
        assert clean.value.kind == outcome
        inode = (owner if outcome == "host_dead" else active).path.stat()
        close = os.close
        failure = close_error("late lock close")

        def late_close(fd):
            matches = os.path.samestat(inode, os.fstat(fd))
            close(fd)
            if matches:
                raise failure

        with monkeypatch.context() as patch:
            patch.setattr(os, "close", late_close)
            with pytest.raises((CancelledError, NexusSessionError)) as caught:
                command.acquire(0)
        if isinstance(failure, CancelledError):
            assert caught.value is failure
            assert str(clean.value) in "\n".join(failure.__notes__)
        else:
            assert isinstance(caught.value, NexusSessionError) and caught.value.kind == outcome
            assert str(failure) in "\n".join(caught.value.__notes__)
    assert active.acquire()
    active.release()


@pytest.mark.parametrize("drain", [0, 0.25, 0.8, 0.95])
def test_lifecycle_schedules_close_budget(host_state, monkeypatch, drain):
    _write_state(
        host_state,
        {
            "host_id": host_state.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300,
            "idle_deadline": 0,
        },
    )
    active = HostLock(host_state / "command.lock")
    assert active.acquire()
    now = 0.0

    def advance(seconds):
        nonlocal now
        assert seconds > 0
        now += seconds
        if now >= drain:
            active.release()
        assert now <= 1.000001, f"close exceeded its one-second budget after {drain}s of drain"

    if not drain:
        active.release()
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    try:
        with pytest.raises(NexusSessionError) as pending:
            stop_host(host_state.name, timeout=1.0)
        assert pending.value.kind == "host_stop_timeout"
        assert now == pytest.approx(1.0)
        assert host_status(host_state.name)["status"] == "stopping"
    finally:
        active.release()


@pytest.mark.parametrize("contended", [False, True])
def test_lock_close_error_cannot_close_a_reused_descriptor(tmp_path, monkeypatch, contended):
    lock = HostLock(tmp_path / "command.lock")
    holder = HostLock(lock.path)
    if contended:
        assert holder.acquire()
    else:
        assert lock.acquire()

    # Linux can release the descriptor before reporting a close error. Reuse it
    # immediately to expose a second close through either acquisition or teardown.
    other = (tmp_path / "other.lock").open("wb")
    successor = None
    close = os.close

    def close_with_error(fd):
        nonlocal successor
        close(fd)
        if successor is None:
            successor = os.dup2(other.fileno(), fd)
            raise OSError("late close failure")

    try:
        with monkeypatch.context() as patching:
            patching.setattr(os, "close", close_with_error)
            with pytest.raises(OSError, match="late close failure"):
                if contended:
                    lock.acquire()
                else:
                    lock.release()
            lock.release()
            assert successor is not None
            assert os.path.samestat(os.fstat(successor), os.fstat(other.fileno()))
    finally:
        holder.release()
        other.close()
        if successor is not None:
            with suppress(OSError):
                close(successor)
