from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import time
from asyncio import CancelledError
from importlib import metadata
from itertools import product
from pathlib import Path
from types import SimpleNamespace

import ida_nexus
import pytest

from idac import host
from idac.cli import main
from idac.nexus import NexusSessionError

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


@pytest.mark.parametrize("interrupt", ["open", "close"])
def test_host_lock_sigint_releases_kernel_custody(tmp_path, monkeypatch, interrupt):
    lock = host.HostLock(tmp_path / "command.lock")
    original_open, original_close = os.open, os.close
    descriptors = []

    def open_lock(*args, **kwargs):
        fd = original_open(*args, **kwargs)
        descriptors.append(fd)
        if interrupt == "open":
            signal.raise_signal(signal.SIGINT)
        return fd

    def close_lock(fd):
        if interrupt == "close" and fd in descriptors:
            signal.raise_signal(signal.SIGINT)
        original_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", open_lock)
        patch.setattr(os, "close", close_lock)
        with pytest.raises(KeyboardInterrupt):
            assert lock.acquire()
            lock.release()

    assert lock.fd is None
    [fd] = descriptors
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF
    contender = host.HostLock(lock.path)
    try:
        assert contender.acquire()
    finally:
        contender.release()


class StartupWorker:
    def __init__(self, database: Path, host_id: str) -> None:
        self.instance = SimpleNamespace(
            record_id="startup-worker",
            backend="idalib",
            managed=True,
            pid=12345,
            started_at=123.0,
            idb_path=str(database),
            exe_path=str(database.with_suffix("")),
        )
        self.identity_results: list[object] = [host_id]
        self.shutdown_errors: list[BaseException] = []
        self.running = True
        self.connected = True
        self.saved: bool | None = None
        self.save_calls = 0
        self.save_error: BaseException | None = None

    def execute_python(self, code: str, **kwargs) -> dict[str, object]:
        result = self.identity_results[0]
        if len(self.identity_results) > 1:
            self.identity_results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return {"result": result}

    def wait_autoanalysis(self, **kwargs) -> dict[str, bool]:
        return {"complete": True}

    def shutdown_database(self, *, save: bool) -> dict[str, bool]:
        if self.shutdown_errors:
            raise self.shutdown_errors.pop(0)
        self.running = False
        self.saved = save
        return {"shutting_down": True, "save": save}

    def save_database(self) -> dict[str, object]:
        self.save_calls += 1
        if self.save_error is not None:
            raise self.save_error
        Path(self.instance.idb_path).touch()
        return {"saved": True, "idb_path": self.instance.idb_path}

    def close(self, **kwargs) -> None:
        pass


@pytest.fixture
def startup_worker(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(host, "_host_root", lambda: tmp_path)
    directory = tmp_path / ("a" * 32)
    directory.mkdir()
    database = tmp_path / "database.i64"
    host._write_state(
        directory,
        {"host_id": directory.name, "database": str(database), "status": "starting", "idle_timeout": 10.0},
    )
    worker = StartupWorker(database, directory.name)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", lambda *args, **kwargs: worker)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", lambda *args, **kwargs: worker)
    monkeypatch.setattr(ida_nexus, "wait_database_released", lambda *args, **kwargs: not worker.running)
    monkeypatch.setattr(host.signal, "signal", lambda *args: None)

    def fail_environment(*args, **kwargs):
        raise NexusSessionError("environment probe failed", kind="unsupported_remote_environment")

    monkeypatch.setattr(host, "read_remote_environment", fail_environment)
    return directory, worker


@pytest.mark.parametrize("cut", ["missing", "blocked", "attach", "identity"])
def test_concurrent_close_reuses_registration_after_the_startup_probe_goes_stale(
    startup_worker, monkeypatch, capsys, cut
) -> None:
    directory, worker = startup_worker
    record_id = worker.instance.record_id
    (directory / "lifetime.lock").touch()

    def retire_from_peer():
        assert host.HostedCommand.for_instance(record_id) is None
        host._OwnedWorker(record_id, directory).register()
        host._write_state(
            directory,
            {
                **host._read_state(directory),
                "status": "stopped",
                "shutdown_outcome": "discarded",
                "saved": False,
            },
        )

    def discover(**options):
        if cut in {"missing", "blocked"}:
            retire_from_peer()
            if cut == "missing":
                return []
            return [SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.BLOCKED)]
        return [SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)]

    def lose_worker(*args, **options):
        if cut == "attach":
            retire_from_peer()
        raise ida_nexus.DatabaseDisconnectedError("worker retired during startup recovery")

    monkeypatch.setattr(ida_nexus, "discover_databases", discover)
    if cut == "attach":
        monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", lose_worker)
    if cut == "identity":
        monkeypatch.setattr(host, "read_worker_identity", lose_worker)
        monkeypatch.setattr(worker, "close", retire_from_peer)

    assert main(["database", "close", "--discard", "--instance", record_id]) == 0
    assert json.loads(capsys.readouterr().out)["shutdown_outcome"] == "discarded"
    assert worker.save_calls == 0


@pytest.mark.parametrize("matching", [True, False])
def test_recovery_checks_registration_published_by_a_live_owner(startup_worker, monkeypatch, matching) -> None:
    directory, worker = startup_worker
    record_id = worker.instance.record_id
    registered_directory = directory if matching else directory.with_name("b" * 32)
    owner = host.HostLock(directory / "lifetime.lock")
    acquire = host.HostLock.acquire

    def publish_then_probe(lock, timeout=0.0, **options):
        if lock.path == owner.path and options.get("shared"):
            host._OwnedWorker(record_id, registered_directory).register()
        return acquire(lock, timeout, **options)

    monkeypatch.setattr(host.HostLock, "acquire", publish_then_probe)
    monkeypatch.setattr(
        ida_nexus,
        "discover_databases",
        lambda **options: [SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)],
    )
    assert owner.acquire()
    try:
        if matching:
            recovered = host.recover_unregistered_host(record_id, timeout=1)
            assert recovered is not None and recovered.directory == directory
        else:
            with pytest.raises(NexusSessionError) as caught:
                host.recover_unregistered_host(record_id, timeout=1)
            assert caught.value.kind == "host_identity_mismatch"
        assert host._read_state(directory)["status"] == "starting"
        assert worker.running and worker.save_calls == 0
        command = host.HostLock(directory / "command.lock")
        assert command.acquire()
        command.release()
    finally:
        owner.release()


@pytest.mark.parametrize("shutdown_busy", [False, True])
@pytest.mark.parametrize("probe_timeout", [False, True])
def test_failed_environment_probe_discards_owned_worker(
    startup_worker, monkeypatch, shutdown_busy: bool, probe_timeout: bool
) -> None:
    directory, worker = startup_worker
    if probe_timeout:

        def fail_environment(*args, **kwargs):
            raise TimeoutError("environment probe failed")

        monkeypatch.setattr(host, "read_remote_environment", fail_environment)
    if shutdown_busy:
        worker.shutdown_errors.append(ida_nexus.RemoteError("instance_busy", "probe still finishing", 409))
    with pytest.raises((NexusSessionError, TimeoutError), match="environment probe failed"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert worker.running is False
    assert worker.saved is False
    state = host.host_status(directory.name)
    assert state["status"] == "failed"
    assert "cleanup_error" not in state
    assert state["exe_path"] == worker.instance.exe_path
    assert host.HostedCommand.for_instance(worker.instance.record_id).directory == directory


def test_host_ownership_cannot_retire_another_record_after_lease_handoff(startup_worker, monkeypatch) -> None:
    directory, worker = startup_worker
    foreign = StartupWorker(directory / "other.i64", "other-host")
    foreign.instance.record_id = "other-worker"
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", lambda *args, **kwargs: foreign)

    def timeout(*args, **kwargs):
        raise TimeoutError("lost environment reply")

    monkeypatch.setattr(host, "read_remote_environment", timeout)
    with pytest.raises(TimeoutError, match="lost environment reply"):
        host._serve(directory.name, 0.2, on_ready=lambda state: None)
    state = host.host_status(directory.name)
    assert worker.running and foreign.running
    assert "shutdown_outcome" not in state
    assert state["record_id"] == worker.instance.record_id
    assert "another worker" in state["cleanup_error"]


@pytest.mark.parametrize(
    "token,backend,managed",
    [("foreign", "idalib", True), ("foreign", "idat", True), (None, "idalib", True), ("a" * 32, "gui", False)],
)
def test_startup_does_not_retire_reused_instance(startup_worker, token, backend: str, managed: bool) -> None:
    directory, worker = startup_worker
    worker.instance.backend = backend
    worker.instance.managed = managed
    worker.identity_results = [token]
    with pytest.raises(NexusSessionError, match="did not launch"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert worker.running is True
    assert worker.saved is None
    assert host.HostedCommand.for_instance(worker.instance.record_id) is None


def test_managed_idat_worker_reaches_ready_and_saved_shutdown(startup_worker, monkeypatch) -> None:
    directory, worker = startup_worker
    worker.instance.backend = "idat"
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    clock = 0.0

    def tick(_seconds):
        nonlocal clock
        clock += 10.0
        assert clock <= 20.0

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: clock, sleep=tick))
    ready_states = []
    host._serve(directory.name, timeout=0.2, on_ready=ready_states.append)

    (ready,) = ready_states
    assert ready["status"] == "ready" and ready["record_id"] == worker.instance.record_id
    assert host.HostedCommand.for_instance(worker.instance.record_id).directory == directory
    stopped = host.host_status(directory.name)
    assert stopped["status"] == "stopped" and stopped["saved"] is True
    assert not worker.running and worker.save_calls == 1


def test_transient_identity_failure_can_still_retire_owned_worker(startup_worker) -> None:
    directory, worker = startup_worker
    worker.identity_results = [TimeoutError("identity request timed out"), directory.name]
    with pytest.raises(TimeoutError, match="identity request timed out"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert worker.running is False
    assert worker.saved is False
    assert "cleanup_error" not in host.host_status(directory.name)


def test_failed_startup_discards_despite_checkpoint_inspection_cancellation(startup_worker, monkeypatch):
    directory, worker = startup_worker
    path = Path(worker.instance.idb_path)
    path.write_bytes(b"prior edit")
    stat = os.stat
    recovering = False
    interruption = CancelledError("file inspection cancelled")

    def fail_environment(*args, **kwargs):
        nonlocal recovering
        recovering = True
        raise RuntimeError("startup failed")

    def inspect(target, *args, **kwargs):
        if recovering and worker.running and target in (path, str(path)):
            raise interruption
        return stat(target, *args, **kwargs)

    monkeypatch.setattr(host, "read_remote_environment", fail_environment)
    monkeypatch.setattr(os, "stat", inspect)
    with pytest.raises(CancelledError) as caught:
        host._serve(directory.name, 1, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert caught.value is interruption
    assert "startup failed" in "\n".join(caught.value.__notes__)
    assert not worker.running and worker.saved is False, "interrupted inspection abandoned an owned worker"
    assert host.host_status(directory.name)["shutdown_outcome"] == "discarded"
    assert path.read_bytes() == b"prior edit"


def test_verified_host_close_keeps_stopped_record_after_inspection_cancellation(startup_worker, monkeypatch):
    directory, worker = startup_worker
    path = Path(worker.instance.idb_path)
    path.write_bytes(b"prior edit")
    stat = os.stat
    closing = False
    interruption = CancelledError("checking discard checkpoint")

    def submit(_delay):
        nonlocal closing
        assert not closing
        with pytest.raises(NexusSessionError) as pending:
            host.stop_host(directory.name, discard=True, timeout=0)
        assert pending.value.kind == "host_stop_timeout"
        closing = True

    def inspect(target, *args, **kwargs):
        if closing and worker.running and target in (path, str(path)):
            raise interruption
        return stat(target, *args, **kwargs)

    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda _: None)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: 100.0, sleep=submit))
    monkeypatch.setattr(os, "stat", inspect)
    with pytest.raises(CancelledError) as caught:
        host._serve(directory.name, 1, on_ready=lambda _: None)
    assert caught.value is interruption
    assert not worker.running and worker.saved is False
    assert host.host_status(directory.name)["status"] == "stopped"
    assert path.read_bytes() == b"prior edit"


@pytest.mark.parametrize("after_publish", [False, True])
def test_failed_registration_allows_explicit_discard(startup_worker, monkeypatch, capsys, after_publish):
    directory, worker = startup_worker
    record = host._record_path(worker.instance.record_id)
    publish = Path.replace
    registration_failed = False

    def interrupt_registration(source, target):
        nonlocal registration_failed
        if target == record and not registration_failed:
            registration_failed = True
            if after_publish:
                publish(source, target)
            raise OSError("registration write failed")
        return publish(source, target)

    monkeypatch.setattr(Path, "replace", interrupt_registration)
    worker.shutdown_errors.append(RuntimeError("discard refused"))
    with pytest.raises(OSError, match="registration write failed") as error:
        host._serve(directory.name, timeout=1, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert "discard refused" in "\n".join(error.value.__notes__)
    assert worker.running
    found = SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [found] if worker.running else [])
    assert main(["database", "close", "--instance", worker.instance.record_id, "--discard"]) == 0
    assert json.loads(capsys.readouterr().out)["shutdown_outcome"] == "discarded"
    assert not worker.running and worker.save_calls == 0


def test_interrupted_first_file_inspection_keeps_identity_for_close(startup_worker, monkeypatch):
    directory, worker = startup_worker
    path = Path(worker.instance.idb_path)
    path.write_bytes(b"prior edit")
    stat = os.stat
    interruption = CancelledError("opening checkpoint inspection interrupted")
    interrupted = False

    def inspect(target, *args, **kwargs):
        nonlocal interrupted
        if target in (path, str(path)) and not interrupted:
            interrupted = True
            raise interruption
        return stat(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", inspect)
    worker.shutdown_errors.append(RuntimeError("retirement refused"))
    with pytest.raises(CancelledError) as caught:
        host._serve(directory.name, 1, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert caught.value is interruption and worker.running
    assert "retirement refused" in "\n".join(caught.value.__notes__)
    found = SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [found] if worker.running else [])
    command = host.HostedCommand.for_instance(worker.instance.record_id)
    assert command is not None
    result = host.stop_host(command.directory.name, discard=True, timeout=1)
    assert result["shutdown_outcome"] == "discarded" and not worker.running
    assert path.read_bytes() == b"prior edit"


@pytest.mark.parametrize("primary_type", [OSError, KeyboardInterrupt])
@pytest.mark.parametrize("secondary_type", [OSError, CancelledError])
@pytest.mark.parametrize("boundary", ["identity", "retirement", "record"])
def test_host_recovery_preserves_failures(startup_worker, monkeypatch, primary_type, secondary_type, boundary):
    directory, worker = startup_worker
    primary = primary_type("first failure") if primary_type is OSError else primary_type()
    secondary = secondary_type("recovery failure") if secondary_type is OSError else secondary_type()
    first_message = "first failure" if primary_type is OSError else "KeyboardInterrupt"
    second_message = "recovery failure" if secondary_type is OSError else "CancelledError"
    if boundary == "identity":
        worker.identity_results = [primary, secondary]
    else:

        def fail_probe(*args, **kwargs):
            raise primary

        monkeypatch.setattr(host, "read_remote_environment", fail_probe)
        if boundary == "retirement":
            worker.shutdown_errors.append(secondary)
        else:
            write = host._write_state

            def fail_recovery_record(path, state):
                if state["status"] == "failed":
                    raise secondary
                write(path, state)

            monkeypatch.setattr(host, "_write_state", fail_recovery_record)

    expected = secondary if isinstance(primary, Exception) and not isinstance(secondary, Exception) else primary
    with pytest.raises(type(expected)) as caught:
        host._serve(directory.name, timeout=0.2, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert caught.value is expected
    other_message = second_message if expected is primary else first_message
    assert other_message in "\n".join(getattr(caught.value, "__notes__", ())), "caller lost the other recovery failure"
    assert worker.running is (boundary != "record")
    assert worker.save_calls == 0
    if boundary != "record":
        state = host.host_status(directory.name)
        assert state["error"] == first_message
        assert second_message in state["cleanup_error"]


@pytest.mark.parametrize("owned", [True, False])
def test_interrupted_owner_identity_keeps_custody_until_verified(startup_worker, monkeypatch, owned):
    directory, worker = startup_worker
    if not owned:
        worker.identity_results = ["another-host"]
    leases = {"original"}

    class InterruptedHandle:
        instance = worker.instance

        def execute_python(self, *args, **kwargs):
            raise KeyboardInterrupt("interrupted identity reply")

        def close(self):
            leases.remove("original")
            assert "recovery" in leases, "abandoned the worker before acquiring another lease"

    def attach(instance, *, keepalive):
        assert instance == worker.instance and keepalive > 0
        assert leases == {"original"}
        leases.add("recovery")
        return worker

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", lambda *a, **kw: InterruptedHandle())
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", attach)
    monkeypatch.setattr(worker, "close", lambda **kw: leases.discard("recovery"))
    with pytest.raises(KeyboardInterrupt, match="interrupted identity reply"):
        host._serve(directory.name, timeout=1, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert not leases
    assert worker.running is (not owned)
    assert worker.saved is (False if owned else None)
    assert not worker.save_calls


def test_unverifiable_identity_is_reported_without_retiring_worker(startup_worker) -> None:
    directory, worker = startup_worker
    worker.identity_results = [TimeoutError("identity request timed out")]
    with pytest.raises(TimeoutError, match="identity request timed out"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert worker.running is True
    assert worker.saved is None
    assert "could not verify worker ownership" in host.host_status(directory.name)["cleanup_error"]
    assert host.HostedCommand.for_instance(worker.instance.record_id) is None


@pytest.mark.parametrize("owned", [False, True])
def test_unwritable_host_state_still_releases_only_the_owned_worker(startup_worker, monkeypatch, owned):
    directory, worker = startup_worker
    if not owned:
        worker.identity_results = ["another-host"]

    def fail_write(*args):
        raise OSError("host storage is full")

    monkeypatch.setattr(host, "_write_json", fail_write)
    with pytest.raises(OSError, match="host storage is full"):
        host._serve(directory.name, timeout=1, on_ready=lambda _: pytest.fail("published readiness"))
    assert worker.running is (not owned)
    assert worker.save_calls == 0
    assert worker.saved is (False if owned else None)


def test_partial_signal_setup_releases_host_and_restores_previous_handler(startup_worker, monkeypatch):
    directory, _ = startup_worker
    old_handler = object()
    handlers = dict.fromkeys((host.signal.SIGHUP, host.signal.SIGTERM, host.signal.SIGINT), old_handler)

    def install(signum, handler):
        if handler is not old_handler and any(current is not old_handler for current in handlers.values()):
            raise ValueError("signal setup failed")
        previous = handlers[signum]
        handlers[signum] = handler
        return previous

    monkeypatch.setattr(host.signal, "getsignal", handlers.__getitem__)
    monkeypatch.setattr(host.signal, "signal", install)
    with pytest.raises(ValueError, match="signal setup failed"):
        host._serve(directory.name, timeout=1, on_ready=lambda _: pytest.fail("published readiness"))
    assert all(handler is old_handler for handler in handlers.values())
    lock = host.HostLock(directory / "lifetime.lock")
    try:
        assert lock.acquire()
    finally:
        lock.release()


def test_cancelled_startup_discards_owned_worker(startup_worker, monkeypatch) -> None:
    directory, worker = startup_worker
    handlers = {}
    monkeypatch.setattr(host.signal, "signal", lambda signum, handler: handlers.setdefault(signum, handler))

    def interrupt_startup(*args, **kwargs):
        handlers[host.signal.SIGTERM](host.signal.SIGTERM, None)
        return {}

    monkeypatch.setattr(host, "read_remote_environment", interrupt_startup)
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    with pytest.raises(NexusSessionError, match="startup was cancelled"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert worker.running is False
    assert worker.saved is False
    assert host.host_status(directory.name)["status"] == "failed"


def test_failed_ready_output_keeps_clients_out_during_cleanup(startup_worker, monkeypatch) -> None:
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    shutdown = worker.shutdown_database

    def try_attach() -> None:
        client = host.HostedCommand.for_instance(worker.instance.record_id)
        assert client is not None
        try:
            with pytest.raises(NexusSessionError, match="waiting for another hosted idac command"):
                client.acquire(timeout=0.0)
        finally:
            client.lock.release()

    def fail_output(state) -> None:
        assert state["status"] == "ready"
        assert host.host_status(directory.name)["status"] == "starting"
        try_attach()
        raise OSError("readiness output failed")

    def shutdown_while_client_waits(*, save):
        try_attach()
        return shutdown(save=save)

    monkeypatch.setattr(worker, "shutdown_database", shutdown_while_client_waits)
    with pytest.raises(OSError, match="readiness output failed"):
        host._serve(directory.name, timeout=0.2, on_ready=fail_output)
    assert not worker.running and worker.saved is False
    actual = host.host_status(directory.name)
    assert actual["status"] == "failed"
    assert actual["shutdown_outcome"] == "discarded"


@pytest.mark.parametrize("shutdown", ["idle-expiry", "signal"])
@pytest.mark.parametrize("last_command", ["none", "completed", "uncertain", "abandoned"])
def test_owner_shutdown_after_command_sequence(startup_worker, monkeypatch, last_command, shutdown):
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    handlers = {}
    monkeypatch.setattr(host.signal, "signal", lambda sig, handler: handlers.setdefault(sig, handler))
    now = 100.0
    idle_interval = 10.0
    expected_save = last_command in {"none", "completed"}
    ready_to_retire = False

    def client_activity():
        # Each yield lets the real owner run with the locks and clock at this point in the sequence.
        nonlocal now, ready_to_retire
        assert host.host_status(directory.name)["idle_deadline"] == now + idle_interval
        if last_command != "none":
            for client_is_last, outcome in ((False, "completed"), (True, last_command)):
                client = host.HostedCommand(directory.name)
                client.acquire(0)
                try:
                    now += 2 * idle_interval
                    if shutdown == "signal" and client_is_last:
                        handlers[host.signal.SIGTERM](host.signal.SIGTERM, None)
                    yield
                    assert worker.running and worker.save_calls == 0
                    assert host.host_status(directory.name)["status"] == "busy"
                    if outcome != "abandoned":
                        client.finish(uncertain=outcome == "uncertain")
                finally:
                    client.lock.release()  # An abandoned command loses its OS lock without finalizing.
                if not client_is_last or shutdown == "idle-expiry":
                    yield
                    state = host.host_status(directory.name)
                    assert state["status"] == ("ready" if outcome == "completed" else "recovery_required")
                    assert state["idle_deadline"] == now + idle_interval
        elif shutdown == "signal":
            handlers[host.signal.SIGTERM](host.signal.SIGTERM, None)

        if shutdown == "idle-expiry":
            now += idle_interval - 1
            yield
            assert worker.running and worker.save_calls == 0
            now += 1
        ready_to_retire = True
        yield
        pytest.fail("owner stayed alive past its shutdown decision")

    activity = client_activity()
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=lambda _: next(activity)))
    host._serve(directory.name, timeout=1.0, on_ready=lambda _: None)
    assert ready_to_retire
    state = host.host_status(directory.name)
    assert state["status"] == "stopped" and state["saved"] is expected_save
    assert not worker.running and worker.saved is False
    assert worker.save_calls == int(expected_save)


@pytest.mark.parametrize("decisions", tuple(product(("save", "discard"), repeat=3)), ids="-".join)
@pytest.mark.parametrize("pending_count", [1, 2, 3], ids=["owner-after-A", "owner-after-B", "owner-after-A-retry"])
def test_lifecycle_schedules_shutdown(startup_worker, monkeypatch, decisions, pending_count):
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda _: None)
    first = decisions[0]
    submitted = False

    def submit_pending_requests(_delay):
        # Zero timeout submits the request and returns control before the owner polls.
        nonlocal submitted
        assert not submitted, "owner polled again without completing the accepted close"
        submitted = True
        for decision in decisions[:pending_count]:
            with pytest.raises(NexusSessionError) as raised:
                host.stop_host(directory.name, discard=decision == "discard", timeout=0)
            assert raised.value.kind == "host_stop_timeout"
            pending = host.host_status(directory.name)
            assert pending["status"] == "stopping" and pending["discard"] is (first == "discard")

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: 100.0, sleep=submit_pending_requests))
    host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    assert submitted
    for decision in decisions[pending_count:]:
        if first == "discard" and decision == "save":
            with pytest.raises(NexusSessionError) as rejected:
                host.stop_host(directory.name, timeout=0)
            assert rejected.value.kind == "host_not_saved"
            continue
        stopped = host.stop_host(directory.name, discard=decision == "discard", timeout=0)
        assert stopped["saved"] is (first == "save")
    assert host.host_status(directory.name)["saved"] is (first == "save")
    assert not worker.running and worker.save_calls == int(first == "save")


@pytest.mark.parametrize("discard", [False, True], ids=["save", "discard"])
def test_lifecycle_schedules_owner_close_cuts(startup_worker, monkeypatch, discard):
    """Recover every observed crash image using only the record, worker, and packed file."""
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"previous checkpoint")
    live = b"owner edit"
    snapshots = []
    tracing = retiring = False

    def save():
        assert worker.running
        database.write_bytes(live)
        return {"saved": True, "idb_path": str(database)}

    shutdown = worker.shutdown_database

    def shutdown_database(*, save):
        if save:
            database.write_bytes(live)
        return shutdown(save=save)

    def submit(_delay):
        nonlocal tracing
        assert not tracing, "owner did not finish the close request"
        tracing = True
        with pytest.raises(NexusSessionError) as pending:
            host.stop_host(directory.name, discard=discard, timeout=0)
        assert pending.value.kind == "host_stop_timeout"

    monkeypatch.setattr(worker, "save_database", save)
    monkeypatch.setattr(worker, "shutdown_database", shutdown_database)
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=submit))

    def observe(name, side):
        nonlocal retiring
        if tracing:
            retiring |= name == "shutdown_database"
            record = host._read_state(directory)
            if name == "close" and not worker.running:
                assert "shutdown_outcome" in record, "lease released before recording retirement"
            snapshots.append((name, side, record, database.read_bytes(), worker.running, retiring))

    def trace(name, call, *, worker_method=False):
        def observed(*args, **kwargs):
            if worker_method and tracing and name not in {"save_database", "shutdown_database", "close"}:
                pytest.fail(f"model the effects of worker.{name} during owner close")
            if call is None:
                pytest.fail(f"no simulated worker operation for {name}")
            observe(name, "before")
            result = call(*args, **kwargs)
            observe(name, "after")
            return result

        return observed

    class ObservedWorker:
        def __getattr__(self, name):
            if callable(getattr(ida_nexus.DatabaseHandle, name, None)):
                return trace(name, getattr(worker, name, None), worker_method=True)
            return getattr(worker, name)

    with monkeypatch.context() as recording:
        observed_worker = ObservedWorker()
        recording.setattr(ida_nexus.DatabaseHandle, "open", lambda *a, **kw: observed_worker)
        for obj, name in ((host, "_write_state"), (ida_nexus, "wait_database_released")):
            recording.setattr(obj, name, trace(name, getattr(obj, name)))
        host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    assert retiring
    assert database.read_bytes() == (b"previous checkpoint" if discard else b"owner edit")

    found = SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [found] if worker.running else [])
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", lambda *a, **kw: worker)
    live = b"later orphan edit"
    for index, (name, side, record, packed, running, retirement_started) in enumerate(snapshots):
        host._write_state(directory, record)
        database.write_bytes(packed)
        worker.running = running
        try:
            if not running and "shutdown_outcome" not in record:
                with pytest.raises(NexusSessionError) as unknown:
                    host.stop_host(directory.name, discard=discard, timeout=1)
                assert unknown.value.kind == "host_worker_unavailable"
                assert host.host_status(directory.name)["status"] != "stopped"
                assert database.read_bytes() == packed
                continue
            if not discard and running and not retirement_started and record.get("saved") is not True:
                with pytest.raises(NexusSessionError) as unknown:
                    host.stop_host(directory.name, timeout=1)
                assert unknown.value.kind == "host_uncertain"
                result = host.stop_host(directory.name, discard=True, timeout=1)
            else:
                result = host.stop_host(directory.name, discard=discard, timeout=1)
            assert result["status"] == "stopped" and not worker.running
            assert database.read_bytes() == packed
            confirmed = not discard and (retirement_started or record.get("saved") is True)
            assert result["saved"] is confirmed
            if confirmed:
                assert packed == b"owner edit"
            assert host.stop_host(directory.name, discard=True)["saved"] is result["saved"]
        except BaseException as error:
            error.add_note(f"owner exit at cut {index}: {side} {name}, discard={discard}")
            raise


@pytest.mark.parametrize("at_checkpoint", [False, True])
@pytest.mark.parametrize("record_error", [OSError, CancelledError])
def test_shutdown_failure_survives_recovery_record_failure(startup_worker, monkeypatch, at_checkpoint, record_error):
    directory, worker = startup_worker
    Path(worker.instance.idb_path).touch()
    primary = NexusSessionError(
        "checkpoint reply lost" if at_checkpoint else "retirement reply lost", kind="worker_error"
    )
    lost_reply = TimeoutError("worker reply timed out")
    primary.__cause__ = lost_reply
    secondary = record_error("cannot publish recovery record")
    if at_checkpoint:
        worker.save_error = primary
    else:
        worker.shutdown_errors.append(primary)
    publish = host._write_state

    def write(path, state):
        if state["status"] == "recovery_required":
            raise secondary
        publish(path, state)

    def submit(_):
        with pytest.raises(NexusSessionError) as pending:
            host.stop_host(directory.name, timeout=0)
        assert pending.value.kind == "host_stop_timeout"

    monkeypatch.setattr(host, "_write_state", write)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=submit))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    with pytest.raises((RuntimeError, OSError, CancelledError)) as caught:
        host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    expected, other = (primary, secondary) if record_error is OSError else (secondary, primary)
    assert caught.value is expected
    assert primary.__cause__ is lost_reply
    assert str(other) in "\n".join(getattr(caught.value, "__notes__", ()))
    state = host.host_status(directory.name)
    assert state["shutdown_error"] == str(primary)
    assert state["shutdown_outcome"] == ("discarded" if at_checkpoint else "saved")
    assert not worker.running and worker.save_calls == 1


@pytest.mark.parametrize("cut", ["before save", "before write", "after write"])
@pytest.mark.parametrize("refresh_fault", ["none", "once", "persistent"])
def test_close_preserves_interrupted_save_outcome(startup_worker, monkeypatch, cut, refresh_fault):
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"prior checkpoint")
    cancelled = CancelledError("save reply interrupted")

    disconnect = None
    in_cleanup = False
    read_failed = False
    read_text = Path.read_text

    def read_record(path, *args, **kwargs):
        nonlocal read_failed
        if (
            in_cleanup
            and path == directory / "state.json"
            and (refresh_fault == "persistent" or (refresh_fault == "once" and not read_failed))
        ):
            read_failed = True
            raise OSError("state temporarily unreadable")
        return read_text(path, *args, **kwargs)

    def open_worker(*args, on_disconnect, **kwargs):
        nonlocal disconnect
        disconnect = on_disconnect
        return worker

    def save():
        nonlocal in_cleanup
        in_cleanup = True
        worker.save_calls += 1
        if cut == "after write":
            database.write_bytes(b"owner edit")
        raise cancelled

    def submit(_):
        nonlocal in_cleanup
        with pytest.raises(NexusSessionError) as pending:
            host.stop_host(directory.name, timeout=0)
        assert pending.value.kind == "host_stop_timeout"
        if cut == "before save":
            in_cleanup = True
            disconnect(worker, "connection lost before checkpoint")

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(Path, "read_text", read_record)
    monkeypatch.setattr(worker, "save_database", save)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=submit))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [])
    reason = "connection lost before checkpoint" if cut == "before save" else str(cancelled)
    with pytest.raises(NexusSessionError if cut == "before save" else CancelledError, match=reason) as interrupted:
        host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    in_cleanup = False
    if cut == "before save":
        # The owner released the gate before this client submitted its save.
        assert read_failed == (refresh_fault != "none")
    if read_failed:
        assert "state temporarily unreadable" in "\n".join(interrupted.value.__notes__)
    if cut != "before save":
        assert interrupted.value is cancelled
    with pytest.raises(NexusSessionError, match=reason):
        host.stop_host(directory.name, timeout=1)
    stopped = host.stop_host(directory.name, discard=True, timeout=1)
    assert stopped["shutdown_outcome"] == "discarded" and stopped["saved"] is False
    assert not worker.running and worker.save_calls == int(cut != "before save")
    assert database.read_bytes() == (b"owner edit" if cut == "after write" else b"prior checkpoint")


@pytest.mark.parametrize("committed", [False, True], ids=["before-replace", "after-replace"])
@pytest.mark.parametrize("missing", [False, True], ids=["file-present", "file-missing"])
def test_lifecycle_schedules_owner_retains_observed_checkpoint(startup_worker, monkeypatch, committed, missing):
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    publishing = False
    write_failed = False
    replace = Path.replace
    shutdown = worker.shutdown_database

    def submit(_):
        nonlocal publishing
        with pytest.raises(NexusSessionError) as pending:
            host.stop_host(directory.name, discard=True, timeout=0)
        assert pending.value.kind == "host_stop_timeout"
        database.write_bytes(b"client checkpoint")
        publishing = True

    def replace_record(path, target):
        nonlocal write_failed
        if publishing and target == directory / "state.json":
            if committed:
                replace(path, target)
            write_failed = True
            raise OSError("checkpoint record write failed")
        return replace(path, target)

    def interrupt_shutdown(*, save):
        nonlocal publishing
        if publishing:
            publishing = False
            if missing:
                database.unlink()
            raise CancelledError("shutdown interrupted")
        return shutdown(save=save)

    monkeypatch.setattr(Path, "replace", replace_record)
    monkeypatch.setattr(worker, "shutdown_database", interrupt_shutdown)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=submit))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [])
    with pytest.raises(CancelledError, match="shutdown interrupted"):
        host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    assert write_failed and not worker.running
    if missing:
        with pytest.raises(NexusSessionError, match="missing"):
            host.stop_host(directory.name, discard=True, timeout=1)
        database.write_bytes(b"client checkpoint")
    stopped = host.stop_host(directory.name, discard=True, timeout=1)
    assert stopped["shutdown_outcome"] == "discarded" and worker.save_calls == 0


@pytest.mark.parametrize("client_action", ["close", "command"])
def test_lifecycle_schedules_owner_failure_during_admission(startup_worker, monkeypatch, client_action):
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"prior checkpoint")
    command = host.HostedCommand(directory.name)
    attempted = accepted = False
    disconnect = None
    attach = ida_nexus.DatabaseHandle.attach

    def open_worker(*args, on_disconnect, **kwargs):
        nonlocal disconnect
        disconnect = on_disconnect
        return worker

    def recover(*args, **kwargs):
        nonlocal attempted, accepted
        attempted = True
        if client_action == "close":
            with pytest.raises(NexusSessionError):
                host.stop_host(directory.name, timeout=0)
            accepted = host.host_status(directory.name)["status"] == "stopping"
        else:
            try:
                command.acquire(timeout=0)
            except NexusSessionError:
                pass
            else:
                accepted = True
        return attach(*args, **kwargs)

    def disconnect_on_poll(_):
        disconnect(worker, "connection lost")

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "attach", recover)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=disconnect_on_poll))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [])
    try:
        with pytest.raises(NexusSessionError, match="connection lost"):
            host._serve(directory.name, timeout=1, on_ready=lambda _: None)
        assert attempted and not worker.running
        if client_action == "command":
            assert not accepted, "a client was admitted while its worker was being retired"
        elif accepted:
            with pytest.raises(NexusSessionError, match="connection lost"):
                host.stop_host(directory.name, timeout=1)
    finally:
        command.finish(uncertain=True)
    assert host.stop_host(directory.name, discard=True, timeout=1)["shutdown_outcome"] == "discarded"
    assert database.read_bytes() == b"prior checkpoint" and worker.save_calls == 0


@pytest.mark.parametrize("drain_fault", ["none", "transient", "persistent"])
def test_lifecycle_schedules_owner_failure_drains_admitted_client(startup_worker, monkeypatch, drain_fault):
    import fcntl

    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"prior checkpoint")
    command = host.HostedCommand(directory.name)
    disconnect = None
    client_active = False
    contended = False
    lock_error = None
    flock = fcntl.flock

    def open_worker(*args, on_disconnect, **kwargs):
        nonlocal disconnect
        disconnect = on_disconnect
        return worker

    def admit_then_disconnect(_):
        nonlocal client_active
        if not client_active:
            command.acquire(timeout=0)
            client_active = True
            disconnect(worker, "connection lost")

    def finish_at_contention(fd, operation):
        nonlocal client_active, contended, lock_error
        # Complete the already-admitted client's checkpoint when the owner
        # first contends for the same native lock. No wall-clock sleeps.
        if client_active and operation & fcntl.LOCK_EX and os.path.samestat(os.fstat(fd), os.fstat(command.lock.fd)):
            if operation & fcntl.LOCK_NB and not contended:
                contended = True
                return flock(fd, operation)  # An initial nonblocking attempt must actually see the active holder.
            if drain_fault == "persistent" or (drain_fault == "transient" and lock_error is None):
                lock_error = OSError("command lock unavailable")
                raise lock_error
            client_active = False
            assert worker.running
            database.write_bytes(b"client checkpoint")
            command.finish(uncertain=False)
        return flock(fd, operation)

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(fcntl, "flock", finish_at_contention)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=admit_then_disconnect))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    found = SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [found] if worker.running else [])
    try:
        with pytest.raises(NexusSessionError, match="connection lost") as caught:
            host._serve(directory.name, timeout=1, on_ready=lambda _: None)
        if drain_fault != "none":
            assert "command lock unavailable" in "\n".join(caught.value.__notes__)
        if drain_fault == "persistent":
            assert client_active and worker.running, "worker retired without draining its admitted client"
            client_active = False
            database.write_bytes(b"client checkpoint")
        else:
            assert not client_active and not worker.running, "worker retired before its admitted client completed"
    finally:
        command.finish(uncertain=True)
    assert host.stop_host(directory.name, discard=True, timeout=1)["shutdown_outcome"] == "discarded"
    assert not worker.running and database.read_bytes() == b"client checkpoint"


@pytest.mark.parametrize("save_fails", [False, True])
def test_idle_close_preserves_checkpoint_result_after_discard(startup_worker, monkeypatch, capsys, save_fails) -> None:
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.touch()
    if save_fails:
        worker.save_error = RuntimeError("checkpoint failed")
    first_failure = "checkpoint failed" if save_fails else "discard temporarily failed"
    worker.shutdown_errors.append(RuntimeError("discard temporarily failed"))
    clock = 0.0

    def tick(_seconds):
        nonlocal clock
        clock += 1.0
        assert clock < 20.0

    def open_worker(path, *, options, **kwargs):
        worker.identity_results = [options.worker_env["IDAC_HOST_ID"]]
        return worker

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: clock, sleep=tick))
    monkeypatch.setattr(ida_nexus, "find_database_owner", lambda *args, **kwargs: None)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)

    assert main(["database", "open", str(database), "--idle-timeout", "2"]) == 1
    output = capsys.readouterr()
    assert f"host shutdown failed: {first_failure}" in output.err
    ready = json.loads(output.out)
    command = host.HostedCommand.for_instance(ready["record_id"])
    assert command is not None and command.directory != directory
    state = host.host_status(command.directory.name)
    assert state["status"] == "stopped" and state["saved"] is (not save_fails)
    assert state["shutdown_error"] == first_failure
    assert state["shutdown_outcome"] == ("discarded" if save_fails else "saved")
    assert not worker.running and worker.saved is False and worker.save_calls == 1
    assert clock >= 4.0  # The owner allows the recovery interval before discarding.

    close = ["database", "close", "--instance", ready["record_id"]]
    assert main(close) == 1
    assert f"host shutdown failed: {first_failure}" in capsys.readouterr().err
    assert main([*close, "--discard"]) == 0
    assert json.loads(capsys.readouterr().out)["saved"] is (not save_fails)


@pytest.mark.parametrize("committed", [False, True], ids=["before-replace", "after-replace"])
def test_lifecycle_schedules_idle_save_intent_publication(startup_worker, monkeypatch, committed):
    directory, worker = startup_worker
    now = 0.0
    write_failed = False
    replace = Path.replace

    def expire(_):
        nonlocal now
        now += 10.0

    def interrupt(path, target):
        nonlocal write_failed
        if now and not write_failed and target == directory / "state.json":
            write_failed = True
            if committed:
                replace(path, target)
            raise OSError("idle close publication failed")
        return replace(path, target)

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=expire))
    monkeypatch.setattr(Path, "replace", interrupt)
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kw: [])
    with pytest.raises(OSError, match="idle close publication failed"):
        host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    with pytest.raises(NexusSessionError, match="idle close publication failed"):
        host.stop_host(directory.name, timeout=1)
    stopped = host.stop_host(directory.name, discard=True, timeout=1)
    assert stopped["shutdown_outcome"] == "discarded" and not worker.running and worker.save_calls == 0


def test_startup_uses_one_deadline_including_discovery_and_analysis(startup_worker, monkeypatch, capsys) -> None:
    _directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.touch()
    clock = 0.0

    def find_owner(path, *, timeout):
        nonlocal clock
        clock += 0.25
        return None

    def open_worker(path, *, options, **kwargs):
        nonlocal clock
        assert options.startup_timeout == pytest.approx(0.75)
        clock += 0.25
        worker.identity_results = [options.worker_env["IDAC_HOST_ID"]]
        return worker

    def probe(handle, *, timeout):
        nonlocal clock
        assert timeout == pytest.approx(0.5)
        clock += 0.25
        return {}

    def slow_analysis(*, timeout):
        nonlocal clock
        assert timeout == pytest.approx(0.25)
        clock += 0.5
        return {"complete": True}

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: clock))
    monkeypatch.setattr(ida_nexus, "find_database_owner", find_owner)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(host, "read_remote_environment", probe)
    monkeypatch.setattr(worker, "wait_autoanalysis", slow_analysis)
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)

    assert main(["database", "open", str(database), "--timeout", "1"]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "host startup timed out" in output.err
    assert not worker.running and worker.saved is False


@pytest.mark.parametrize("source", ["plugin", "IDAPython"])
def test_open_rejects_nexus_version_mismatch_before_launch(tmp_path, monkeypatch, capsys, source):
    database = tmp_path / "sample.i64"
    database.touch()
    (tmp_path / "idat").touch()
    python = tmp_path / "python"
    python.touch()
    home = tmp_path / "home"
    store = tmp_path / "store"
    local = metadata.version("ida-nexus")
    for profile, release in ((home, "0.0.1" if source == "plugin" else local), (store, local)):
        manifest = profile / "plugins" / "ida-nexus" / "ida-plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({"plugin": {"version": release}}), encoding="utf-8")
    monkeypatch.setenv("IDAUSR", os.pathsep.join((str(home), str(store))))
    monkeypatch.setenv("IDADIR", str(tmp_path))
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", str(python))
    monkeypatch.delenv("IDA_NEXUS_IDALIB_ONLY", raising=False)
    root = tmp_path / "hosts"
    monkeypatch.setattr(host, "_host_root", lambda: root)
    monkeypatch.setattr(ida_nexus, "find_database_owner", lambda *args, **kwargs: None)
    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", lambda *args, **kwargs: pytest.fail("worker started"))

    def probe(args, **kwargs):
        assert source == "IDAPython"
        assert args[0] == str(python)
        return subprocess.CompletedProcess(args, 0, "0.0.1\n", "")

    monkeypatch.setattr(host.subprocess, "run", probe)
    assert main(["database", "open", str(database)]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "ida-nexus version mismatch" in output.err
    assert local in output.err and "0.0.1" in output.err and source in output.err
    assert list(root.iterdir()) == [root / "startup.lock"]


@pytest.mark.parametrize(
    ("release_error", "exit_code"),
    [(None, 1), (ida_nexus.NexusConnectionError("lease release refused"), 1), (SystemExit(37), 37)],
)
def test_open_reports_probe_and_cleanup_failures(startup_worker, monkeypatch, capsys, release_error, exit_code):
    _, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.touch()
    monkeypatch.setattr(ida_nexus, "find_database_owner", lambda *args, **kwargs: None)

    def open_worker(path, *, options, **kwargs):
        worker.identity_results = [options.worker_env["IDAC_HOST_ID"]]
        return worker

    def fail_probe(*args, **kwargs):
        raise ida_nexus.NexusConnectionError("version probe timed out")

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(host, "read_remote_environment", fail_probe)
    worker.shutdown_errors.append(ida_nexus.NexusConnectionError("discard refused"))
    if release_error is not None:

        def fail_release():
            raise release_error

        monkeypatch.setattr(worker, "close", fail_release)
    assert main(["database", "open", str(database)]) == exit_code
    output = capsys.readouterr()
    assert not output.out and worker.running
    assert "version probe timed out" in output.err
    assert "discard refused" in output.err and worker.instance.record_id in output.err
    assert ("lease release refused" in output.err) is isinstance(release_error, ida_nexus.NexusConnectionError)


def test_owner_never_reports_stopped_without_confirmed_database_release(startup_worker, monkeypatch) -> None:
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    monkeypatch.setattr(ida_nexus, "wait_database_released", lambda *args, **kwargs: False)
    clock = {"now": 0.0}

    def tick(_seconds):
        clock["now"] += 1.0
        assert clock["now"] < 20.0

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: clock["now"], sleep=tick))
    with pytest.raises(NexusSessionError, match="worker did not release"):
        host._serve(directory.name, timeout=0.2, on_ready=lambda state: None)
    assert host.host_status(directory.name)["status"] == "failed"
    assert worker.save_calls == 1


@pytest.mark.requires_ida
@pytest.mark.parametrize("storage", ["available", "unavailable", "inspection interrupted"])
def test_failed_environment_probe_releases_real_database(idac_env, copy_database, tiny_database, storage) -> None:
    database = copy_database(tiny_database)
    code = """
import os
import sys
from asyncio import CancelledError
from pathlib import Path
from ida_nexus import DatabaseHandle, DatabaseOpenOptions, find_database_owner
from idac import host
from idac.nexus import NexusSessionError
from tests.helpers import shutdown_fixture_worker

host_id = "a" * 32
directory = host._host_directory(host_id)
directory.mkdir(parents=True)
host._write_state(directory, {"host_id": host_id, "database": sys.argv[1], "status": "starting", "idle_timeout": 300})

stat = os.stat
interruption = CancelledError("checkpoint inspection cancelled")
def inspect(path, *args, **kwargs):
    if path in (sys.argv[1], Path(sys.argv[1])):
        os.stat = stat
        raise interruption
    return stat(path, *args, **kwargs)

def fail_environment(*args, **kwargs):
    if sys.argv[2] == "unavailable":
        directory.rename(directory.with_name("unavailable"))
    elif sys.argv[2] == "inspection interrupted":
        os.stat = inspect
    raise NexusSessionError("environment probe failed", kind="unsupported_remote_environment")

host.read_remote_environment = fail_environment
try:
    host._serve(host_id, timeout=20.0, on_ready=lambda state: None)
except NexusSessionError as error:
    assert sys.argv[2] != "inspection interrupted"
    assert "environment probe failed" in str(error), error
except CancelledError as error:
    assert error is interruption and "environment probe failed" in "\\n".join(error.__notes__)
    assert host.host_status(host_id)["shutdown_outcome"] == "discarded"
else:
    raise AssertionError("startup unexpectedly succeeded")
assert find_database_owner(sys.argv[1]) is None
handle = DatabaseHandle.open(sys.argv[1], options=DatabaseOpenOptions(keepalive=300.0))
shutdown_fixture_worker(handle, save=False, timeout=20.0)
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(database), storage],
        cwd=Path(__file__).resolve().parents[1],
        env=idac_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr or result.stdout


@pytest.mark.parametrize(
    "outcome",
    [
        "reply-lost-with-checkpoint",
        "reply-lost-without-checkpoint",
        "still-owned",
        "invalid-reply",
        "invalid-status",
        "crash",
        "partial",
    ],
)
def test_startup_verifies_discard_without_a_valid_reply(startup_worker, monkeypatch, outcome) -> None:
    from http.client import BadStatusLine, ResponseNotReady

    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    confirmed = outcome == "reply-lost-with-checkpoint"
    if confirmed:
        database.write_bytes(b"existing checkpoint")

    def shutdown(*, save):
        assert save is False
        worker.running = outcome == "still-owned"
        if outcome == "partial":
            # A remaining IDA component without the .id0 header makes the outcome unknown.
            database.with_suffix(".til").touch()
        if outcome == "invalid-reply":
            raise ida_nexus.NexusConnectionError("invalid shutdown result")
        if outcome == "invalid-status":
            raise ida_nexus.NexusConnectionError("invalid status") from BadStatusLine("malformed")
        if outcome == "crash":
            raise ida_nexus.DatabaseCrashedError(
                "worker crashed", ida_nexus.probe_database_state(worker.instance.idb_path)
            ) from BrokenPipeError()
        raise ida_nexus.NexusConnectionError("shutdown reply was lost") from ResponseNotReady("Idle")

    monkeypatch.setattr(worker, "shutdown_database", shutdown)
    with pytest.raises(NexusSessionError, match="environment probe failed"):
        host._serve(directory.name, timeout=0.1, on_ready=lambda state: None)
    state = host.host_status(directory.name)
    assert state.get("shutdown_outcome") == ("discarded" if confirmed else None)
    assert ("cleanup_error" not in state) is confirmed
    if confirmed:
        assert database.read_bytes() == b"existing checkpoint"
    elif outcome == "reply-lost-without-checkpoint":
        assert "no packed checkpoint to verify" in state["cleanup_error"]
    elif outcome == "partial":
        assert "database state is unknown" in state["cleanup_error"]
    assert worker.save_calls == 0


@pytest.mark.parametrize("discard", [False, True])
@pytest.mark.parametrize("retry_discard", [False, True])
def test_shutdown_retry_verifies_disk_and_preserves_outcome(startup_worker, monkeypatch, discard, retry_discard):
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *args, **kwargs: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    shutdown = worker.shutdown_database

    def interrupted_teardown(*, save):
        result = shutdown(save=save)
        Path(worker.instance.idb_path).with_suffix(".id1").touch()
        return result

    monkeypatch.setattr(worker, "shutdown_database", interrupted_teardown)

    def request_close(_delay):
        state = host.host_status(directory.name)
        assert state["status"] == "ready"
        host._write_state(directory, {**state, "status": "stopping", "discard": discard})

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=time.monotonic, sleep=request_close))
    with pytest.raises(ida_nexus.NexusConnectionError, match="database state is unknown"):
        host._serve(directory.name, timeout=2, on_ready=lambda state: None)
    assert host.host_status(directory.name)["status"] == "failed"
    # The worker is gone. A retry must still wait for the unpacked component to disappear.
    monkeypatch.setattr(ida_nexus, "discover_databases", lambda **kwargs: [])
    with pytest.raises(NexusSessionError, match="database state is unknown"):
        host.stop_host(directory.name, discard=retry_discard)
    database = Path(worker.instance.idb_path)
    database.with_suffix(".id1").unlink()
    if not discard:
        checkpoint = database.rename(database.with_suffix(".checkpoint"))
        with pytest.raises(NexusSessionError, match="database state is missing"):
            host.stop_host(directory.name, discard=retry_discard)
        checkpoint.rename(database)
    if discard and not retry_discard:
        with pytest.raises(NexusSessionError) as rejected:
            host.stop_host(directory.name)
        assert rejected.value.kind == "host_not_saved"
        stopped = host.stop_host(directory.name, discard=True)
    else:
        stopped = host.stop_host(directory.name, discard=retry_discard)
    assert stopped["status"] == "stopped" and stopped["saved"] is (not discard)
    assert "error" not in stopped
    assert worker.save_calls == int(not discard)


def test_owner_restores_signals_when_releasing_lifetime_lock_reports_failure(startup_worker, monkeypatch):
    directory, _ = startup_worker
    signals = (host.signal.SIGHUP, host.signal.SIGTERM, host.signal.SIGINT)
    handlers = dict.fromkeys(signals, host.signal.SIG_DFL)

    def install(signum, handler):
        previous, handlers[signum] = handlers[signum], handler
        return previous

    release = host.HostLock.release

    def release_lock(lock):
        release(lock)
        if lock.path == directory / "lifetime.lock":
            raise OSError("lifetime lock close failed")

    monkeypatch.setattr(host.signal, "getsignal", handlers.__getitem__)
    monkeypatch.setattr(host.signal, "signal", install)
    monkeypatch.setattr(host.HostLock, "release", release_lock)
    with pytest.raises(NexusSessionError, match="environment probe failed") as primary:
        host._serve(directory.name, timeout=0.2, on_ready=lambda _: None)
    assert any("lifetime lock close failed" in note for note in primary.value.__notes__)
    assert all(handlers[signum] == host.signal.SIG_DFL for signum in signals)


@pytest.mark.parametrize("event", ["cancel", "disconnect"])
@pytest.mark.parametrize("during", ["probe", "analysis", "command lock"])
def test_lifecycle_schedules_failed_startup_never_publishes_ready(startup_worker, monkeypatch, event, during):
    directory, worker = startup_worker
    handlers = {}
    callbacks = {}
    notifications = []
    analysis_started = False
    now = 0.0
    contender = host.HostLock(directory / "command.lock")
    if during == "command lock":
        assert contender.acquire()

    def interrupt(phase):
        if phase == during:
            if event == "cancel":
                handlers[host.signal.SIGTERM](host.signal.SIGTERM, None)
            else:
                callbacks["disconnect"](worker, "lease lost")

    def open_worker(path, *, options, on_disconnect):
        callbacks["disconnect"] = on_disconnect
        return worker

    def probe(*args, **kwargs):
        interrupt("probe")
        return {}

    def analysis(**kwargs):
        nonlocal analysis_started
        analysis_started = True
        interrupt("analysis")
        return {"complete": True}

    def wake(delay):
        nonlocal now
        now += delay
        interrupt("command lock")

    monkeypatch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
    monkeypatch.setattr(host.signal, "signal", lambda sig, handler: handlers.setdefault(sig, handler))
    monkeypatch.setattr(host, "read_remote_environment", probe)
    monkeypatch.setattr(host, "validate_remote_environment", lambda environment: None)
    monkeypatch.setattr(worker, "wait_autoanalysis", analysis)
    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=wake))
    try:
        with pytest.raises(NexusSessionError) as error:
            host._serve(directory.name, timeout=1, on_ready=notifications.append)
        assert error.value.kind == ("host_start_cancelled" if event == "cancel" else "host_disconnected")
        assert not notifications and worker.save_calls == 0
        assert not worker.running and worker.saved is False
        if during == "probe":
            assert not analysis_started
    finally:
        contender.release()


@pytest.mark.parametrize(
    ("environment", "message", "kind"),
    [
        ({"ida": "9.0"}, "IDA must be", "unsupported_remote_environment"),
        ({"ida_nexus": "999.0.0"}, "ida-nexus version mismatch", "nexus_version_mismatch"),
    ],
)
def test_incompatible_host_reports_requirement_before_waiting_for_analysis(
    startup_worker, monkeypatch, environment, message, kind
):
    directory, worker = startup_worker
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: environment)

    def stalled_analysis(**kwargs):
        raise TimeoutError("analysis timed out")

    monkeypatch.setattr(worker, "wait_autoanalysis", stalled_analysis)
    with pytest.raises(NexusSessionError, match=message) as error:
        host._serve(directory.name, timeout=1, on_ready=lambda _: pytest.fail("unexpected READY"))
    assert error.value.kind == kind
    assert not worker.running and worker.saved is False


@pytest.mark.parametrize("reply", [{"saved": True}, {"saved": True, "idb_path": "/other.i64"}])
def test_owner_requires_a_checkpoint_for_its_own_database(startup_worker, monkeypatch, reply):
    directory, worker = startup_worker
    database = Path(worker.instance.idb_path)
    database.write_bytes(b"previous checkpoint")
    now = 0.0

    def advance(_delay):
        nonlocal now
        now += 10
        assert now < 50

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    monkeypatch.setattr(host, "read_remote_environment", lambda *a, **kw: {})
    monkeypatch.setattr(host, "validate_remote_environment", lambda env: None)
    monkeypatch.setattr(worker, "save_database", lambda: reply)
    host._serve(directory.name, timeout=1, on_ready=lambda _: None)
    with pytest.raises(NexusSessionError) as failure:
        host.stop_host(directory.name)
    assert failure.value.kind == "host_stop_failed"
    assert host.stop_host(directory.name, discard=True)["saved"] is False
    assert database.read_bytes() == b"previous checkpoint"
