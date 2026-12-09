from __future__ import annotations

import hashlib
import json
import os
import signal
import sys
from asyncio import CancelledError
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum
from functools import wraps
from http.client import BadStatusLine, LineTooLong
from importlib import metadata
from itertools import permutations
from pathlib import Path
from typing import Any

import pytest
from hypothesis import example, given
from hypothesis import strategies as st
from ida_nexus import RemoteError
from packaging.version import Version

import idac.nexus as nexus_module
from idac.host import HostLock, _OwnedWorker, _record_path, _write_state, host_status
from idac.host_state import HOST_PROTOCOL_VERSION
from idac.nexus import (
    KEEPALIVE_SECONDS,
    NexusApi,
    NexusSelectionError,
    NexusSession,
    NexusSessionError,
)


class FakeNexusError(RuntimeError):
    pass


class FakeRemoteError(RemoteError, FakeNexusError):
    def __init__(self, operation: str = "broken") -> None:
        super().__init__("execution_failed", "remote operation failed", 400, {"operation": operation})


class FakeTimeoutError(RemoteError, FakeNexusError):
    def __init__(self, message: str = "operation timed out") -> None:
        super().__init__("operation_timeout", message, 408, {"kind": "remote_module"})


class FakeState(Enum):
    READY = "ready"
    BLOCKED = "blocked"
    DEAD = "dead"


@dataclass(frozen=True)
class FakeInstance:
    record_id: str
    backend: str
    pid: int = 123
    idb_path: str = "/tmp/sample.i64"
    exe_path: str = "/tmp/sample"
    managed: bool = True
    started_at: float = 42.0


@dataclass(frozen=True)
class FakeDiscovered:
    instance: FakeInstance
    state: FakeState = FakeState.READY
    detail: str | None = None


class FakeOptions:
    def __init__(self, **values: object) -> None:
        self.values = values


def worker_rpc(method):
    """An interrupted reply can leave this connection unusable while its lease is still live."""

    @wraps(method)
    def request(handle, *args, **kwargs):
        if handle.reply_pending:
            raise FakeNexusError("previous RPC was interrupted while awaiting its reply")
        try:
            return method(handle, *args, **kwargs)
        except BaseException as exc:
            if not isinstance(exc, Exception):
                handle.reply_pending = True
            raise

    return request


class FakeHandle:
    def __init__(self, instance: FakeInstance) -> None:
        self.instance = instance
        self.launch_id: str | None = None
        self.connected = True
        self.reply_pending = False
        self.wait_calls: list[float | None] = []
        self.save_calls = 0
        self.close_calls = 0
        self.wait_error: BaseException | None = None
        self.probe_error: BaseException | None = None
        self.wait_result: dict[str, object] = {"status": "complete", "complete": True}
        self.python_result: dict[str, object] = {"result": 7, "stdout": "hello\n", "stderr": ""}
        self.python_error: BaseException | None = None
        self.save_error: BaseException | None = None
        self.shutdown_error: BaseException | None = None
        self.close_error: BaseException | None = None
        self.shutdown_observer: Callable[[FakeInstance, bool], None] | None = None
        self.save_result: dict[str, object] = {"saved": True, "idb_path": self.instance.idb_path}
        self.remote_environment: dict[str, object] = {
            "ida_nexus": metadata.version("ida-nexus"),
            "ida_domain": metadata.version("ida-domain"),
            "ida": "9.4",
            "python": "3.11.9",
        }

    @worker_rpc
    def wait_autoanalysis(self, timeout: float | None = None) -> dict[str, object]:
        self.wait_calls.append(timeout)
        if self.wait_error is not None:
            raise self.wait_error
        return dict(self.wait_result)

    @worker_rpc
    def execute_python(
        self,
        code: str,
        timeout: float | None = None,
        *,
        operation_id: str | None = None,
        operation_label: str | None = None,
        persist_globals: bool = False,
        filename: str | None = None,
    ) -> dict[str, object]:
        if "importlib.metadata.version" in code and "idaapi.get_kernel_version" in code:
            if self.probe_error is not None:
                raise self.probe_error
            return {
                "result": {**self.remote_environment, "idac_launch_id": self.launch_id},
                "stdout": "",
                "stderr": "",
            }
        if self.python_error is not None:
            raise self.python_error
        if "IDAC_LAUNCH_ID" in code:
            return {"result": self.launch_id}
        return self.python_result.copy()

    @worker_rpc
    def save_database(self) -> dict[str, object]:
        self.save_calls += 1
        if self.save_error is not None:
            raise self.save_error
        return dict(self.save_result)

    @worker_rpc
    def shutdown_database(self, *, save: bool = True) -> dict[str, object]:
        if self.shutdown_observer is not None:
            self.shutdown_observer(self.instance, save)
        if self.shutdown_error is not None:
            raise self.shutdown_error
        return {"shutting_down": True, "save": save}

    def close(self, *, wait_for_database: bool = False, timeout: float = 305.0) -> None:
        self.close_calls += 1
        if self.close_error is not None:
            raise self.close_error


@dataclass
class FakeRuntime:
    discovered: list[FakeDiscovered] = field(default_factory=list)
    open_handle: FakeHandle | None = None
    reuse_on_open: bool = False
    attached_handle: FakeHandle | None = None
    open_error: BaseException | None = None
    attach_error: BaseException | None = None
    dispatch_errors: dict[str, BaseException] = field(default_factory=dict)
    dispatch_results: dict[str, object] = field(default_factory=dict)
    open_calls: list[tuple[str, FakeOptions]] = field(default_factory=list)
    attach_calls: list[tuple[FakeInstance, float]] = field(default_factory=list)
    discovery_calls: list[float | None] = field(default_factory=list)
    dispatch_calls: list[dict[str, object]] = field(default_factory=list)
    shutdown_requests: list[tuple[FakeInstance, bool]] = field(default_factory=list)
    release_waits: list[tuple[FakeInstance, float | None]] = field(default_factory=list)
    release_wait_result: bool = True


def fake_api(runtime: FakeRuntime) -> NexusApi:
    def observe_shutdowns(handle: FakeHandle) -> FakeHandle:
        handle.shutdown_observer = lambda instance, save: runtime.shutdown_requests.append((instance, save))
        return handle

    class DatabaseHandle:
        @classmethod
        def open(cls, path: str, *, options: FakeOptions) -> FakeHandle:
            runtime.open_calls.append((path, options))
            if runtime.open_error is not None:
                raise runtime.open_error
            assert runtime.open_handle is not None
            if not runtime.reuse_on_open:
                runtime.open_handle.launch_id = options.values["worker_env"]["IDAC_LAUNCH_ID"]
            return observe_shutdowns(runtime.open_handle)

        @classmethod
        def attach(cls, instance: FakeInstance, *, keepalive: float) -> FakeHandle:
            runtime.attach_calls.append((instance, keepalive))
            if runtime.attach_error is not None:
                raise runtime.attach_error
            if runtime.attached_handle is None:
                runtime.attached_handle = FakeHandle(instance)
            if runtime.open_handle is not None and instance == runtime.open_handle.instance:
                runtime.attached_handle.launch_id = runtime.open_handle.launch_id
            return observe_shutdowns(runtime.attached_handle)

    class RemoteModule:
        def __init__(
            self,
            path: str | Path,
            *,
            codec: str,
            operation_label: Any,
        ) -> None:
            pass

        def function(self, *, database: bool, timeout: float | None):
            def bind(declaration):
                assert declaration.__name__ == "dispatch"

                @worker_rpc
                def invoke(
                    handle: FakeHandle,
                    op: str,
                    params: dict[str, object],
                    preview: bool,
                ) -> object:
                    runtime.dispatch_calls.append(
                        {
                            "handle": handle,
                            "op": op,
                            "params": params,
                            "preview": preview,
                            "timeout": timeout,
                        }
                    )
                    error = runtime.dispatch_errors.get(op)
                    if error is not None:
                        raise error
                    return runtime.dispatch_results.get(op, {"op": op, "params": params, "preview": preview})

                return invoke

            return bind

    def discover_databases(timeout: float | None = None) -> list[FakeDiscovered]:
        runtime.discovery_calls.append(timeout)
        return list(runtime.discovered)

    def wait_database_released(instance: FakeInstance, timeout: float | None = None) -> bool:
        runtime.release_waits.append((instance, timeout))
        return runtime.release_wait_result

    return NexusApi(
        DatabaseHandle=DatabaseHandle,
        DatabaseOpenOptions=FakeOptions,
        RemoteModule=RemoteModule,
        InstanceState=FakeState,
        NexusError=FakeNexusError,
        discover_databases=discover_databases,
        wait_database_released=wait_database_released,
        find_database_owner=lambda *args, **kwargs: None,
    )


@pytest.fixture
def remote_module_path(tmp_path: Path) -> Path:
    path = tmp_path / "remote_ops.py"
    path.write_text("def dispatch(db, op, params, preview):\n    return {}\n", encoding="utf-8")
    return path


def assert_equivalent_session_error(actual: NexusSessionError, expected: NexusSessionError) -> None:
    assert (actual.kind, str(actual), actual.status, actual.details) == (
        expected.kind,
        str(expected),
        expected.status,
        expected.details,
    )


def assert_worker_retired_without_save(runtime: FakeRuntime, instance: FakeInstance) -> None:
    assert runtime.shutdown_requests == [(instance, False)]
    assert [released for released, _timeout in runtime.release_waits] == [instance]


@pytest.mark.parametrize("phase", ["attach", "release"])
def test_session_defers_sigint_until_lease_custody_is_settled(monkeypatch, phase):
    instance = FakeInstance("worker", "gui")
    handle = FakeHandle(instance)
    api = fake_api(FakeRuntime(discovered=[FakeDiscovered(instance)], attached_handle=handle))
    session = NexusSession(instance_id=instance.record_id, api=api)
    if phase == "attach":
        attach = api.DatabaseHandle.attach

        def attach_and_interrupt(*args, **options):
            lease = attach(*args, **options)
            signal.raise_signal(signal.SIGINT)
            return lease

        monkeypatch.setattr(api.DatabaseHandle, "attach", staticmethod(attach_and_interrupt))
        with pytest.raises(KeyboardInterrupt):
            _ = session.handle
    else:
        assert session.handle is handle
        close = handle.close

        def interrupt_before_release():
            signal.raise_signal(signal.SIGINT)
            return close()

        monkeypatch.setattr(handle, "close", interrupt_before_release)
        with pytest.raises(KeyboardInterrupt):
            session.close()
    session.close()
    assert handle.close_calls == 1
    assert handle.save_calls == 0


@pytest.mark.parametrize("entry", ["operation", "python"])
@pytest.mark.parametrize(
    "fault",
    [
        "transport",
        "status",
        "header",
        "json",
        "encoding",
        "rpc_envelope",
        "worker_serialization",
        "worker_internal",
        "missing_error_code",
        "client_output",
    ],
)
def test_unusable_mutation_reply_discards_without_checkpoint(tmp_path, entry, fault):
    import ida_nexus

    database = tmp_path / "sample.i64"
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    handle, recovery = FakeHandle(instance), FakeHandle(instance)
    connection_causes = {
        "transport": BrokenPipeError("connection broke"),
        "status": BadStatusLine("invalid HTTP status"),
        "header": LineTooLong("header line"),
        "json": json.JSONDecodeError("invalid JSON", "", 0),
        "encoding": UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte"),
        "rpc_envelope": None,
    }
    lost: Exception
    remote_codes = {
        "worker_serialization": ("invalid_result", 500),
        "worker_internal": ("internal_error", 500),
        "missing_error_code": ("remote_error", 400),
    }
    if fault in remote_codes:
        code, status = remote_codes[fault]
        lost = ida_nexus.RemoteError(code, "mutation reply unavailable", status)
    elif fault == "client_output":
        lost = BrokenPipeError("mutation reply unavailable")
    else:
        lost = ida_nexus.NexusConnectionError("mutation reply unavailable")
        lost.__cause__ = connection_causes[fault]
    runtime = FakeRuntime(open_handle=handle, attached_handle=recovery, dispatch_errors={"comment_set": lost})
    handle.python_error = lost
    api = replace(fake_api(runtime), NexusError=ida_nexus.NexusError)
    session = NexusSession(str(database), api=api)

    error_type = BrokenPipeError if fault == "client_output" else NexusSessionError
    with pytest.raises(error_type, match="mutation reply unavailable") as first:
        if entry == "python":
            session.execute_python("pass")
        else:
            session.execute_operation("comment_set", {})
    with pytest.raises(error_type) as followup:
        session.execute_operation("database_info", {})
    assert followup.value is first.value
    session.close()
    assert handle.save_calls == recovery.save_calls == 0
    assert handle.close_calls == recovery.close_calls == 1
    assert_worker_retired_without_save(runtime, instance)


@pytest.mark.parametrize("entry", ["operation", "python"])
def test_wrong_mutation_result_shape_preserves_the_prior_checkpoint(tmp_path, entry):
    instance = FakeInstance("worker", "idalib", idb_path=str(tmp_path / "sample.i64"))
    handle = FakeHandle(instance)
    handle.python_result = {"stdout": "", "stderr": ""}
    runtime = FakeRuntime(open_handle=handle, dispatch_results={"comment_set": None})
    session = NexusSession(instance.idb_path, api=fake_api(runtime))
    session.execute_operation("name_set", {})

    with pytest.raises(NexusSessionError, match=r"invalid .* result") as first:
        if entry == "python":
            session.execute_python("pass")
        else:
            session.execute_operation("comment_set", {})
    with pytest.raises(NexusSessionError) as followup:
        session.save_database()
    assert followup.value is first.value
    session.close()

    assert handle.save_calls == 1
    assert_worker_retired_without_save(runtime, instance)


def test_cli_rejects_invalid_python_result_before_checkpoint(tmp_path, monkeypatch, capsys):
    from idac.cli import main

    database = tmp_path / "sample.i64"
    database.touch()
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    handle = FakeHandle(instance)
    handle.python_result["result"] = {"result": 7}
    runtime = FakeRuntime(open_handle=handle)
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path / "nexus"))
    monkeypatch.setattr(nexus_module, "load_nexus_api", lambda: fake_api(runtime))

    assert main(["py", "exec", "-c", str(database), "--code", "result = 7"]) == 1

    assert "invalid Python result" in capsys.readouterr().err
    assert handle.save_calls == 0
    assert_worker_retired_without_save(runtime, instance)


def reader_schedules():
    for hosted in (False, True):
        events = ("B-open", "B-close", "A-read")
        if hosted:
            events += ("owner-exits",)
        for trace in permutations(events):
            if trace.index("B-open") < trace.index("B-close"):
                mode = "hosted" if hosted else "standalone"
                yield pytest.param(hosted, trace, id=f"{mode}-{'_'.join(trace)}")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize(("hosted", "trace"), tuple(reader_schedules()))
@pytest.mark.parametrize("outcome", ["success", "probe-timeout", "read-interrupted"])
@pytest.mark.parametrize("backend", ["idalib", "idat"])
def test_lifecycle_schedules_readers(tmp_path, monkeypatch, hosted, trace, outcome, backend):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    instance = FakeInstance("borrowed", backend)
    a_handle, b_handle = FakeHandle(instance), FakeHandle(instance)
    a = FakeRuntime(discovered=[FakeDiscovered(instance)], attached_handle=a_handle)
    b = FakeRuntime(discovered=[FakeDiscovered(instance)], attached_handle=b_handle)
    if outcome == "probe-timeout":
        a_handle.probe_error = FakeTimeoutError()
    if outcome == "read-interrupted":
        a.dispatch_errors["database_info"] = KeyboardInterrupt()

    directory = tmp_path / "idac-hosts" / ("a" * 32)
    owner = HostLock(directory / "lifetime.lock")
    if hosted:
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
        _OwnedWorker(instance.record_id, directory).register()
        assert owner.acquire()

    owner_exited = False
    b_admitted = False
    a_allowed = b_allowed = False
    try:
        with NexusSession(instance_id=instance.record_id, api=fake_api(b), timeout=0.001) as client_b:
            for event in trace:
                if event == "owner-exits":
                    owner.release()
                    owner_exited = True
                elif event == "B-open":
                    if owner_exited:
                        with pytest.raises(NexusSessionError) as raised:
                            client_b.execute_operation("database_info", {})
                        assert raised.value.kind == "host_dead"
                    else:
                        b_allowed = True
                        client_b.execute_operation("database_info", {})
                        b_admitted = True
                elif event == "B-close":
                    client_b.close()
                    b_admitted = False
                else:
                    with NexusSession(instance_id=instance.record_id, api=fake_api(a), timeout=0.001) as client_a:
                        blocked = set()
                        if hosted and b_admitted:
                            blocked.add("host_busy")
                        if owner_exited:
                            blocked.add("host_dead")
                        a_allowed = not blocked
                        if blocked or outcome == "probe-timeout":
                            with pytest.raises(NexusSessionError) as raised:
                                client_a.execute_operation("database_info", {})
                            assert raised.value.kind in (blocked or {"operation_timeout"})
                        elif outcome == "read-interrupted":
                            with pytest.raises(KeyboardInterrupt):
                                client_a.execute_operation("database_info", {})
                        else:
                            client_a.execute_operation("database_info", {})
                if hosted:
                    expected_status = "dead" if owner_exited else "busy" if b_admitted else "ready"
                    assert host_status(directory.name)["status"] == expected_status, event
                assert not a.shutdown_requests and not b.shutdown_requests, event
                assert a_handle.save_calls == b_handle.save_calls == 0, event
        # A rejected client must not briefly acquire a lease while the owner is draining.
        assert a_handle.close_calls == len(a.attach_calls) == int(a_allowed)
        assert b_handle.close_calls == len(b.attach_calls) == int(b_allowed)
        assert len(a.dispatch_calls) == int(a_allowed and outcome != "probe-timeout")
        assert len(b.dispatch_calls) == int(b_allowed)
    finally:
        owner.release()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize("lease_release_fails", [False, True])
def test_incompatible_hosted_client_only_requires_recovery_if_lease_release_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, remote_module_path: Path, lease_release_fails: bool
) -> None:
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    directory = tmp_path / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    _write_state(
        directory,
        {
            "host_id": directory.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300.0,
            "idle_deadline": 42,
        },
    )
    instance = FakeInstance("hosted-worker", "idalib")
    _OwnedWorker(instance.record_id, directory).register()
    handle = FakeHandle(instance)
    handle.remote_environment["ida_nexus"] = "0.0.0"
    if lease_release_fails:
        handle.close_error = FakeNexusError("lease release failed")
    runtime = FakeRuntime(discovered=[FakeDiscovered(instance)], attached_handle=handle)

    owner = HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    try:
        with (
            NexusSession(
                instance_id=instance.record_id, api=fake_api(runtime), remote_module_path=remote_module_path
            ) as session,
            pytest.raises(NexusSessionError, match="ida-nexus"),
        ):
            session.execute_operation("database_info", {})
        assert host_status(directory.name)["status"] == ("recovery_required" if lease_release_fails else "ready")
        assert handle.close_calls == 1
        assert not runtime.dispatch_calls and not runtime.shutdown_requests
        if not lease_release_fails:
            handle.remote_environment["ida_nexus"] = metadata.version("ida-nexus")
            with NexusSession(
                instance_id=instance.record_id, api=fake_api(runtime), remote_module_path=remote_module_path
            ) as compatible:
                compatible.execute_operation("database_info", {})
            assert [call["op"] for call in runtime.dispatch_calls] == ["database_info"]
    finally:
        owner.release()


@pytest.mark.parametrize("backend", ["idalib", "idat"])
@pytest.mark.parametrize(
    "selection", ["instance", "only-ready", "reused-tagged", "reused-untagged", "reused-unreachable"]
)
@pytest.mark.parametrize("failure", ["compatibility", "analysis-interrupted", "probe-interrupted"])
def test_rejected_read_releases_only_its_lease(backend, selection, failure):
    instance = FakeInstance("existing-worker", backend)
    handle = FakeHandle(instance)
    if selection == "reused-tagged":
        handle.launch_id = "created-by-another-client"
    attached = FakeHandle(instance) if selection.startswith("reused-") else handle
    if selection == "reused-unreachable":
        attached.python_error = FakeRemoteError("identity read failed")
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(instance)], attached_handle=attached, open_handle=handle, reuse_on_open=True
    )
    if failure == "compatibility":
        handle.remote_environment["ida_domain"] = "0.0"
        error = NexusSessionError
    elif failure == "analysis-interrupted":
        handle.wait_error = KeyboardInterrupt()
        error = KeyboardInterrupt
    else:
        handle.probe_error = KeyboardInterrupt()
        error = KeyboardInterrupt
    session = NexusSession(
        locator=instance.exe_path if selection.startswith("reused-") else None,
        instance_id=instance.record_id if selection == "instance" else None,
        api=fake_api(runtime),
    )
    with pytest.raises(error) as raised, session:
        session.execute_operation("database_info", {})
    if failure == "compatibility":
        assert raised.value.kind == "unsupported_remote_environment"
    if selection == "reused-unreachable" and failure == "probe-interrupted":
        assert any("remote operation failed" in note for note in raised.value.__notes__)
    assert not runtime.dispatch_calls
    assert not runtime.shutdown_requests
    assert handle.save_calls == 0
    assert handle.close_calls == 1


@pytest.mark.parametrize("backend", ["idalib", "idat"])
@pytest.mark.parametrize(("timeout", "expected_timeout"), [(None, 600.0), (12, 12.0)])
def test_headless_session_reuses_one_handle_waits_for_analysis_and_saves_mutations(
    remote_module_path: Path, backend: str, timeout: float | None, expected_timeout: float
) -> None:
    instance = FakeInstance("worker-1", backend)
    handle = FakeHandle(instance)
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        timeout=timeout,
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    assert session.execute_operation("function_list", {"limit": 2}) == {
        "op": "function_list",
        "params": {"limit": 2},
        "preview": False,
    }
    session.execute_operation(
        "name_set",
        {"address": "0x401000", "name": "entry"},
        operation_label="idac: name set",
    )
    session.close()

    assert len(runtime.open_calls) == 1
    path, options = runtime.open_calls[0]
    assert path == "/tmp/sample.i64"
    assert options.values["keepalive"] == KEEPALIVE_SECONDS
    assert options.values["auto_analysis"] is True
    assert options.values["startup_timeout"] == expected_timeout
    assert handle.wait_calls == [expected_timeout]
    assert [call["timeout"] for call in runtime.dispatch_calls] == [expected_timeout, expected_timeout]
    assert handle.save_calls == 1
    assert handle.close_calls == 1


def test_exact_gui_instance_is_attached_without_analysis_or_automatic_save(
    remote_module_path: Path,
) -> None:
    instance = FakeInstance("gui-1", "gui", managed=False)
    handle = FakeHandle(instance)
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(instance)],
        attached_handle=handle,
    )

    with NexusSession(
        instance_id="gui-1",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    ) as session:
        session.execute_operation("comment_set", {})

    assert runtime.attach_calls == [(instance, KEEPALIVE_SECONDS)]
    assert handle.wait_calls == []
    assert handle.save_calls == 0
    assert handle.close_calls == 1


def test_failed_gui_preview_is_not_saved_and_reports_uncertain_in_memory_state(
    remote_module_path: Path,
) -> None:
    instance = FakeInstance("gui-1", "gui", managed=False)
    handle = FakeHandle(instance)
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(instance)],
        attached_handle=handle,
        dispatch_errors={"comment_set": FakeRemoteError("comment_set")},
    )

    with (
        pytest.raises(NexusSessionError) as caught,
        NexusSession(
            instance_id="gui-1",
            api=fake_api(runtime),
            remote_module_path=remote_module_path,
        ) as session,
    ):
        session.execute_operation("comment_set", {}, preview=True)

    assert any("unsaved in-memory changes" in note for note in caught.value.__notes__)
    assert handle.save_calls == 0
    assert runtime.shutdown_requests == []
    assert handle.close_calls == 1


def test_failed_mutation_restore_blocks_further_gui_requests() -> None:
    instance = FakeInstance("gui-1", "gui", managed=False)
    handle = FakeHandle(instance)
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(instance)],
        attached_handle=handle,
        dispatch_results={"comment_set": {"idac_restore_failed": "rollback failed", "traceback": "recovery detail"}},
    )

    with NexusSession(instance_id=instance.record_id, api=fake_api(runtime)) as session:
        with pytest.raises(NexusSessionError, match="rollback failed") as first:
            session.execute_operation("comment_set", {})
        with pytest.raises(NexusSessionError) as followup:
            session.save_database()

    assert first.value.kind == "restore_failed"
    assert first.value.details == {"traceback": "recovery detail"}
    assert followup.value is first.value
    assert handle.save_calls == 0
    assert handle.close_calls == 1


def test_omitted_context_selects_the_only_ready_instance() -> None:
    ready = FakeInstance("ready", "gui")
    blocked = FakeInstance("blocked", "idalib")
    runtime = FakeRuntime(
        discovered=[
            FakeDiscovered(blocked, FakeState.BLOCKED, "protocol mismatch"),
            FakeDiscovered(ready),
        ]
    )
    session = NexusSession(api=fake_api(runtime))

    assert session.handle.instance.record_id == ready.record_id
    assert runtime.attach_calls == [(ready, KEEPALIVE_SECONDS)]
    session.close()


@pytest.mark.parametrize(
    ("discovered", "instance_id", "kind"),
    [
        ([], None, "no_ready_instance"),
        (
            [
                FakeDiscovered(FakeInstance("one", "gui")),
                FakeDiscovered(FakeInstance("two", "idalib")),
            ],
            None,
            "ambiguous_instance",
        ),
        (
            [FakeDiscovered(FakeInstance("blocked", "gui"), FakeState.BLOCKED, "old protocol")],
            "blocked",
            "instance_not_ready",
        ),
        ([FakeDiscovered(FakeInstance("one", "gui"))], "missing", "instance_not_found"),
    ],
)
def test_context_selection_fails_closed(
    discovered: list[FakeDiscovered],
    instance_id: str | None,
    kind: str,
) -> None:
    runtime = FakeRuntime(discovered=discovered)
    session = NexusSession(instance_id=instance_id, api=fake_api(runtime))

    with pytest.raises(NexusSelectionError) as caught:
        _ = session.handle

    assert caught.value.kind == kind
    assert runtime.attach_calls == []


@pytest.mark.parametrize("instance_id", ["shared", None])
@pytest.mark.parametrize(
    "states",
    [(FakeState.READY, FakeState.READY), (FakeState.READY, FakeState.BLOCKED), (FakeState.BLOCKED, FakeState.READY)],
)
def test_duplicate_record_id_never_authorizes_attachment(instance_id, states) -> None:
    runtime = FakeRuntime(
        discovered=[
            FakeDiscovered(FakeInstance("shared", backend), state)
            for backend, state in zip(("gui", "idalib"), states, strict=True)
        ]
    )
    session = NexusSession(instance_id=instance_id, api=fake_api(runtime))
    with pytest.raises(NexusSelectionError) as caught:
        _ = session.handle
    assert caught.value.kind == "ambiguous_instance"
    assert runtime.attach_calls == []


def test_preview_mutation_does_not_mark_headless_session_dirty(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    receipt = {"preview": True, "persisted": False, "preview_mode": "rollback", "before": {}, "after": {}, "result": {}}
    runtime = FakeRuntime(open_handle=handle, dispatch_results={"name_set": receipt})
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    session.execute_operation("name_set", {}, preview=True)
    session.close()

    assert handle.save_calls == 0
    assert runtime.shutdown_requests == []


@pytest.mark.parametrize(
    ("backend", "fault"), [("idalib", "dispatch"), ("idat", "dispatch"), ("idalib", "missing receipt")]
)
def test_failed_preview_poisons_and_discards_headless_session(
    remote_module_path: Path, backend: str, fault: str
) -> None:
    handle = FakeHandle(FakeInstance("worker", backend))
    runtime = FakeRuntime(open_handle=handle)
    if fault == "dispatch":
        runtime.dispatch_errors["comment_set"] = FakeRemoteError("comment_set")
    else:
        runtime.dispatch_results["comment_set"] = {"changed": True}
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    with pytest.raises(NexusSessionError) as caught:
        session.execute_operation("comment_set", {}, preview=True)
    with pytest.raises(NexusSessionError) as repeated:
        session.execute_operation("database_info", {})
    session.close()

    assert_equivalent_session_error(repeated.value, caught.value)
    assert len(runtime.dispatch_calls) == 1
    assert handle.save_calls == 0
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_failed_preview_checkpoints_prior_headless_mutations_before_discard(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(
        open_handle=handle,
        dispatch_errors={"comment_set": FakeRemoteError("comment_set")},
    )
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    session.execute_operation("name_set", {})
    with pytest.raises(NexusSessionError):
        session.execute_operation("comment_set", {}, preview=True)
    session.close()

    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_failed_prepreview_checkpoint_is_terminal_and_not_retried(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    session.execute_operation("name_set", {})
    handle.save_error = FakeRemoteError("save_database")
    with pytest.raises(NexusSessionError) as caught:
        session.execute_operation("comment_set", {}, preview=True)
    with pytest.raises(NexusSessionError) as repeated:
        session.execute_operation("database_info", {})
    with pytest.raises(NexusSessionError) as close_error:
        session.close()

    assert_equivalent_session_error(repeated.value, caught.value)
    assert_equivalent_session_error(close_error.value, caught.value)
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert [call["op"] for call in runtime.dispatch_calls] == ["name_set"]
    assert_worker_retired_without_save(runtime, handle.instance)


@pytest.mark.parametrize("cancel", [KeyboardInterrupt, SystemExit, CancelledError])
@pytest.mark.parametrize("request_kind", ["read", "mutation", "python"])
def test_local_cancellation_ends_session(remote_module_path, cancel, request_kind):
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    interrupt = cancel("caller stopped")
    op = "database_info" if request_kind == "read" else "comment_set"
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    with pytest.raises(cancel) as caught:
        if request_kind == "python":
            handle.python_error = interrupt
            session.execute_python("result = 7")
        else:
            runtime.dispatch_errors[op] = interrupt
            session.execute_operation(op, {})
    with pytest.raises(cancel) as repeated:
        session.execute_operation("database_info", {})
    session.close()

    assert repeated.value is caught.value is interrupt
    assert handle.save_calls == 0
    assert handle.close_calls == 1
    if request_kind == "read":
        assert not runtime.shutdown_requests
    else:
        assert_worker_retired_without_save(runtime, handle.instance)


def test_discard_timeout_remains_visible_on_the_primary_operation_error(
    remote_module_path: Path,
) -> None:
    instance = FakeInstance("worker", "idalib")
    handle = FakeHandle(instance)
    runtime = FakeRuntime(
        open_handle=handle,
        dispatch_errors={"comment_set": FakeRemoteError("comment_set")},
        release_wait_result=False,
    )

    with (
        pytest.raises(NexusSessionError) as caught,
        NexusSession(
            "/tmp/sample.i64",
            api=fake_api(runtime),
            remote_module_path=remote_module_path,
        ) as session,
    ):
        session.execute_operation("comment_set", {}, preview=True)

    assert caught.value.kind == "execution_failed"
    assert any("did not terminate" in note for note in caught.value.__notes__)
    assert handle.save_calls == 0
    assert_worker_retired_without_save(runtime, instance)


@pytest.mark.parametrize("failure", ["probe", "autoanalysis"])
def test_interrupt_during_headless_initialization_discards_worker(failure) -> None:
    instance = FakeInstance("worker", "idalib")
    handle = FakeHandle(instance)

    class QueuedRecovery(FakeHandle):
        def execute_python(self, code, timeout=None, **kwargs):
            # The lost request still occupies the worker for another 12 seconds.
            if timeout is not None and timeout < 12:
                raise FakeTimeoutError("recovery request timed out in the worker queue")
            return super().execute_python(code, timeout=timeout, **kwargs)

    if failure == "probe":
        handle.probe_error = KeyboardInterrupt()
    else:
        handle.wait_error = KeyboardInterrupt()
    runtime = FakeRuntime(open_handle=handle, attached_handle=QueuedRecovery(instance))
    session = NexusSession("/tmp/sample.i64", timeout=3, api=fake_api(runtime))

    with pytest.raises(KeyboardInterrupt):
        _ = session.handle
    session.close()

    assert handle.close_calls == 1
    assert handle.save_calls == 0
    assert_worker_retired_without_save(runtime, instance)


def test_failed_transactional_mutation_does_not_mark_headless_session_dirty(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(
        open_handle=handle,
        dispatch_results={"type_declare": {"success": False, "errors": 1}},
    )
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    assert session.execute_operation("type_declare", {}) == {"success": False, "errors": 1}
    session.close()

    assert handle.save_calls == 0


def test_prior_successful_mutation_is_saved_when_later_operation_fails(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(
        open_handle=handle,
        dispatch_errors={"comment_set": FakeRemoteError("comment_set")},
    )

    saves_before_close = []
    with (
        pytest.raises(NexusSessionError, match="remote operation failed") as caught,
        NexusSession(
            "/tmp/sample.i64",
            api=fake_api(runtime),
            remote_module_path=remote_module_path,
        ) as session,
    ):
        session.execute_operation("name_set", {})
        try:
            session.execute_operation("comment_set", {})
        finally:
            saves_before_close.append(handle.save_calls)

    assert saves_before_close == [1]

    assert caught.value.kind == "execution_failed"
    assert caught.value.status == 400
    assert caught.value.details == {"operation": "comment_set"}
    assert handle.save_calls >= 1
    assert handle.close_calls == 1


def test_timed_out_mutation_is_treated_as_uncertain_and_saved_before_release(
    remote_module_path: Path,
) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(
        open_handle=handle,
        dispatch_errors={"name_set": FakeTimeoutError()},
    )
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )

    with pytest.raises(NexusSessionError) as caught:
        session.execute_operation("name_set", {}, operation_label="idac: timed rename")
    session.close()

    assert caught.value.kind == "operation_timeout"
    assert caught.value.status == 408
    assert handle.save_calls == 1
    assert handle.close_calls == 1


def test_explicit_save_normalizes_result_and_prevents_resave() -> None:
    instance = FakeInstance("worker", "idalib")
    handle = FakeHandle(instance)
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    result = session.execute_python("result = 7")
    saved = session.save_database()
    session.close()

    assert result == {"result": 7, "stdout": "hello\n", "stderr": ""}
    assert saved == {"saved": True, "path": instance.idb_path}
    assert handle.save_calls == 1
    assert handle.close_calls == 1


@pytest.mark.parametrize(
    ("backend", "destination", "accepted"),
    [("idalib", "alias", True), ("idalib", "other", False), ("gui", "other", True)],
)
def test_save_acknowledgement_identifies_the_checkpoint(tmp_path, backend, destination, accepted):
    database = tmp_path / "original.i64"
    database.touch()
    reported = tmp_path / f"{destination}.i64"
    if destination == "alias":
        reported.symlink_to(database)
    else:
        reported.touch()
    instance = FakeInstance("selected", backend, idb_path=str(database))
    handle = FakeHandle(instance)
    handle.save_result = {"saved": True, "idb_path": str(reported)}
    runtime = FakeRuntime(open_handle=handle)
    if accepted:
        with NexusSession(database, api=fake_api(runtime)) as session:
            assert session.save_database()["path"] == str(reported)
    else:
        with pytest.raises(NexusSessionError) as failure, NexusSession(database, api=fake_api(runtime)) as session:
            session.save_database()
        assert failure.value.kind == "save_failed"
        assert_worker_retired_without_save(runtime, instance)
    assert handle.save_calls == 1


def test_final_save_failure_discards_headless_worker_without_retry(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.save_error = FakeRemoteError()
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )
    session.execute_operation("name_set", {})

    with pytest.raises(NexusSessionError) as caught:
        session.close()
    session.close()

    assert caught.value.kind == "execution_failed"
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_interrupted_final_save_discards_headless_worker(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    interrupt = KeyboardInterrupt()
    handle.save_error = interrupt
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )
    session.execute_operation("name_set", {})

    with pytest.raises(KeyboardInterrupt) as caught:
        session.close()

    assert caught.value.args == interrupt.args
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_explicit_save_failure_is_terminal_and_is_not_retried(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.save_error = FakeRemoteError("save_database")
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )
    session.execute_operation("name_set", {})

    with pytest.raises(NexusSessionError, match="remote operation failed") as save_error:
        session.save_database()
    with pytest.raises(NexusSessionError) as terminal_error:
        session.execute_operation("function_list", {})
    with pytest.raises(NexusSessionError) as close_error:
        session.close()

    assert_equivalent_session_error(terminal_error.value, save_error.value)
    assert_equivalent_session_error(close_error.value, save_error.value)
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert [call["op"] for call in runtime.dispatch_calls] == ["name_set"]
    assert_worker_retired_without_save(runtime, handle.instance)


def test_malformed_save_response_is_terminal_and_is_not_retried(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.save_result = {"saved": False}
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )
    session.execute_operation("name_set", {})

    with pytest.raises(NexusSessionError, match="did not confirm") as save_error:
        session.save_database()
    with pytest.raises(NexusSessionError) as close_error:
        session.close()

    assert save_error.value.kind == "save_failed"
    assert_equivalent_session_error(close_error.value, save_error.value)
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert [call["op"] for call in runtime.dispatch_calls] == ["name_set"]
    assert_worker_retired_without_save(runtime, handle.instance)


def test_save_failure_remains_primary_when_lease_release_also_fails(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.save_error = FakeRemoteError("save_database")
    handle.close_error = FakeNexusError("lease release failed")
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession(
        "/tmp/sample.i64",
        api=fake_api(runtime),
        remote_module_path=remote_module_path,
    )
    session.execute_operation("name_set", {})

    with pytest.raises(NexusSessionError) as caught:
        session.close()

    assert caught.value.kind == "execution_failed"
    assert caught.value.details == {"operation": "save_database"}
    assert any("lease release failed" in note for note in caught.value.__notes__)
    assert handle.save_calls == 1
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_body_error_remains_primary_when_session_finalization_fails(remote_module_path: Path) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.save_error = FakeRemoteError("save_database")
    runtime = FakeRuntime(open_handle=handle)

    with (
        pytest.raises(ValueError, match="handler failed") as caught,
        NexusSession(
            "/tmp/sample.i64",
            api=fake_api(runtime),
            remote_module_path=remote_module_path,
        ) as session,
    ):
        session.execute_operation("name_set", {})
        raise ValueError("handler failed")

    assert any("remote operation failed" in note for note in caught.value.__notes__)
    assert handle.save_calls == 1
    assert handle.close_calls == 1


def test_failed_python_attempt_is_checkpointed_before_headless_release() -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.python_error = FakeRemoteError("py_exec")
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    with pytest.raises(NexusSessionError, match="remote operation failed"):
        session.execute_python("raise RuntimeError('after a possible mutation')")
    session.close()

    assert handle.save_calls == 1
    assert handle.close_calls == 1


def test_open_error_is_translated_without_retry_or_fallback() -> None:
    runtime = FakeRuntime(open_error=FakeRemoteError())
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    with pytest.raises(NexusSessionError) as caught:
        _ = session.handle
    with pytest.raises(NexusSessionError) as repeated:
        _ = session.handle

    assert caught.value.kind == "execution_failed"
    assert_equivalent_session_error(repeated.value, caught.value)
    assert len(runtime.open_calls) == 1
    assert runtime.attach_calls == []


def test_worker_version_failure_surfaces_the_requirement_and_preserves_output() -> None:
    output = (
        "idalib worker launcher 26692 exited with status 1\n\n"
        "<frozen site>: RuntimeWarning: Unexpected value in sys.prefix\n"
        "[ida-nexus] IDA Nexus requires IDA 9.4 or newer\n"
    )
    runtime = FakeRuntime(open_error=FakeNexusError(output))
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))
    with pytest.raises(NexusSessionError) as caught:
        _ = session.handle
    assert str(caught.value) == "IDA Nexus requires IDA 9.4 or newer"
    assert caught.value.details["worker_output"] == output.strip()
    assert len(runtime.open_calls) == 1


def test_attach_error_is_terminal_without_retry_or_target_fallback() -> None:
    selected = FakeInstance("gui", "gui", managed=False)
    fallback = FakeInstance("other", "gui", managed=False)
    runtime = FakeRuntime(
        discovered=[FakeDiscovered(selected), FakeDiscovered(fallback)],
        attach_error=FakeRemoteError("attach"),
    )
    session = NexusSession(instance_id="gui", api=fake_api(runtime))

    with pytest.raises(NexusSessionError) as caught:
        _ = session.handle
    with pytest.raises(NexusSessionError) as repeated:
        _ = session.handle

    assert caught.value.kind == "execution_failed"
    assert_equivalent_session_error(repeated.value, caught.value)
    assert runtime.attach_calls == [(selected, KEEPALIVE_SECONDS)]


def test_analysis_failure_discards_the_new_headless_worker() -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.wait_error = FakeNexusError("analysis failed")
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    with pytest.raises(NexusSessionError, match="analysis failed"):
        _ = session.handle

    assert handle.save_calls == 0
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


def test_incomplete_analysis_response_closes_and_poison_session() -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.wait_result = {"status": "running", "complete": False}
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    with pytest.raises(NexusSessionError, match="did not confirm") as caught:
        _ = session.handle
    with pytest.raises(NexusSessionError) as repeated:
        _ = session.handle

    assert caught.value.kind == "analysis_incomplete"
    assert_equivalent_session_error(repeated.value, caught.value)
    assert len(runtime.open_calls) == 1
    assert handle.save_calls == 0
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


@pytest.mark.parametrize(("field", "minimum"), [("ida", "9.4"), ("python", "3.11")])
@given(major=st.integers(0, 20), minor=st.integers(0, 30), patch=st.integers(0, 100))
@example(major=9, minor=4, patch=0)
@example(major=10, minor=0, patch=0)
@example(major=3, minor=11, patch=0)
@example(major=4, minor=0, patch=0)
def test_remote_session_accepts_supported_versions(field, minimum, major, minor, patch) -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    version = f"{major}.{minor}.{patch}"
    handle.remote_environment[field] = version
    session = NexusSession("/tmp/sample.i64", api=fake_api(FakeRuntime(open_handle=handle)))
    if Version(version) >= Version(minimum):
        with session:
            assert session.handle is handle
    else:
        with pytest.raises(NexusSessionError) as rejected, session:
            _ = session.handle
        assert rejected.value.kind == "unsupported_remote_environment"


def test_remote_environment_mismatch_fails_closed_and_releases_handle() -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    handle.remote_environment["ida_nexus"] = "0.6.0"
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))

    with pytest.raises(NexusSessionError) as caught:
        _ = session.handle
    with pytest.raises(NexusSessionError) as repeated:
        _ = session.handle

    assert caught.value.kind == "unsupported_remote_environment"
    assert_equivalent_session_error(repeated.value, caught.value)
    assert len(runtime.open_calls) == 1
    assert handle.save_calls == 0
    assert handle.close_calls == 1
    assert_worker_retired_without_save(runtime, handle.instance)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
def test_worker_host_identity_blocks_commands_before_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, remote_module_path: Path
) -> None:
    from idac.host import HostLock, _write_state, host_status

    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    host_id = "b" * 32
    directory = tmp_path / "idac-hosts" / host_id
    directory.mkdir(parents=True)
    _write_state(directory, {"host_id": host_id, "database": "sample.i64", "status": "starting", "idle_timeout": 300})
    owner = HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    handle = FakeHandle(FakeInstance("startup-worker", "idalib"))
    handle.remote_environment["idac_host_id"] = host_id
    runtime = FakeRuntime(open_handle=handle)
    try:
        with (
            pytest.raises(NexusSessionError, match="starting"),
            NexusSession("/tmp/sample.i64", api=fake_api(runtime), remote_module_path=remote_module_path) as session,
        ):
            session.execute_operation("comment_set", {})
        assert host_status(host_id)["status"] == "starting"
        assert runtime.dispatch_calls == []
        assert runtime.shutdown_requests == []
        assert handle.save_calls == 0
        assert handle.close_calls == 1
    finally:
        owner.release()


@pytest.mark.parametrize("host_id", [False, 0, [], {}, ["host"]])
def test_malformed_host_identity_blocks_database_work(remote_module_path: Path, host_id: object) -> None:
    handle = FakeHandle(FakeInstance("invalid-owner", "idalib"))
    handle.remote_environment["idac_host_id"] = host_id
    runtime = FakeRuntime(open_handle=handle)
    with (
        pytest.raises(NexusSessionError) as rejected,
        NexusSession("/tmp/sample.i64", api=fake_api(runtime), remote_module_path=remote_module_path) as session,
    ):
        session.execute_operation("comment_set", {})

    assert rejected.value.kind == "host_identity_error"
    assert not handle.wait_calls and not runtime.dispatch_calls
    assert not handle.save_calls and not runtime.shutdown_requests
    assert handle.close_calls == 1


def test_list_targets_exposes_only_public_normalized_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    instance = FakeInstance("worker", "idalib")
    runtime = FakeRuntime(discovered=[FakeDiscovered(instance, FakeState.BLOCKED, "protocol mismatch")])
    api = fake_api(runtime)
    monkeypatch.setattr(nexus_module, "load_nexus_api", lambda: api)

    assert nexus_module.list_targets(timeout=2) == [
        {
            "record_id": "worker",
            "state": "blocked",
            "detail": "protocol mismatch",
            "backend": "idalib",
            "pid": 123,
            "idb_path": "/tmp/sample.i64",
            "exe_path": "/tmp/sample",
            "managed": True,
            "started_at": 42.0,
        }
    ]
    assert runtime.discovery_calls == [2.0]
    assert runtime.open_calls == []
    assert runtime.attach_calls == []


def test_constructor_rejects_invalid_or_ambiguous_contexts() -> None:
    with pytest.raises(ValueError, match="mutually exclusive"):
        NexusSession("sample.i64", instance_id="record")
    with pytest.raises(ValueError, match=r"\.idb"):
        NexusSession("sample.idb")
    with pytest.raises(ValueError, match=r"pass an \.i64 or binary path"):
        NexusSession("pid:123")
    with pytest.raises(ValueError, match=r"pass an \.i64 or binary path"):
        NexusSession("module:sample")
    with pytest.raises(ValueError, match="positive finite"):
        NexusSession(timeout=0)


def test_closed_session_rejects_further_use_without_remote_io() -> None:
    handle = FakeHandle(FakeInstance("worker", "idalib"))
    runtime = FakeRuntime(open_handle=handle)
    session = NexusSession("/tmp/sample.i64", api=fake_api(runtime))
    _ = session.handle
    session.close()

    with pytest.raises(NexusSessionError) as caught:
        _ = session.handle

    assert caught.value.kind == "session_closed"
    assert len(runtime.open_calls) == 1
    assert handle.close_calls == 1


@pytest.mark.parametrize("released", [False, True], ids=["worker-owned", "worker-released"])
def test_discard_with_lost_reply_requires_independent_release(remote_module_path, tmp_path, released) -> None:
    from http.client import ResponseNotReady

    import ida_nexus

    database = tmp_path / "worker.i64"
    database.write_bytes(b"checkpoint")
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    original = FakeHandle(instance)
    discard = FakeHandle(instance)
    error = ida_nexus.NexusConnectionError("shutdown reply was lost")
    error.__cause__ = ResponseNotReady("Idle")
    discard.shutdown_error = error
    runtime = FakeRuntime(
        open_handle=original,
        attached_handle=discard,
        dispatch_errors={"comment_set": ida_nexus.RemoteError("operation_failed", "preview failed", 409)},
    )
    api = fake_api(runtime)

    def released_while_leased(selected, *, timeout):
        assert selected == instance
        if not released:
            # Transport remains unavailable and the independent lease is lost.
            assert discard.close_calls == 0
            discard.connected = False
        return released

    session = NexusSession(
        str(database),
        api=replace(api, NexusError=ida_nexus.NexusError, wait_database_released=released_while_leased),
        remote_module_path=remote_module_path,
    )
    with pytest.raises(NexusSessionError):
        session.execute_operation("comment_set", {}, preview=True)
    if released:
        session.close()
    else:
        with pytest.raises(NexusSessionError, match="shutdown reply was lost"):
            session.close()
        assert runtime.attach_calls[-1][1] > 0
    assert original.save_calls == discard.save_calls == 0


@pytest.mark.parametrize("checkpoint_timing", ["during refusal", "after lost reply", "during lost reply"])
@pytest.mark.parametrize("final_reply_lost", [False, True])
@pytest.mark.parametrize("checkpoint_remains", [False, True])
def test_standalone_discard_retains_checkpoint_across_retries(
    tmp_path, monkeypatch, checkpoint_timing, final_reply_lost, checkpoint_remains
):
    import ida_nexus

    database = tmp_path / "worker.i64"
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    original, recovery = FakeHandle(instance), FakeHandle(instance)
    runtime = FakeRuntime(
        open_handle=original,
        attached_handle=recovery,
        dispatch_errors={"comment_set": ida_nexus.RemoteError("operation_failed", "preview failed", 409)},
        release_wait_result=False,
    )
    session = NexusSession(str(database), api=replace(fake_api(runtime), NexusError=ida_nexus.NexusError))
    actions = iter(
        (["lose reply"] if checkpoint_timing == "after lost reply" else [])
        + ["create checkpoint", "refuse again", "retire"]
    )
    shutdown = recovery.shutdown_database

    def retire(*, save):
        action = next(actions)
        if action == "lose reply":
            raise ida_nexus.NexusConnectionError("lost reply") from BrokenPipeError()
        if action == "create checkpoint":
            database.write_bytes(b"another client's checkpoint")
            if checkpoint_timing == "during lost reply":
                raise ida_nexus.NexusConnectionError("lost reply") from BrokenPipeError()
            raise ida_nexus.RemoteError("instance_shared", "another client is saving", 409)
        if action == "refuse again":
            if not checkpoint_remains:
                database.unlink()
            raise ida_nexus.RemoteError("instance_shared", "another client still holds a lease", 409)
        shutdown(save=save)
        runtime.release_wait_result = True
        if final_reply_lost:
            raise ida_nexus.NexusConnectionError("lost reply") from BrokenPipeError()

    monkeypatch.setattr(recovery, "shutdown_database", retire)
    with pytest.raises(NexusSessionError, match="preview failed"):
        session.execute_operation("comment_set", {}, preview=True)
    if not checkpoint_remains:
        with pytest.raises(NexusSessionError, match="database state is missing"):
            session.close()
    elif checkpoint_timing != "during refusal" and final_reply_lost:
        # The first ambiguous request had no checkpoint fingerprint.
        with pytest.raises(NexusSessionError, match="no packed checkpoint to verify"):
            session.close()
    else:
        session.close()
        assert database.read_bytes() == b"another client's checkpoint"
    assert runtime.shutdown_requests == [(instance, False)]
    assert original.close_calls == recovery.close_calls == 1


@pytest.mark.parametrize("outcome", ["released", "refused", "still running"])
@pytest.mark.parametrize("phase", ["original lease", "recovery lease", "busy worker"])
def test_cancelled_checkpoint_inspection_retains_worker_custody(tmp_path, monkeypatch, outcome, phase):
    import ida_nexus

    database = tmp_path / "database.i64"
    database.write_bytes(b"previous checkpoint")
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    original, recovery = FakeHandle(instance), FakeHandle(instance)
    if outcome == "refused":
        recovery.shutdown_error = RuntimeError("retirement refused")
    runtime = FakeRuntime(
        open_handle=original,
        attached_handle=recovery,
        dispatch_errors={"comment_set": FakeRemoteError("preview")},
        release_wait_result=outcome != "still running",
    )
    session = NexusSession(str(database), api=fake_api(runtime))
    with pytest.raises(NexusSessionError):
        session.execute_operation("comment_set", {}, preview=True)
    stat = os.stat
    interruption = CancelledError("checkpoint inspection interrupted")
    interrupted = False
    refused_once = False
    shutdown = recovery.shutdown_database

    def retire(*, save):
        nonlocal refused_once
        if phase == "busy worker" and not refused_once:
            refused_once = True
            raise ida_nexus.RemoteError("instance_busy", "still running", 409)
        return shutdown(save=save)

    def inspect(path, *args, **kwargs):
        nonlocal interrupted
        current_phase = (
            "busy worker" if refused_once else "recovery lease" if original.close_calls else "original lease"
        )
        if path in (database, str(database)) and not interrupted and current_phase == phase:
            interrupted = True
            raise interruption
        return stat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(recovery, "shutdown_database", retire)
        patch.setattr(os, "stat", inspect)
        with pytest.raises(CancelledError) as caught:
            session.close()
    assert caught.value is interruption
    assert original.close_calls == recovery.close_calls == 1
    assert runtime.shutdown_requests == [(instance, False)]
    if outcome == "refused":
        assert "retirement refused" in "\n".join(caught.value.__notes__)
    elif outcome == "still running":
        assert "did not terminate" in "\n".join(getattr(caught.value, "__notes__", ()))
    assert database.read_bytes() == b"previous checkpoint"


@pytest.mark.parametrize("reason", ["instance_busy", "instance_shared"])
@pytest.mark.parametrize("cancel", [None, KeyboardInterrupt, CancelledError])
@pytest.mark.parametrize("finishes", [False, True])
def test_standalone_discard_while_worker_is_busy_or_shared(monkeypatch, reason, cancel, finishes):
    from types import SimpleNamespace

    import ida_nexus

    instance = FakeInstance("worker", "idalib")
    original, discard = FakeHandle(instance), FakeHandle(instance)
    runtime = FakeRuntime(
        open_handle=original,
        attached_handle=discard,
        dispatch_errors={
            "comment_set": cancel() if cancel else ida_nexus.RemoteError("operation_failed", "preview failed", 409)
        },
    )
    now = 0.0
    attempts = []

    def busy(*, save):
        nonlocal now
        assert not save and not discard.close_calls and now < 1.0
        attempts.append(now)
        if finishes and len(attempts) > 1:
            return {"shutting_down": True, "save": False}
        if not finishes:
            now = 0.99
        raise ida_nexus.RemoteError(reason, "worker unavailable", 409)

    def advance(delay):
        nonlocal now
        now += delay

    monkeypatch.setattr(discard, "shutdown_database", busy)
    monkeypatch.setattr(nexus_module, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    monkeypatch.setattr(nexus_module, "DISCARD_TIMEOUT_SECONDS", 1.0)
    session = NexusSession("/tmp/sample.i64", api=replace(fake_api(runtime), NexusError=ida_nexus.NexusError))
    with pytest.raises(cancel or NexusSessionError):
        session.execute_operation("comment_set", {}, preview=True)
    if finishes:
        session.close()
        assert len(attempts) == 2 and runtime.release_waits
    else:
        with pytest.raises(NexusSessionError) as failure:
            session.close()
        assert failure.value.kind == "discard_timeout"
        assert failure.value.details == {"record_id": "worker", "idb_path": "/tmp/sample.i64"}
        assert any("shutdown_database(save=False)" in note for note in failure.value.__notes__)
        assert any("Nexus may save when its keepalive expires" in note for note in failure.value.__notes__)
        assert now == 1.0 and len(attempts) == 1
    assert original.save_calls == discard.save_calls == 0
    assert original.close_calls == discard.close_calls == 1


@pytest.mark.parametrize("phase", ["lease handoff", "lost discard reply", "late reply", "late release"])
def test_standalone_discard_deadline_spans_recovery_phases(tmp_path, monkeypatch, phase):
    from types import SimpleNamespace

    import ida_nexus

    database = tmp_path / "worker.i64"
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    original, recovery = FakeHandle(instance), FakeHandle(instance)
    runtime = FakeRuntime(
        open_handle=original,
        attached_handle=recovery,
        dispatch_errors={"comment_set": ida_nexus.RemoteError("operation_failed", "preview failed", 409)},
    )
    api = fake_api(runtime)
    original_attach = api.DatabaseHandle.attach
    now = 0.0
    attempts = []

    def advance(delay):
        nonlocal now
        assert 0 <= delay <= 1.0 - now
        now += delay

    def attach(selected, *, keepalive):
        assert selected == instance and not original.close_calls and now < 1.0
        attempts.append("attach")
        if phase == "lease handoff":
            raise ida_nexus.NexusConnectionError("failed to open a lease") from BrokenPipeError()
        advance(0.9)
        return original_attach(selected, keepalive=keepalive)

    def shutdown(*, save):
        assert not save and not recovery.close_calls and now < 1.0
        attempts.append("shutdown")
        if phase == "late reply":
            advance_late()
            return {"shutting_down": True, "save": False}
        if phase == "late release":
            return {"shutting_down": True, "save": False}
        raise ida_nexus.NexusConnectionError("shutdown reply lost") from BrokenPipeError()

    def advance_late():
        nonlocal now
        now = 1.01

    def wait_for_release(selected, *, timeout):
        assert selected == instance
        if phase in {"late reply", "late release"}:
            assert timeout == max(0.0, 1.0 - now)
            advance_late()
            return True
        advance(timeout)
        return False

    monkeypatch.setattr(api.DatabaseHandle, "attach", staticmethod(attach))
    monkeypatch.setattr(recovery, "shutdown_database", shutdown)
    monkeypatch.setattr(nexus_module, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    monkeypatch.setattr(nexus_module, "DISCARD_TIMEOUT_SECONDS", 1.0)
    api = replace(api, NexusError=ida_nexus.NexusError, wait_database_released=wait_for_release)
    session = NexusSession(str(database), api=api)
    with pytest.raises(NexusSessionError, match="preview failed"):
        session.execute_operation("comment_set", {}, preview=True)
    late = phase.startswith("late")
    with pytest.raises(NexusSessionError, match="after the deadline" if late else "Discard is unconfirmed") as failure:
        session.close()
    assert failure.value.kind == "discard_timeout"
    assert failure.value.details == {"record_id": "worker", "idb_path": str(database)}
    assert now == (1.01 if late else 1.0) and original.close_calls == 1
    assert original.save_calls == recovery.save_calls == 0
    if phase == "lease handoff":
        assert attempts == ["attach"] * 3 and recovery.close_calls == 0
    else:
        assert attempts == ["attach", "shutdown"] and recovery.close_calls == 1


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize("registration", ["foreign-worker", "registered-during-probe", "mismatched-token"])
def test_worker_host_hint_requires_exact_registration(tmp_path, monkeypatch, registration):
    registered_during_probe = registration == "registered-during-probe"
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    host_id = "b" * 32
    directory = tmp_path / "idac-hosts" / host_id
    directory.mkdir(parents=True)
    state = {
        "host_id": host_id,
        "database": "sample.i64",
        "record_id": "original",
        "status": "ready",
        "idle_timeout": 300,
        "idle_deadline": 42,
    }
    _write_state(directory, state)
    if not registered_during_probe:
        _OwnedWorker("original", directory).register()
    owner = HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    record_id = "other" if registration == "foreign-worker" else "original"
    handle = FakeHandle(FakeInstance(record_id, "idalib"))
    probe = handle.execute_python

    def publish_during_probe(*args, **kwargs):
        if registered_during_probe:
            _OwnedWorker(record_id, directory).register()
        return probe(*args, **kwargs)

    monkeypatch.setattr(handle, "execute_python", publish_during_probe)
    handle.remote_environment["idac_host_id"] = "c" * 32 if registration == "mismatched-token" else host_id
    runtime = FakeRuntime(discovered=[FakeDiscovered(handle.instance)], attached_handle=handle)
    try:
        with NexusSession(instance_id=record_id, api=fake_api(runtime)) as session:
            if registered_during_probe:
                session.execute_operation("comment_set", {})
                assert host_status(host_id)["status"] == "busy"
            else:
                with pytest.raises(NexusSessionError) as rejected:
                    session.execute_operation("comment_set", {})
                assert rejected.value.kind == "host_unavailable"
        assert len(runtime.dispatch_calls) == handle.save_calls == int(registered_during_probe)
        assert not runtime.shutdown_requests and handle.close_calls == 1
        assert host_status(host_id)["status"] == "ready"
        if registration == "foreign-worker":
            assert host_status(host_id) == state
    finally:
        owner.release()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")
@pytest.mark.parametrize("registration", ["legacy", "future"])
def test_incompatible_host_is_discoverable_without_admitting_commands(tmp_path, monkeypatch, registration):
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(tmp_path))
    instance = FakeInstance("legacy-worker", "idalib")
    host_id = "a" * 32
    directory = tmp_path / "idac-hosts" / host_id
    directory.mkdir(parents=True)
    legacy_state = {
        "host_id": host_id,
        "database": instance.idb_path,
        "record_id": instance.record_id,
        "status": "ready",
    }
    state_file = directory / "state.json"
    state_file.write_text(json.dumps(legacy_state))
    if registration == "legacy":
        digest = hashlib.sha256(instance.record_id.encode()).hexdigest()
        (directory.parent / f"record-{digest}.json").write_text(json.dumps({"host_id": host_id}))
    else:
        _record_path(instance.record_id).write_text(
            json.dumps({"host_id": host_id, "protocol_version": HOST_PROTOCOL_VERSION + 1, "new_field": True})
        )
    owner = HostLock(directory / ("owner.lock" if registration == "legacy" else "lifetime.lock"))
    assert owner.acquire()
    handle = FakeHandle(instance)
    handle.remote_environment["idac_host_id"] = host_id
    runtime = FakeRuntime(discovered=[FakeDiscovered(instance)], attached_handle=handle)
    try:
        with NexusSession(instance_id=instance.record_id, api=fake_api(runtime)) as session:
            (row,) = session.list_targets()
            assert row["record_id"] == instance.record_id and "session_status" not in row
            with pytest.raises(NexusSessionError) as rejected:
                session.execute_operation("comment_set", {})
        if registration == "legacy":
            assert rejected.value.kind == "legacy_host"
            assert f"close-legacy-host.py close --instance {instance.record_id}" in str(rejected.value)
            assert handle.close_calls == 0
        else:
            assert rejected.value.kind == "host_unavailable"
            assert handle.close_calls == 1
        assert not runtime.dispatch_calls and not runtime.shutdown_requests
        assert not handle.save_calls
        assert json.loads(state_file.read_text()) == legacy_state
    finally:
        owner.release()
