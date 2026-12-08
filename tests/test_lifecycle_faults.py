"""Replay hosted commands at every reached I/O boundary, including cleanup after a primary failure."""

from __future__ import annotations

import os
import sys
from asyncio import CancelledError
from collections import deque
from contextlib import contextmanager
from dataclasses import replace
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

import idac.host as host
from idac.nexus import NexusSession, NexusSessionError
from tests.test_nexus_session import FakeDiscovered, FakeHandle, FakeInstance, FakeRuntime, FakeTimeoutError, fake_api

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


RECOVERY_ON = {
    "discover": (),
    "find owner": (),
    "command.lock": (),
    "release command.lock": (),
    "lifetime.lock": (),
    "attach": (),
    "metadata": (),
    "dispatch": (),
    "analysis": ("before", "after"),
    "save": ("before", "after"),
    "release": ("before", "after"),
    "busy": ("after",),
    "ready": ("before",),
    "recovery_required": ("before", "after"),
}


class FaultTrace:
    """Identify calls by occurrence so a replay can fail the second call independently."""

    def __init__(self, faults):
        self.faults = faults
        self.points = []
        self.hits = []

    def visit(self, name, side, storage):
        point = (len(self.points), name, side)
        self.points.append(point)
        if point in self.faults:
            self.hits.append(point)
            if (error := self.faults[point]) is not None:
                raise error
            if storage:
                raise OSError(f"failed at {point!r}")
            raise FakeTimeoutError(f"timed out at {point!r}")

    @contextmanager
    def call(self, name, *, storage=False):
        self.visit(name, "before", storage)
        yield
        self.visit(name, "after", storage)


def replay_storage_faults(tmp_path, replay):
    """Replay each observed write or cleanup point with up to two I/O failures or cancellations."""

    def run(schedule):
        faults = {point: kind(f"{kind.__name__} at {point}") for point, kind in schedule}
        with TemporaryDirectory(dir=tmp_path) as directory:
            try:
                return replay(Path(directory), faults)
            except BaseException as error:
                error.add_note(f"filesystem faults: {schedule}")
                raise

    clean = run([])
    assert clean, "no filesystem effects observed"
    reached = set()
    for point in clean:
        for first in (OSError, CancelledError):
            observed = run([(point, first)])
            reached.update(name for _, name, _ in observed)
            for followup in observed[point[0] + 1 :]:
                for second in (OSError, CancelledError):
                    reached.update(name for _, name, _ in run([(point, first), (followup, second)]))
    return reached


def exercise_hosted_command(root, monkeypatch, operation, selection, faults):
    trace = FaultTrace(dict.fromkeys(faults))
    instance = FakeInstance("shared-worker", "idalib")
    runtime = FakeRuntime(discovered=[FakeDiscovered(instance)])
    api = fake_api(runtime)
    leases = {"owner"}
    live_value, packed_value = "owner edit", "original"
    effects = []

    class Lease(FakeHandle):
        def execute_python(self, *args, **kwargs):
            assert self in leases
            with trace.call("metadata"):
                return super().execute_python(*args, **kwargs)

        def wait_autoanalysis(self, **kwargs):
            assert self in leases
            with trace.call("analysis"):
                return super().wait_autoanalysis(**kwargs)

        def save_database(self):
            nonlocal packed_value
            assert self in leases
            with trace.call("save"):
                effects.append("save")
                packed_value = live_value
                return super().save_database()

        def close(self):
            with trace.call("release"):
                leases.discard(self)

        def shutdown_database(self, **kwargs):
            effects.append("shutdown")
            pytest.fail("a hosted client tried to shut down its owner's worker")

    class Handles:
        @staticmethod
        def attach(selected, **kwargs):
            lease = Lease(selected)
            try:
                with trace.call("attach"):
                    leases.add(lease)
                    return lease
            except FakeTimeoutError:
                # The lease connection drops if attach never returns a handle.
                leases.discard(lease)
                raise

    class Module:
        def __init__(self, *args, **kwargs):
            pass

        def function(self, **kwargs):
            def invoke(lease, op, params, preview):
                nonlocal live_value
                assert lease in leases
                with trace.call("dispatch"):
                    assert op in {"comment_set", "database_info"}
                    if op == "comment_set":
                        effects.append("edit")
                        live_value = "client edit"
                    return {"comment": live_value}

            return lambda declaration: invoke

    def discover(**kwargs):
        with trace.call("discover"):
            return runtime.discovered

    def find_owner(*args, **kwargs):
        with trace.call("find owner"):
            return instance

    api = replace(
        api, DatabaseHandle=Handles, RemoteModule=Module, discover_databases=discover, find_database_owner=find_owner
    )
    target = {"instance_id": instance.record_id} if selection == "record" else {"locator": instance.idb_path}
    monkeypatch.setenv("IDA_NEXUS_STATE_DIR", str(root))
    directory = root / "idac-hosts" / ("a" * 32)
    directory.mkdir(parents=True)
    host._OwnedWorker(instance.record_id, directory).register()
    host._write_state(
        directory,
        {
            "host_id": directory.name,
            "database": "sample.i64",
            "status": "ready",
            "idle_timeout": 300,
            "idle_deadline": 0,
        },
    )
    write = host._write_state

    def publish(directory, state):
        with trace.call(state["status"], storage=True):
            write(directory, state)

    acquire = host.HostLock.acquire

    def acquire_lock(lock, *args, **kwargs):
        trace.visit(lock.path.name, "before", storage=True)
        return acquire(lock, *args, **kwargs)

    release = host.HostLock.release

    def release_lock(lock):
        held = lock.fd is not None
        release(lock)
        if held:
            # Linux may report an error after it has already consumed the fd.
            trace.visit(f"release {lock.path.name}", "after", storage=True)

    owner = host.HostLock(directory / "lifetime.lock")
    assert owner.acquire()
    try:
        with monkeypatch.context() as injecting:
            injecting.setattr(host, "_write_state", publish)
            injecting.setattr(host.HostLock, "acquire", acquire_lock)
            injecting.setattr(host.HostLock, "release", release_lock)
            try:
                with NexusSession(**target, api=api, timeout=0.01) as client:
                    assert client.execute_operation(operation, {}) == {"comment": live_value}
            except (OSError, NexusSessionError) as error:
                assert trace.hits, "command failed without an injected fault"
                assert repr(faults[0]) in str(error), "cleanup replaced the primary error"
                details = "\n".join(getattr(error, "__notes__", ()))
                assert all(repr(point) in details for point in faults[1:]), "lost a cleanup failure"
            else:
                assert not faults, "the client reported success after an injected failure"
        assert tuple(trace.hits) == faults
        observed = tuple(trace.points)
        trace.faults = {}
        # Unknown analysis, checkpoint or lease completion requires recovery. A busy
        # record whose owner could not publish completion is also an abandoned command.
        assert {name for _, name, _ in observed} <= RECOVERY_ON.keys(), "classify the new lifecycle boundary"
        unavailable = any(side in RECOVERY_ON[name] for _, name, side in faults)
        with NexusSession(instance_id=instance.record_id, api=api, timeout=0.01) as reader:
            if unavailable:
                with pytest.raises(NexusSessionError) as rejected:
                    reader.execute_operation("database_info", {})
                assert rejected.value.kind == "host_unavailable"
            else:
                assert reader.execute_operation("database_info", {}) == {"comment": live_value}
        assert host.host_status(directory.name)["status"] == ("recovery_required" if unavailable else "ready")
        release_refused = any((name, side) == ("release", "before") for _, name, side in faults)
        assert "owner" in leases and len(leases) <= 1 + release_refused
        assert "shutdown" not in effects
        if operation == "database_info":
            assert effects == [] and (live_value, packed_value) == ("owner edit", "original")
        else:
            delivered = any((name, side) == ("dispatch", "after") for _, name, side in observed)
            assert effects.count("edit") == int(delivered)
            assert live_value == ("client edit" if delivered else "owner edit")
            if not any(name == "dispatch" for _, name, _ in observed):
                assert effects == []
            if delivered and not any((name, side) == ("save", "before") for _, name, side in faults):
                assert packed_value == "client edit"
            if not faults:
                assert (live_value, packed_value) == ("client edit", "client edit")
        return observed
    finally:
        owner.release()


@pytest.mark.parametrize("selection", ["record", "path"])
@pytest.mark.parametrize("operation", ["database_info", "comment_set"])
def test_lifecycle_schedules_boundary_failures(tmp_path, monkeypatch, operation, selection):
    # Breadth first. A cleanup path may introduce boundaries absent from the clean run.
    pending = deque([()])
    reached = set()
    max_faults = 4 if os.environ.get("IDAC_EXTENDED_LIFECYCLE_TESTS") == "1" else 3
    for attempt in count():
        faults = pending.popleft()
        try:
            points = exercise_hosted_command(tmp_path / str(attempt), monkeypatch, operation, selection, faults)
        except BaseException as error:
            error.add_note(f"{operation} with faults {faults!r}")
            raise
        reached.update(name for _, name, _ in points)
        if len(faults) < max_faults:
            start = faults[-1][0] + 1 if faults else 0
            pending.extend((*faults, point) for point in points[start:])
        if not pending:
            break
    expected = RECOVERY_ON.keys() - {"find owner" if selection == "record" else "discover"}
    if operation == "database_info":
        expected.remove("save")
    assert not (expected - reached), f"unexercised lifecycle boundaries: {sorted(expected - reached)}"
