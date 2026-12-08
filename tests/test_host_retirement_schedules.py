"""Check what the next caller can prove after a hosted worker has exited."""

from __future__ import annotations

import os
import sys
from asyncio import CancelledError
from pathlib import Path
from types import SimpleNamespace

import ida_nexus
import pytest

from idac import host
from idac.nexus import NexusSessionError
from tests.test_host_startup import StartupWorker
from tests.test_lifecycle_faults import FaultTrace, replay_storage_faults

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host sessions")


@pytest.mark.parametrize("route", ["save", "discard", "failed startup", "absent owner"])
def test_lifecycle_schedules_retirement_publication(tmp_path, monkeypatch, route):
    """Interrupt publication after a confirmed save or discard, then close again from the persisted record."""

    def replay(root, faults):
        source = root / "input.i64"
        source.write_bytes(b"prior checkpoint")
        worker = StartupWorker(source, "")
        calls = []
        trace = FaultTrace(faults)
        armed = route != "absent owner"
        published = False
        now = 100.0
        submitted = False
        startup_error = RuntimeError("startup probe failed")
        replace = os.replace
        shutdown = worker.shutdown_database
        save_database = worker.save_database

        def open_worker(path, *, options, **kwargs):
            worker.identity_results = [options.worker_env["IDAC_HOST_ID"]]
            return worker

        def retire(*, save):
            assert worker.running
            calls.append(save)
            return shutdown(save=save)

        def checkpoint():
            result = save_database()
            source.write_bytes(b"saved owner edit")
            return result

        def publish(src, dst):
            nonlocal published
            if not armed or Path(dst).name != "state.json" or (worker.running and not worker.save_calls):
                return replace(src, dst)
            with trace.call("checkpoint record" if worker.running else "host record", storage=True):
                replace(src, dst)
                published |= not worker.running

        def environment(*args, **kwargs):
            if route in {"failed startup", "absent owner"}:
                raise startup_error
            return {}

        def submit(_delay):
            nonlocal submitted, now
            if submitted:
                now += 300.0  # Allow a failed close to finish through idle recovery.
                assert now <= 700.0, "owner did not retire after its recovery interval"
                return
            submitted = True
            host_id = worker.identity_results[0]
            with pytest.raises(NexusSessionError) as pending:
                host.stop_host(host_id, discard=route == "discard", timeout=0)
            assert pending.value.kind == "host_stop_timeout"

        def run_owner():
            host.run_host(source, timeout=1, on_ready=lambda _: None)

        with monkeypatch.context() as patch:
            patch.setenv("IDA_NEXUS_STATE_DIR", str(root))
            patch.setattr(ida_nexus, "find_database_owner", lambda *a, **kw: None)
            patch.setattr(ida_nexus.DatabaseHandle, "open", open_worker)
            patch.setattr(ida_nexus.DatabaseHandle, "attach", lambda *a, **kw: worker)
            found = SimpleNamespace(instance=worker.instance, state=ida_nexus.InstanceState.READY)
            patch.setattr(ida_nexus, "discover_databases", lambda **kw: [found] if worker.running else [])
            patch.setattr(ida_nexus, "wait_database_released", lambda *a, **kw: not worker.running)
            patch.setattr(host, "read_remote_environment", environment)
            patch.setattr(host, "validate_remote_environment", lambda _: None)
            patch.setattr(host, "time", SimpleNamespace(monotonic=lambda: now, sleep=submit))
            patch.setattr(worker, "shutdown_database", retire)
            patch.setattr(worker, "save_database", checkpoint)
            patch.setattr(os, "replace", publish)
            if route == "absent owner":
                worker.shutdown_errors.append(RuntimeError("temporarily refused"))
                with pytest.raises(RuntimeError) as refused:
                    run_owner()
                assert refused.value is startup_error and worker.running
                armed = True
            failure = None
            try:
                if route == "absent owner":
                    host.stop_host(worker.identity_results[0], discard=True, timeout=1)
                else:
                    run_owner()
            except (CancelledError, OSError, RuntimeError) as exc:
                failure = exc
            armed = False
            assert trace.hits == list(faults)
            errors = ([startup_error] if route == "failed startup" else []) + list(faults.values())
            expected = next((e for e in errors if isinstance(e, CancelledError)), errors[0] if errors else None)
            notes = "\n".join(getattr(failure, "__notes__", ()))
            assert not worker.running
            before_retry = calls.copy()
            # The retired record has disappeared from discovery. Only the persisted
            # acknowledgement can distinguish this from an unconfirmed shutdown.
            if not published:
                assert len(faults) >= 2, "one transient write lost the worker's acknowledgement"
                assert "state.json" in notes
                with pytest.raises(NexusSessionError) as unknown:
                    host.stop_host(worker.identity_results[0], discard=True, timeout=1)
                assert unknown.value.kind == "host_worker_unavailable"
            else:
                for discard in (False, True):
                    if not discard and route != "save":
                        with pytest.raises(NexusSessionError) as rejected:
                            host.stop_host(worker.identity_results[0], timeout=1)
                        assert rejected.value.kind == "host_not_saved"
                        continue
                    recovered = host.stop_host(worker.identity_results[0], discard=discard, timeout=1)
                    assert recovered["status"] == "stopped" and recovered["saved"] is (route == "save")
                    assert recovered["shutdown_outcome"] == ("saved" if route == "save" else "discarded")
            assert failure is expected, "publication failure replaced the caller's primary error"
            assert all(str(e) in notes for e in errors if e is not expected), "lost a publication failure"
            assert calls == before_retry and all(save is False for save in calls)
            assert worker.save_calls == int(route == "save")
            assert source.read_bytes() == (b"saved owner edit" if route == "save" else b"prior checkpoint")
        return trace.points

    reached = replay_storage_faults(tmp_path, replay)
    assert reached == ({"checkpoint record", "host record"} if route == "save" else {"host record"})
