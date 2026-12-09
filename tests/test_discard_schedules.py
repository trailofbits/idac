"""Compare public session close with the disk history another lease could leave behind."""

from __future__ import annotations

import os
from collections import deque
from dataclasses import replace
from itertools import product
from types import SimpleNamespace

import ida_nexus
import pytest

import idac.nexus as nexus
from tests.test_nexus_session import FakeHandle, FakeInstance, FakeRuntime, fake_api


def disk_evidence(initial, retries):
    """Describe what the externally supplied history proves before the final request."""
    history = [initial, *(file for _, file in retries)]
    first_loss = next((i for i, (reply, _) in enumerate(retries) if reply == "lost reply"), len(retries))
    return history[-1], any(file is not None for file in history), first_loss < len(retries), history[first_loss]


def discard_histories(versions, retry_count, full_depth):
    retry_events = tuple(product(RETRY_REPLIES, versions))
    # The two checkpoint labels are symmetric at entry.
    for retries in product(retry_events, repeat=retry_count):
        for initial in versions[:2]:
            yield initial, retries
    if retry_count != full_depth:
        return

    # Check every outgoing retry from every reachable evidence state, even when
    # the shortest route to that edge exceeds the exhaustive history budget.
    pending = deque((initial, ()) for initial in versions[:2])
    expanded = set()
    while pending:
        initial, retries = pending.popleft()
        state = disk_evidence(initial, retries)
        if state in expanded:
            continue
        expanded.add(state)
        for event in retry_events:
            continuation = (*retries, event)
            if len(continuation) > full_depth:
                yield initial, continuation
            pending.append((initial, continuation))


RETRY_REPLIES = ("busy", "shared", "lost reply")
FULL_DEPTH = 3 if os.environ.get("IDAC_EXTENDED_LIFECYCLE_TESTS") == "1" else 2


def test_lifecycle_schedules_discard_transition_coverage():
    versions = (None, "A", "B")
    reached = {disk_evidence(initial, ()) for initial in versions[:2]}
    covered = set()
    for depth in range(3):
        for initial, history in discard_histories(versions, depth, full_depth=2):
            reached.add(disk_evidence(initial, history))
            if history:
                covered.add((disk_evidence(initial, history[:-1]), history[-1]))
    # Containing both starting states and every successor makes this a closed
    # set. Dropping a reachable transition from the generator fails here.
    assert covered == set(product(reached, product(RETRY_REPLIES, versions)))


@pytest.mark.parametrize("retry_count", range(FULL_DEPTH + 1))
@pytest.mark.parametrize("change", ["replacement", "rewrite", "resize"])
def test_lifecycle_schedules_discard_evidence(tmp_path, monkeypatch, retry_count, change):
    versions = (None, "A", "B")
    original_inode = tmp_path / "first"
    other_inode = tmp_path / "second" if change == "replacement" else original_inode
    contents = {"A": b"saved", "B": {"replacement": b"saved", "rewrite": b"edits", "resize": b"longer"}[change]}
    checkpoints = {"A": original_inode, "B": other_inode}
    # Keep the other fingerprint fields equal when varying inode, time, or size.
    timestamp = 1_700_000_000_000_000_000
    mtimes = {"A": timestamp, "B": timestamp + (1_000_000_000 if change == "rewrite" else 0)}
    database = tmp_path / "worker.i64"
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    monkeypatch.setattr(nexus, "time", SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda _: None))

    def install(checkpoint):
        database.unlink(missing_ok=True)
        if checkpoint is not None:
            backing = checkpoints[checkpoint]
            backing.write_bytes(contents[checkpoint])
            os.utime(backing, ns=(timestamp, mtimes[checkpoint]))
            os.link(backing, database)

    def replay(initial, retries, final_reply, final_file):
        install(initial)
        original, recovery = FakeHandle(instance), FakeHandle(instance)
        runtime = FakeRuntime(
            open_handle=original,
            attached_handle=recovery,
            dispatch_errors={"comment_set": ida_nexus.RemoteError("operation_failed", "preview failed", 409)},
        )
        session = nexus.NexusSession(str(database), api=replace(fake_api(runtime), NexusError=ida_nexus.NexusError))
        with pytest.raises(nexus.NexusSessionError, match="preview failed"):
            session.execute_operation("comment_set", {}, preview=True)
        schedule = (*retries, (final_reply, final_file))
        pending = iter(schedule)
        finished = False

        def shutdown(*, save):
            nonlocal finished
            assert not save and recovery.close_calls == 0
            reply, file = next(pending)
            install(file)
            finished = reply in {"ack", "final lost reply", "draining"}
            runtime.release_wait_result = finished
            if reply in {"lost reply", "final lost reply"}:
                raise ida_nexus.NexusConnectionError("reply lost") from BrokenPipeError()
            if reply != "ack":
                raise ida_nexus.RemoteError("instance_" + reply, reply, 409)

        recovery.shutdown_database = shutdown
        try:
            session.close()
        except nexus.NexusSessionError as exc:
            error = exc
        else:
            error = None

        # Derive the verdict from the external history, without sampling the implementation.
        _, packed_required, reply_was_lost, fingerprint_before_loss = disk_evidence(initial, retries)
        checkpoint_preserved = final_file is not None or not packed_required
        if final_reply == "ack":
            confirmed = True
        else:
            ambiguous_delivery = final_reply == "final lost reply" or reply_was_lost
            confirmed = ambiguous_delivery and final_file is not None and final_file == fingerprint_before_loss
        assert (error is None) == (confirmed and checkpoint_preserved), (
            f"unexpected discard verdict for initial={initial}, schedule={schedule}: {error!r}"
        )
        assert finished and original.close_calls == recovery.close_calls == 1
        assert not original.save_calls and not recovery.save_calls
        if final_file is None:
            assert not database.exists()
        else:
            assert database.samefile(checkpoints[final_file]) and database.read_bytes() == contents[final_file]

    for initial, retries in discard_histories(versions, retry_count, FULL_DEPTH):
        for final_reply, final_file in product(("ack", "final lost reply", "draining"), versions):
            replay(initial, retries, final_reply, final_file)


def test_lost_discard_reply_requires_existing_checkpoint(tmp_path):
    database = tmp_path / "worker.i64"
    worker = FakeHandle(FakeInstance("worker", "idalib", idb_path=str(database)))

    def lose_reply(*, save):
        assert not save
        database.write_bytes(b"peer checkpoint")
        raise ida_nexus.NexusConnectionError("reply lost") from BrokenPipeError()

    def wait_for_release(instance, *, timeout):
        assert instance == worker.instance
        database.unlink()
        return True

    worker.shutdown_database = lose_reply
    with pytest.raises(ida_nexus.NexusConnectionError, match="no packed checkpoint to verify"):
        nexus.request_worker_discard(
            worker, require_packed=False, cleanup=nexus.DiscardCleanup(), wait_for_release=wait_for_release, timeout=3
        )


def test_acknowledged_discard_requires_checkpoint_at_final_release(tmp_path):
    database = tmp_path / "worker.i64"
    database.write_bytes(b"checkpoint")
    instance = FakeInstance("worker", "idalib", idb_path=str(database))
    runtime = FakeRuntime(
        open_handle=FakeHandle(instance),
        attached_handle=FakeHandle(instance),
        dispatch_errors={"comment_set": ida_nexus.RemoteError("operation_failed", "preview failed", 409)},
    )

    def wait_for_release(selected, *, timeout):
        assert selected == instance and runtime.shutdown_requests == [(instance, False)]
        database.unlink()
        return True

    api = replace(fake_api(runtime), NexusError=ida_nexus.NexusError, wait_database_released=wait_for_release)
    session = nexus.NexusSession(str(database), api=api)
    with pytest.raises(nexus.NexusSessionError, match="preview failed"):
        session.execute_operation("comment_set", {}, preview=True)
    with pytest.raises(nexus.NexusSessionError, match="database state is missing"):
        session.close()
