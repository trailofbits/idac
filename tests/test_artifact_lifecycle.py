"""Replay an artifact write and the cleanup reached by each injected filesystem failure."""

from __future__ import annotations

import errno
import json
import os
import signal
import stat
from asyncio import CancelledError
from pathlib import Path

import pytest

from idac.output import write_output_result
from tests.test_lifecycle_faults import FaultTrace, replay_storage_faults


@pytest.mark.skipif(not hasattr(os, "O_DIRECTORY"), reason="requires directory fsync")
@pytest.mark.parametrize("directory", [False, True])
def test_artifact_sigint_after_open_releases_descriptor(tmp_path, monkeypatch, directory):
    target = tmp_path / "result.json"
    target.write_text('{"edit": "previous"}')
    original_open = os.open
    opened = []

    def open_then_interrupt(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        if bool(flags & os.O_DIRECTORY) == directory:
            opened.append(fd)
            signal.raise_signal(signal.SIGINT)
        return fd

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", open_then_interrupt)
        with pytest.raises(KeyboardInterrupt):
            write_output_result({"edit": "new"}, fmt="json", out_path=target, stem="result")
    [fd] = opened
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF
    assert set(tmp_path.iterdir()) == {target}
    assert json.loads(target.read_text()) == {"edit": "new" if directory else "previous"}


@pytest.mark.skipif(not hasattr(os, "O_DIRECTORY"), reason="requires directory fsync")
def test_artifact_publication_schedules(tmp_path, monkeypatch):
    sync, replace, close, unlink = os.fsync, os.replace, os.close, os.unlink

    def replay(root, faults):
        trace = FaultTrace(faults)
        target = root / "result.json"
        target.write_text('{"edit": "previous"}')
        published = False

        def sync_fd(fd):
            name = "sync directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "sync file"
            with trace.call(name, storage=True):
                sync(fd)

        def publish(src, dst):
            nonlocal published
            with trace.call("publish", storage=True):
                replace(src, dst)
                published = True

        def close_fd(fd):
            directory = stat.S_ISDIR(os.fstat(fd).st_mode)
            close(fd)
            if directory:
                trace.visit("close directory", "after", storage=True)

        def remove(path, *args, **kwargs):
            if Path(path).exists():
                with trace.call("remove partial file", storage=True):
                    return unlink(path, *args, **kwargs)
            return unlink(path, *args, **kwargs)

        failure = None
        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", sync_fd)
            patch.setattr(os, "replace", publish)
            patch.setattr(os, "close", close_fd)
            patch.setattr(os, "unlink", remove)
            try:
                write_output_result({"edit": "new"}, fmt="json", out_path=target, stem="result")
            except (CancelledError, OSError) as exc:
                failure = exc

        assert trace.hits == list(faults)
        errors = list(faults.values())
        if not errors:
            assert published, "successful artifact write did not replace its destination"
        primary = next((err for err in errors if isinstance(err, CancelledError)), errors[0] if errors else None)
        assert failure is primary, "artifact cleanup changed the caller's outcome"
        for err in errors:
            if err is not primary:
                assert str(err) in "\n".join(getattr(failure, "__notes__", ())), "artifact cleanup lost a diagnostic"
        assert json.loads(target.read_text()) == {"edit": "new" if published else "previous"}
        if not any((name, side) == ("remove partial file", "before") for _, name, side in faults):
            assert set(root.iterdir()) == {target}, "artifact cleanup abandoned a temporary file"
        return trace.points

    reached = replay_storage_faults(tmp_path, replay)
    assert reached == {"sync file", "publish", "sync directory", "close directory", "remove partial file"}
