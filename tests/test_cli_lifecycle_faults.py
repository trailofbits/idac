"""Replay faults through the public CLI, including the cleanup paths reached by a first fault."""

from __future__ import annotations

import json
import os
import shlex
from asyncio import CancelledError
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory

import click
import ida_nexus
import pytest

from idac.cli import build_cli, main
from idac.cli.command import Command
from idac.cli.execute import CommandWrapper
from idac.nexus import NexusApi
from tests.test_lifecycle_faults import FaultTrace
from tests.test_nexus_session import FakeDiscovered, FakeHandle, FakeInstance, FakeNexusError, FakeState

ROUTES = ((), ("preview",), ("batch",), ("batch", "preview"))


def test_registered_wrapper_routes_have_fault_scenarios():
    parsers = [build_cli()]
    wrappers = {}
    while parsers:
        parser = parsers.pop()
        if isinstance(parser, click.Group):
            parsers.extend(parser.commands.values())
        elif isinstance(parser, Command) and isinstance(parser.handler, CommandWrapper):
            wrappers[parser.name] = parser

    expected = {()}
    pending = [()]
    while pending:
        route = pending.pop()
        for name, parser in wrappers.items():
            if route and not getattr(parser, f"allow_{route[-1]}"):
                continue
            assert name not in route, f"define a nesting bound for recursive wrapper {name}"
            extended = (*route, name)
            expected.add(extended)
            pending.append(extended)
    assert set(ROUTES) == expected, "exercise every registered wrapper and supported nesting"


def exercise_cli(root, patch, capsys, route, faults):
    trace = FaultTrace(faults)
    database = root / "sample.i64"
    database.write_text("[]")
    live = []
    running = True
    dispatches = []
    leases = []
    unmodeled = []
    instance = FakeInstance("selected", "idalib", idb_path=str(database))
    patch.setenv("IDA_NEXUS_STATE_DIR", str(root))
    artifacts = {"result.json", "child.json", "journal.json"}

    # Only model public calls the CLI actually makes. New calls must define their
    # effects here before the clean run can supply schedules for them.
    def unmodeled_call(name):
        unmodeled.append(name)
        pytest.fail(f"model new external effect {name}")

    class Lease:
        def __getattr__(self, name):
            unmodeled_call(name)

        def __init__(self):
            self.instance = instance
            self.connected = True

        def execute_python(self, code, **kwargs):
            with trace.call("metadata"):
                response = FakeHandle(instance).execute_python(code, **kwargs)
                if not isinstance(response["result"], dict):
                    unmodeled_call("remote Python request")
                return response

        def wait_autoanalysis(self, **kwargs):
            with trace.call("analysis"):
                return {"complete": True}

        def save_database(self):
            with trace.call("save"):
                database.write_text(json.dumps(live))
                return {"saved": True, "idb_path": str(database)}

        def close(self):
            with trace.call("release"):
                self.connected = False

        def shutdown_database(self, *, save):
            nonlocal running
            assert save is False, "cleanup tried to checkpoint an uncertain worker"
            with trace.call("discard"):
                live[:] = json.loads(database.read_text())
                running = False

    class Handles:
        @staticmethod
        def attach(selected, **kwargs):
            assert selected == instance
            with trace.call("attach"):
                lease = Lease()
            leases.append(lease)  # The caller received custody.
            return lease

    class Module:
        def __init__(self, *args, **kwargs):
            pass

        def function(self, **kwargs):
            def dispatch(handle, op, params, preview):
                assert handle.connected and op == "comment_set"
                text = params["text"]
                dispatches.append(text)
                with trace.call(f"dispatch {text}"):
                    if preview:
                        return {
                            "preview": True,
                            "before": {},
                            "after": {},
                            "result": {},
                            "persisted": False,
                            "preview_mode": "undo",
                        }
                    live.append(text)
                    return {"changed": True}

            return lambda declaration: dispatch

    def discover(**kwargs):
        with trace.call("discover"):
            return [FakeDiscovered(instance)]

    def released(selected, **kwargs):
        assert selected == instance
        with trace.call("verify release"):
            return not running

    api = NexusApi(
        DatabaseOpenOptions=lambda **kw: unmodeled_call("open"),
        find_database_owner=lambda *a, **kw: unmodeled_call("find owner"),
        InstanceState=FakeState,
        NexusError=FakeNexusError,
        DatabaseHandle=Handles,
        RemoteModule=Module,
        discover_databases=discover,
        wait_database_released=released,
    )
    patch.setattr("idac.nexus.load_nexus_api", lambda: api)
    probe = ida_nexus.probe_database_state

    def verify_file(path):
        with trace.call("verify packed"):
            return probe(path)

    patch.setattr(ida_nexus, "probe_database_state", verify_file)
    original = os.replace
    journal = root / "journal.json"

    def publish(src, dst):
        name = Path(dst).name
        if Path(dst).parent != root or name not in artifacts:
            unmodeled_call(dst)
        data = json.loads(Path(src).read_text())
        if name == "journal.json":
            status = data["finalization"]["status"]
            name = "checkpoint" if status == "pending" else "terminal journal"
        with trace.call(name, storage=True):
            original(src, dst)

    patch.setattr(os, "replace", publish)
    command = ["comment", "set", "main", "first"]
    if not route:
        command.extend(["--out", str(root / "result.json")])
    for wrapper in reversed(route):
        if wrapper == "preview":
            output = "child.json" if "batch" in route else "result.json"
            command = ["preview", "--out", str(root / output), *command]
        elif wrapper == "batch":
            script = root / "commands.idac"
            script.write_text(shlex.join(command) + "\ncomment set main later\n")
            command = ["batch", str(script), "--out", str(journal)]
        else:
            pytest.fail(f"model the invocation and outcomes of {wrapper!r}")

    cancellation = next((exc for exc in faults.values() if not isinstance(exc, Exception)), None)
    if isinstance(cancellation, CancelledError):
        with pytest.raises(CancelledError) as caught:
            main(["--instance", instance.record_id, *command])
        assert caught.value is cancellation
    else:
        code = main(["--instance", instance.record_id, *command])
        expected = (
            130
            if isinstance(cancellation, KeyboardInterrupt)
            else 23
            if isinstance(cancellation, SystemExit)
            else int(bool(faults))
        )
        assert code == expected, (code, expected, faults)

    stderr = capsys.readouterr().err
    assert not unmodeled
    assert trace.hits == list(faults)
    refused_releases = sum((name, side) == ("release", "before") for _, name, side in faults)
    assert sum(lease.connected for lease in leases) <= refused_releases, "leaked a returned lease"
    assert len(dispatches) == len(set(dispatches)), "a child was dispatched twice"
    caller_diagnostic = stderr
    if isinstance(cancellation, CancelledError):
        caller_diagnostic += str(getattr(cancellation, "__notes__", ()))
    diagnostics = caller_diagnostic
    if journal.is_file():
        diagnostics += journal.read_text()
    for point, error in faults.items():
        if error is cancellation:
            assert not any(
                name.startswith("dispatch ") and side == "before" for _, name, side in trace.points[point[0] + 1 :]
            ), "started a later child after cancellation"
        else:
            assert str(error) in diagnostics, ("lost a compound failure", error, diagnostics)
    journal_started = any(name == "checkpoint" for _, name, _ in trace.points)
    last_write_failed = sum(name == "terminal journal" for _, name, _ in faults) == 2
    if journal_started and not last_write_failed:
        assert journal.is_file(), "missing terminal journal after batch execution"

    if last_write_failed:
        assert str(journal) in caller_diagnostic and "stale" in caller_diagnostic, (
            "caller cannot identify stale journal"
        )
    if journal.exists():
        data = json.loads(journal.read_text())
        final = data["finalization"]
        if not last_write_failed:
            assert final["status"] != "pending" and data["ok"] is (not faults), "journal disagrees with caller outcome"
        if len(faults) == 1 and any(name == "terminal journal" for _, name, _ in faults):
            assert not data["ok"] and final["stage"] == "batch_output"
            assert final["status"] == ("interrupted" if cancellation is not None else "failed")
        if cancellation is not None and not last_write_failed:
            assert final["status"] == "interrupted"
        if final["status"] != "pending" and any(name in {"release", "save"} for _, name, _ in faults):
            assert final.get("persistence") == "unconfirmed"
        if len(faults) == 1 and cancellation is not None:
            assert final["status"] == "interrupted"
        if not faults:
            assert data["ok"] and [row["status"] for row in data["results"]] == ["ok", "ok"]
        assert [row["line"] for row in data["results"]] == list(range(1, len(data["results"]) + 1))
    persisted = json.loads(database.read_text())
    assert len(persisted) == len(set(persisted))
    if "preview" in route:
        assert "first" not in persisted
    if not faults:
        expected = [] if "preview" in route else ["first"]
        assert persisted == expected + (["later"] if "batch" in route else [])
        if "batch" in route:
            assert journal.is_file()
        if "preview" in route:
            artifact = root / ("child.json" if "batch" in route else "result.json")
            preview = json.loads(artifact.read_text())
            assert preview["status"] == "ok" and preview["undo"]["persisted"] is False
        elif not route:
            assert json.loads((root / "result.json").read_text())["changed"] is True
    if len(faults) == 1 and cancellation is not None:
        ((_, name, side),) = faults
        if name in {"child.json", "result.json"}:
            assert (root / name).is_file() == (side == "after")
        if "batch" in route and any(event == "checkpoint" for _, event, _ in trace.points):
            assert journal.is_file(), "the interrupted batch did not publish its terminal journal"
        if name.startswith("dispatch "):
            assert not running and live == persisted, "an interrupted mutation left the worker live"
            edit = name.removeprefix("dispatch ")
            assert edit not in persisted
            if edit == "later" and "preview" not in route:
                assert persisted == ["first"], "lost an earlier successful mutation"
    return trace.points


@pytest.mark.parametrize("route", ROUTES, ids=("direct", "preview", "batch", "batch-preview"))
@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit, CancelledError])
def test_cli_lifecycle_schedules(tmp_path, monkeypatch, capsys, route, interrupt):
    parser = build_cli()
    monkeypatch.setattr(import_module("idac.cli.main"), "build_cli", lambda **kwargs: parser)

    def replay(schedule):
        # Every replay gets fresh exceptions, workers, and files.
        faults = {point: kind(23 if kind is SystemExit else f"{kind.__name__} at {point}") for point, kind in schedule}
        with TemporaryDirectory(dir=tmp_path) as directory, monkeypatch.context() as patch:
            try:
                return exercise_cli(Path(directory), patch, capsys, route, faults)
            except BaseException as error:
                error.add_note(f"route={route}, faults={schedule}")
                raise

    clean = replay([])
    required = {"discover", "attach", "metadata", "analysis", "dispatch first", "release"}
    if route != ("preview",):
        required.add("save")
    if "batch" in route:
        required.update({"dispatch later", "checkpoint", "terminal journal"})
        if "preview" in route:
            required.add("child.json")
    else:
        required.add("result.json")
    assert {name for _, name, _ in clean} == required, "model every effect on the successful route"
    reached = set()
    other_interrupt = CancelledError if interrupt is SystemExit else SystemExit
    for point in clean:
        # The ordinary/ordinary pairs are identical across cancellation families.
        after_io = (interrupt, OSError) if interrupt is KeyboardInterrupt else (interrupt,)
        for first, secondary_types in ((interrupt, (OSError, other_interrupt)), (OSError, after_io)):
            observed = replay([(point, first)])
            reached.update(name for _, name, _ in observed)
            for followup in observed[point[0] + 1 :]:
                for second in secondary_types:
                    compound = replay([(point, first), (followup, second)])
                    reached.update(name for _, name, _ in compound)
    assert reached == required | {"discard", "verify release", "verify packed"}, "model every recovery effect"
