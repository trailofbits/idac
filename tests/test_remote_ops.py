from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import traceback
from itertools import product
from pathlib import Path
from types import ModuleType

import pytest

from idac.operations import MUTATING_OPERATIONS, REMOTE_OPERATIONS
from tests.remote_ops_harness import dispatch_with_runtime

REMOTE_OPS_PATH = Path(__file__).parents[1] / "src/idac/remote_ops.py"


def test_uploaded_module_exposes_inventory_without_client_or_site_packages(tmp_path):
    uploaded = tmp_path / "uploaded.py"
    uploaded.write_bytes(REMOTE_OPS_PATH.read_bytes())
    result = subprocess.check_output(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            "import json, runpy, sys; m = runpy.run_path(sys.argv[1]); "
            "print(json.dumps(sorted(m['SUPPORTED_OPERATIONS'])))",
            str(uploaded),
        ],
        cwd=tmp_path,
        text=True,
    )
    assert json.loads(result) == sorted(REMOTE_OPERATIONS)


@pytest.fixture(scope="module")
def remote_ops() -> ModuleType:
    module_name = "_idac_remote_ops_test"
    spec = importlib.util.spec_from_file_location(module_name, REMOTE_OPS_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_remote_operation_inventory_matches_client_contract(remote_ops: ModuleType) -> None:
    # REMOTE_OPERATIONS is a hand-maintained literal, so the dedup check is not redundant.
    assert len(REMOTE_OPERATIONS) == len(set(REMOTE_OPERATIONS))
    assert set(remote_ops.SUPPORTED_OPERATIONS) == set(REMOTE_OPERATIONS)
    assert set(remote_ops.MUTATING_OPERATIONS) == MUTATING_OPERATIONS


def test_dispatch_preview_is_json_native_and_rolls_back(remote_ops: ModuleType) -> None:
    class FakeRuntime:
        def __init__(self) -> None:
            self.value = "before"

    def parse(params):
        return str(params["value"])

    def run(context, request):
        context.runtime.value = request
        return {"value": request}

    def capture(context, _request):
        return {"value": context.runtime.value}

    def rollback(context, _request, before):
        context.runtime.value = before["value"]

    operation = remote_ops.OperationSpec(
        name="probe",
        parse=parse,
        run=run,
        mutation=remote_ops.RollbackPreview(
            capture=capture,
            rollback=rollback,
        ),
    )
    runtime = FakeRuntime()
    result = dispatch_with_runtime(
        runtime,
        "probe",
        {"value": "after"},
        preview=True,
        module=remote_ops,
        operation=operation,
    )

    assert result == {
        "result": {"value": "after"},
        "before": {"value": "before"},
        "after": {"value": "after"},
        "persisted": False,
        "preview": True,
        "preview_mode": "rollback",
    }
    assert runtime.value == "before"


def test_dispatch_rejects_unknown_and_unsupported_preview(remote_ops: ModuleType) -> None:
    with pytest.raises(remote_ops.IdaOperationError, match="preview must be a boolean"):
        remote_ops.dispatch(object(), "database_info", {}, 1)
    with pytest.raises(remote_ops.IdaOperationError, match="preview must be passed as the dispatch argument"):
        remote_ops.dispatch(object(), "database_info", {"preview": True}, False)
    with pytest.raises(remote_ops.IdaOperationError, match="does not accept replace or bisect"):
        remote_ops.dispatch(object(), "type_declare_check", {"decl": "typedef int value;", "replace": True}, False)

    with pytest.raises(remote_ops.IdaOperationError, match="unsupported operation: missing"):
        remote_ops.dispatch(object(), "missing", {}, False)

    with pytest.raises(remote_ops.IdaOperationError, match="preview is not supported"):
        remote_ops.dispatch(object(), "reanalyze", {"identifier": "entry"}, True)


@pytest.mark.parametrize("raise_after_mutation", [False, True])
def test_dispatch_rolls_back_failed_undo_backed_mutations(remote_ops: ModuleType, raise_after_mutation: bool) -> None:
    class FakeUndo:
        def __init__(self, runtime) -> None:
            self.runtime = runtime

        def create_undo_point(self, **_kwargs) -> bool:
            return True

        def perform_undo(self) -> bool:
            self.runtime.value = "before"
            return True

    class FakeRuntime:
        def __init__(self) -> None:
            self.value = "before"
            self.ida_undo = FakeUndo(self)

    def run(context, _request):
        context.runtime.value = "mutated"
        if raise_after_mutation:
            raise RuntimeError("readback failed")
        return {"success": False, "errors": 1}

    operation = remote_ops.OperationSpec(
        name="probe",
        parse=lambda params: params,
        run=run,
        mutation=remote_ops.UndoPreview(
            capture=lambda context, _request: context.runtime.value,
        ),
    )
    runtime = FakeRuntime()
    if raise_after_mutation:
        with pytest.raises(RuntimeError, match="readback failed"):
            dispatch_with_runtime(runtime, "probe", {}, module=remote_ops, operation=operation)
    else:
        assert dispatch_with_runtime(runtime, "probe", {}, module=remote_ops, operation=operation) == {
            "success": False,
            "errors": 1,
        }

    assert runtime.value == "before"


class PreviewCancellation(BaseException):
    pass


class PreviewRuntime:
    def __init__(self, faults: dict[str, BaseException]) -> None:
        self.ida_undo = self
        self.faults = faults
        self.failures: list[BaseException] = []
        self.value = "before"
        self.undo_history = ["earlier edit"]
        self.mutated = False
        self.cleaned = False

    def fail_if_scheduled(self, stage: str) -> None:
        if failure := self.faults.get(stage):
            self.failures.append(failure)
            raise failure

    def create_undo_point(self, **kwargs) -> bool:
        self.undo_history.append(self.value)
        return True

    def perform_undo(self) -> bool:
        self.restore(self.undo_history[-1])
        self.undo_history.pop()
        return True

    def capture(self, _context, _request):
        self.fail_if_scheduled("after capture" if self.mutated else "before capture")
        return self.value

    def run(self, _context, _request):
        self.mutated = True
        self.value = "changed"
        self.fail_if_scheduled("mutation")
        return {"changed": True}

    def restore(self, before: str) -> None:
        self.fail_if_scheduled("restore")
        self.value = before

    def cleanup(self, _context, _request) -> None:
        self.cleaned = True
        self.fail_if_scheduled("cleanup")


@pytest.mark.parametrize("mode", ["undo preview", "rollback preview", "direct write"])
def test_mutation_restoration_fault_schedules(remote_ops: ModuleType, mode: str) -> None:
    preview = mode != "direct write"
    stages = ("before capture", "mutation", "after capture", "restore") if preview else ("mutation", "restore")
    if mode == "undo preview":
        stages += ("cleanup",)
    for outcomes in product((None, RuntimeError, PreviewCancellation), repeat=len(stages)):
        faults = {stage: kind(f"fault at {stage}") for stage, kind in zip(stages, outcomes, strict=True) if kind}
        runtime = PreviewRuntime(faults)
        if mode != "rollback preview":
            strategy = remote_ops.UndoPreview(capture=runtime.capture, cleanup=runtime.cleanup)
        else:
            strategy = remote_ops.RollbackPreview(
                capture=runtime.capture, rollback=lambda context, _request, before: context.runtime.restore(before)
            )
        operation = remote_ops.OperationSpec(name="probe", parse=lambda _: None, run=runtime.run, mutation=strategy)

        try:
            receipt = dispatch_with_runtime(
                runtime, "probe", {}, preview=preview, module=remote_ops, operation=operation
            )
        except (RuntimeError, PreviewCancellation) as exc:
            assert runtime.failures, faults
            assert preview or faults.get("restore") not in runtime.failures, faults
            cancellation = next((e for e in runtime.failures if isinstance(e, PreviewCancellation)), None)
            assert exc is (cancellation or runtime.failures[-1]), faults
            diagnostic = "".join(traceback.format_exception(exc, limit=0))
            for stage, failure in faults.items():
                if failure in runtime.failures:
                    assert f"fault at {stage}" in diagnostic, (faults, diagnostic)
        else:
            if not preview and runtime.failures:
                assert faults.get("restore") in runtime.failures, faults
                assert receipt["idac_restore_failed"], faults
                for stage, failure in faults.items():
                    if failure in runtime.failures:
                        assert f"fault at {stage}" in receipt["traceback"], (faults, receipt)
            elif preview:
                assert not runtime.failures, faults
                assert (receipt["before"], receipt["after"], receipt["result"]) == (
                    "before",
                    "changed",
                    {"changed": True},
                )
            else:
                assert not runtime.failures, faults
                assert receipt == {"changed": True}

        committed = not preview and not runtime.failures
        unrestored = committed or (runtime.mutated and faults.get("restore") in runtime.failures)
        assert runtime.value == ("changed" if unrestored else "before"), faults
        assert runtime.cleaned == (mode == "undo preview"), faults
        if mode != "rollback preview" and not committed and faults.get("restore") not in runtime.failures:
            assert runtime.undo_history == ["earlier edit"], faults


@pytest.mark.parametrize("preview", [False, True], ids=["direct", "preview"])
def test_undo_preserves_repeated_and_chained_failures(remote_ops: ModuleType, preview: bool) -> None:
    class SharedCancellation(PreviewCancellation):
        def add_note(self, note: str) -> None:
            pytest.fail(f"one cancellation was recorded as a second failure: {note}")

    shared = SharedCancellation("request cancelled")
    write = RuntimeError("write failed")
    write.add_note("write diagnostic")
    undo = RuntimeError("undo failed")
    undo.__cause__ = ValueError("IDA diagnostic")
    for primary, restoration in ((shared, shared), (write, undo)):
        runtime = PreviewRuntime({"mutation": primary, "restore": restoration})
        operation = remote_ops.OperationSpec(
            name="probe",
            parse=lambda _: None,
            run=runtime.run,
            mutation=remote_ops.UndoPreview(capture=runtime.capture),
        )
        if preview:
            with pytest.raises((SharedCancellation, RuntimeError)) as raised:
                dispatch_with_runtime(runtime, "probe", {}, preview=True, module=remote_ops, operation=operation)
            assert raised.value is restoration
            diagnostic = "".join(traceback.format_exception(raised.value, limit=0))
        else:
            result = dispatch_with_runtime(runtime, "probe", {}, module=remote_ops, operation=operation)
            assert result["idac_restore_failed"] == str(restoration)
            diagnostic = result["traceback"]
        if restoration is undo:
            assert all(
                message in diagnostic
                for message in ("write failed", "write diagnostic", "undo failed", "IDA diagnostic")
            )


def test_handled_trial_restore_failure_still_reaches_the_client(remote_ops: ModuleType) -> None:
    runtime = PreviewRuntime({"restore": remote_ops.IdaOperationError("trial rollback failed")})

    def run(context, request):
        try:
            with remote_ops.ida_undo_restore_point(
                context.runtime,
                action_name="trial",
                label="trial",
                unavailable_message="no undo",
                restore_error_message="could not restore trial",
            ):
                context.runtime.run(context, request)
        except remote_ops.IdaOperationError:
            return {"success": False}

    operation = remote_ops.OperationSpec(name="probe", parse=lambda _: None, run=run, mutation="no_preview")
    result = dispatch_with_runtime(runtime, "probe", {}, module=remote_ops, operation=operation)
    assert result["idac_restore_failed"] == "trial rollback failed"
    assert runtime.value == "changed"
