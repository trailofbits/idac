from __future__ import annotations

import logging
import math
import os
import re
import time
import uuid
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from functools import partial
from http.client import IncompleteRead, ResponseNotReady
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Literal, TypeVar, assert_never

from pydantic import ValidationError

from .compatibility import (
    REMOTE_ENVIRONMENT_CODE,
    compatibility_mismatches,
)
from .errors import cleanup_after_error, cleanup_on_exit, combine_failures, defer_sigint, exception_message
from .operations import MUTATING_OPERATIONS, REMOTE_OPERATIONS
from .wire import PREVIEW_RECEIPT

if TYPE_CHECKING:
    import ida_nexus
    from ida_nexus import DatabaseFileState, DatabaseHandle, DatabaseInstance, DiscoveredDatabase, PythonExecutionResult

    from .host import HostedCommand

_Result = TypeVar("_Result")
RequestMode = Literal["read", "write", "preview"]
RemoteDispatch = Callable[["DatabaseHandle", str, dict[str, object], bool], object]

KEEPALIVE_SECONDS = 300.0
DEFAULT_ANALYSIS_TIMEOUT_SECONDS = 120.0
DISCARD_TIMEOUT_SECONDS = 30.0
SESSION_FINALIZATION_DETAIL = "Nexus session finalization also failed"
HEADLESS_BACKENDS = frozenset({"idalib", "idat"})
REMOTE_OPS_PATH = Path(__file__).with_name("remote_ops.py")


class NexusSessionError(RuntimeError):
    """An ida-nexus failure translated for idac's application boundary."""

    def __init__(
        self,
        message: str,
        *,
        kind: str = "nexus_error",
        status: int | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.details = dict(details or {})


class NexusSelectionError(NexusSessionError):
    """A context could not be resolved to exactly one READY Nexus instance."""


@dataclass(frozen=True)
class NexusApi:
    """The public ida-nexus objects used by :class:`NexusSession`."""

    DatabaseHandle: type[ida_nexus.DatabaseHandle]
    DatabaseOpenOptions: type[ida_nexus.DatabaseOpenOptions]
    RemoteModule: type[ida_nexus.RemoteModule]
    InstanceState: type[ida_nexus.InstanceState]
    NexusError: type[ida_nexus.NexusError]
    discover_databases: Callable[..., list[DiscoveredDatabase]]
    wait_database_released: Callable[..., bool]
    find_database_owner: Callable[..., DatabaseInstance | None]


def load_nexus_api() -> NexusApi:
    """Load only ida-nexus's supported public Python exports."""

    from ida_nexus import (
        DatabaseHandle,
        DatabaseOpenOptions,
        InstanceState,
        NexusError,
        RemoteModule,
        discover_databases,
        find_database_owner,
        get_state_dir,
        wait_database_released,
    )

    def discover_existing(**options: float) -> list[DiscoveredDatabase]:
        # Public discovery initializes its directory. A read-only caller with
        # a fresh profile has no records to discover and needs no state files.
        try:
            get_state_dir().stat()
        except FileNotFoundError:
            return []
        return discover_databases(**options)

    return NexusApi(
        DatabaseHandle=DatabaseHandle,
        DatabaseOpenOptions=DatabaseOpenOptions,
        RemoteModule=RemoteModule,
        InstanceState=InstanceState,
        NexusError=NexusError,
        discover_databases=discover_existing,
        wait_database_released=wait_database_released,
        find_database_owner=find_database_owner,
    )


def translate_nexus_error(error: BaseException) -> NexusSessionError:
    """Translate a public Nexus exception without depending on CLI types."""

    code = getattr(error, "code", None)
    kind = str(code) if code else _error_kind(type(error).__name__)
    raw_status = getattr(error, "status", None)
    status = raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
    raw_details = getattr(error, "details", None)
    details = {str(key): value for key, value in raw_details.items()} if isinstance(raw_details, dict) else {}
    message = str(error).strip() or type(error).__name__
    version_failure = re.search(r"^\[ida-nexus\] (.*requires IDA \d+\.\d+ or newer)\s*$", message, re.MULTILINE)
    if version_failure is not None:
        details["worker_output"] = message
        message = version_failure.group(1)
    translated = NexusSessionError(message, kind=kind, status=status, details=details)
    for note in getattr(error, "__notes__", ()):
        translated.add_note(note)
    return translated


def _verify_closed_files(record_id: str, database: DatabaseFileState, *, require_packed: bool) -> None:
    from ida_nexus import DatabaseCrashedError, NexusConnectionError

    state = database["state"]
    if state == "crashed":
        raise DatabaseCrashedError(f"found a crashed database after release of {record_id}", database)
    if state != "packed" and (state != "missing" or require_packed):
        raise NexusConnectionError(
            f"could not verify retirement of {record_id} at {database['idb_path']}: database state is {state}"
        )


def verify_retired_database(record_id: str, idb_path: str, *, require_packed: bool, timeout: float) -> None:
    """Verify an acknowledged shutdown after release of the exact record."""
    from ida_nexus import NexusConnectionError, find_database_owner, probe_database_state

    deadline = time.monotonic() + timeout
    while True:
        database = probe_database_state(idb_path)
        if database["state"] != "in_use":
            break
        # A successor can acquire the native lock before publishing its record.
        # Observe its identity without acquiring a lease or waiting for it to exit.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        owner = find_database_owner(idb_path, output_database=idb_path, timeout=min(remaining, 1.0))
        if owner is not None:
            if owner.record_id == record_id:
                break
            # Discovery may overlap the successor's checkpoint or native teardown.
            database = probe_database_state(idb_path)
            if database["state"] != "in_use":
                break
            if require_packed and not database["packed_database_exists"]:
                raise NexusConnectionError(
                    f"required packed database is missing after release of {record_id}: {idb_path}"
                )
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    _verify_closed_files(record_id, database, require_packed=require_packed)


def _transport_failure(exc: BaseException | None) -> bool:
    """Only a broken transport leaves delivery ambiguous; protocol and crash errors are final."""
    from ida_nexus import DatabaseDisconnectedError, NexusConnectionError

    return (
        isinstance(exc, NexusConnectionError)
        and not isinstance(exc, DatabaseDisconnectedError)
        and isinstance(exc.__cause__, (OSError, IncompleteRead, ResponseNotReady))
    )


def request_may_be_running(error: BaseException | None) -> bool:
    """An interrupted wait or lost reply leaves completion of the worker request unknown."""
    from ida_nexus import DatabaseDisconnectedError

    if isinstance(error, NexusSessionError):
        if error.kind == "operation_timeout":
            return True
        error = error.__cause__
    if error is None:
        return False
    return (
        not isinstance(error, Exception)
        or isinstance(error, (TimeoutError, DatabaseDisconnectedError))
        or getattr(error, "code", None) == "operation_timeout"
        or _transport_failure(error)
    )


def _is_settled_operation_error(error: Exception) -> bool:
    """Require a decoded worker error before checkpointing an unsuccessful write."""
    from ida_nexus import RemoteError

    cause = error.__cause__ if isinstance(error, NexusSessionError) else error
    # These codes come from the worker's execution boundary. An RPC error can
    # also describe a failure to encode or deliver the outcome of an edit.
    return isinstance(cause, RemoteError) and cause.code in {
        "execution_failed",
        "invalid_code",
        "operation_cancelled",
        "operation_timeout",
        "system_exit",
    }


def save_checkpoint(handle: DatabaseHandle) -> str:
    """Require a save acknowledgement for the selected headless IDB or the GUI's current IDB."""
    instance = handle.instance
    result = handle.save_database()
    if not isinstance(result, dict) or result.get("saved") is not True:
        raise NexusSessionError("Nexus did not confirm that the database was saved", kind="save_failed")
    idb_path = result.get("idb_path")
    if not isinstance(idb_path, str) or not idb_path:
        raise NexusSessionError(
            "Nexus save response did not include an IDB path",
            kind="save_failed",
        )
    if instance.backend in HEADLESS_BACKENDS and Path(idb_path).resolve() != Path(instance.idb_path).resolve():
        raise NexusSessionError(
            f"Nexus saved {idb_path}, but the selected worker owns {instance.idb_path}", kind="save_failed"
        )
    return idb_path


def _discard_remaining(deadline: float, instance: DatabaseInstance, phase: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NexusSessionError(
            f"timed out {phase} for Nexus worker {instance.record_id} at {instance.idb_path}. Discard is unconfirmed.",
            kind="discard_timeout",
            details={"record_id": instance.record_id, "idb_path": instance.idb_path},
        )
    return remaining


def release_lease(handle: DatabaseHandle) -> None:
    # Nexus sets its closed flag before freeing the underlying lease.
    with defer_sigint():
        handle.close()


@contextmanager
def worker_lease(attach: Callable[..., DatabaseHandle], instance: DatabaseInstance) -> Generator[DatabaseHandle]:
    handle = None

    def release() -> None:
        if handle is not None:
            release_lease(handle)

    with defer_sigint() as interruptible, cleanup_on_exit(release, "releasing the worker lease also failed"):
        handle = attach(instance, keepalive=KEEPALIVE_SECONDS)
        with interruptible():
            yield handle


def handoff_worker_lease(
    handle: DatabaseHandle,
    attach: Callable[..., DatabaseHandle],
    take_custody: Callable[[DatabaseHandle], None],
    *,
    retry_deadline: float | None = None,
) -> BaseException | None:
    """Replace a lease on its exact record before releasing the original connection."""
    instance = handle.instance
    delay = 0.25
    transferred = False
    failure = None
    try:
        while True:
            if retry_deadline is not None:
                _discard_remaining(retry_deadline, instance, "acquiring a discard lease")
            try:
                with defer_sigint():
                    fresh = attach(instance, keepalive=KEEPALIVE_SECONDS)
                    take_custody(fresh)
                    transferred = True
                break
            except Exception as error:
                if retry_deadline is None or not _transport_failure(error) or not handle.connected:
                    raise
                if delay == 0.25:
                    logging.getLogger(__name__).warning(
                        "Cannot reach %s for discard. Keeping the original lease and retrying.", instance.record_id
                    )
                time.sleep(min(delay, _discard_remaining(retry_deadline, instance, "acquiring a discard lease")))
                delay = min(delay * 2, 2.0)
    except BaseException as primary:
        if not transferred:
            cleanup_after_error(
                partial(release_lease, handle), primary, "releasing the original worker lease also failed"
            )
            raise
        failure = primary
    try:
        release_lease(handle)
    except BaseException as error:
        # The caller still owns the new lease and must finish recovery on it.
        return (
            error
            if failure is None
            else combine_failures(failure, error, "releasing the original worker lease also failed")
        )
    return failure


def packed_checkpoint(path: Path) -> tuple[int, int, int, int] | OSError | None:
    """Detect a replaced or rewritten packed file when a shutdown reply is lost."""
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        # Metadata uncertainty must not prevent an actual discard request.
        return exc
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


@dataclass
class DiscardCleanup(AbstractContextManager["DiscardCleanup"]):
    """Defer checkpoint inspection failures until cleanup finishes, preserving their order."""

    error: BaseException | None = None

    def record(self, error: BaseException, context: str) -> BaseException:
        self.error = error if self.error is None else combine_failures(self.error, error, context)
        return self.error

    def inspect_checkpoint(self, path: Path) -> tuple[int, int, int, int] | BaseException | None:
        try:
            return packed_checkpoint(path)
        except BaseException as error:
            self.record(error, "checkpoint inspection also failed")
            return error

    def requires_packed_file(self, path: Path) -> bool:
        checkpoint = self.inspect_checkpoint(path)
        if isinstance(checkpoint, BaseException):
            # A transient stat failure cannot distinguish a new database from an
            # existing checkpoint. Recheck once while the worker is still leased.
            checkpoint = self.inspect_checkpoint(path)
        return checkpoint is not None

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        if self.error is not None:
            if exc is not None and combine_failures(self.error, exc, "worker cleanup also failed") is exc:
                return
            raise self.error


def request_worker_discard(
    handle: DatabaseHandle,
    *,
    require_packed: bool,
    cleanup: DiscardCleanup,
    on_packed_required: Callable[[], None] | None = None,
    wait_for_release: Callable[..., bool],
    timeout: float,
    retry_while_leased: bool = False,
    wait_for_interrupted_work: bool = False,
) -> bool:
    """Retire the worker and return whether final verification must find a packed database."""
    from ida_nexus import (
        DatabaseCrashedError,
        DatabaseDisconnectedError,
        NexusConnectionError,
        RemoteError,
        probe_database_state,
    )

    deadline = time.monotonic() + timeout
    instance = handle.instance
    path = Path(instance.idb_path)

    def observe_checkpoint() -> tuple[int, int, int, int] | BaseException | None:
        nonlocal require_packed
        current = cleanup.inspect_checkpoint(path)
        if isinstance(current, tuple) and not require_packed:
            require_packed = True
            if on_packed_required is not None:
                on_packed_required()
        return current

    def confirm_budget() -> None:
        if time.monotonic() > deadline:
            cleanup.record(
                NexusSessionError(
                    f"discard confirmation for Nexus worker {instance.record_id} at {instance.idb_path} "
                    "arrived after the deadline",
                    kind="discard_timeout",
                    details={"record_id": instance.record_id, "idb_path": instance.idb_path},
                ),
                "verifying discard timing",
            )

    checkpoint = observe_checkpoint()
    delay = 0.25
    retrying = False
    busy_delay = 0.05
    while True:
        _discard_remaining(deadline, instance, "requesting discard")
        try:
            handle.shutdown_database(save=False)
            # Retain an acknowledgement even when it arrived too late to
            # report success. The caller still needs it to verify release.
            confirm_budget()
            return require_packed
        except (NexusConnectionError, RemoteError) as exc:
            if isinstance(exc, DatabaseCrashedError):
                raise
            if isinstance(exc, RemoteError) and exc.code in {"instance_shared", "instance_busy"}:
                waiting_for_work = exc.code == "instance_busy" and wait_for_interrupted_work and handle.connected
                if waiting_for_work:
                    # Nexus checks exclusivity before reporting busy. Our request can
                    # still be running even though its original connection was closed.
                    if busy_delay == 0.05:
                        logging.getLogger(__name__).warning(
                            "Waiting for interrupted work on %s before discarding it.", handle.instance.record_id
                        )
                    delay_for_work = busy_delay
                    busy_delay = min(busy_delay * 2, 2.0)
                else:
                    delay_for_work = 0.05
                remaining = max(0.0, deadline - time.monotonic())
                if remaining > 0:
                    time.sleep(min(delay_for_work, remaining))
                observed = observe_checkpoint()
                if not retrying:
                    # Other clients can save during a refusal. After a lost reply,
                    # keep the fingerprint from before the ambiguous request.
                    checkpoint = observed
                _discard_remaining(deadline, instance, "waiting for the worker to accept discard")
                continue
            draining = isinstance(exc, RemoteError) and exc.code == "instance_draining"
            finishing = retrying and (draining or isinstance(exc, DatabaseDisconnectedError))
            if not finishing and not _transport_failure(exc):
                raise
            can_retry = retry_while_leased and not finishing and handle.connected
            remaining = max(0.0, deadline - time.monotonic())
            wait = min(delay, remaining) if can_retry else remaining
            if wait_for_release(instance, timeout=wait):
                # Without a reply, another owner's open IDB cannot establish discard.
                _verify_closed_files(
                    handle.instance.record_id,
                    probe_database_state(path),
                    require_packed=require_packed or checkpoint is not None,
                )
                if isinstance(checkpoint, BaseException):
                    raise NexusConnectionError(
                        f"could not inspect {path} before discard: {exception_message(checkpoint)}"
                    ) from exc
                if checkpoint is None:
                    raise NexusConnectionError(
                        f"could not confirm discard of {instance.record_id}: no packed checkpoint to verify"
                    ) from exc
                if packed_checkpoint(path) != checkpoint:
                    raise NexusConnectionError(
                        f"could not confirm discard of {handle.instance.record_id}: the packed checkpoint changed"
                    ) from exc
                confirm_budget()
                return require_packed
            # Release is unconfirmed. Keep evidence acquired during the wait
            # without replacing the fingerprint from before the lost reply.
            observe_checkpoint()
            _discard_remaining(deadline, instance, "verifying worker release after a lost discard reply")
            if not can_retry:
                raise
            if not retrying:
                logging.getLogger(__name__).warning(
                    "Discard has no reply from %s. Keeping the lease while the discard budget remains.",
                    handle.instance.record_id,
                )
            retrying = True
            delay = min(delay * 2, 2.0)


def list_targets(timeout: float | None = None) -> list[dict[str, object]]:
    """Discover Nexus databases without opening or leasing one."""

    session = NexusSession(timeout=timeout)
    try:
        return session.list_targets()
    finally:
        session.close()


def _error_kind(class_name: str) -> str:
    pieces: list[str] = []
    current = ""
    for character in class_name:
        if character.isupper() and current:
            pieces.append(current)
            current = character.lower()
        else:
            current += character.lower()
    if current:
        pieces.append(current)
    return "_".join(pieces)


def _target_row(discovered: DiscoveredDatabase) -> dict[str, object]:
    from .host import HostedCommand, host_status

    instance = discovered.instance
    row = {
        "record_id": instance.record_id,
        "state": discovered.state.value,
        "detail": discovered.detail,
        "backend": instance.backend,
        "pid": instance.pid,
        "idb_path": instance.idb_path,
        "exe_path": instance.exe_path,
        "managed": instance.managed,
        "started_at": instance.started_at,
    }
    command = HostedCommand.for_instance(instance.record_id)
    if command is not None:
        state = host_status(command.directory.name)
        row["session_status"] = state["status"]
        row["session_idle_timeout"] = state["idle_timeout"]
        row["session_idle_remaining"] = (
            max(0.0, state["idle_deadline"] - time.monotonic())
            if state["status"] == "ready" or state["status"] == "recovery_required"
            else None
        )
        if state.get("error"):
            row["session_error"] = state["error"]
    return row


def dispatch(db: object, op: str, params: dict[str, object], preview: bool) -> object:
    """Import-safe declaration matched to ``remote_ops.dispatch`` by Nexus."""

    ...


def worker_environment(key: Literal["IDAC_HOST_ID", "IDAC_LAUNCH_ID"], token: str) -> dict[str, str]:
    """Give a new worker its own identity even when the launching process is itself a worker."""
    environment = os.environ.copy()
    environment.pop("IDAC_HOST_ID", None)
    environment.pop("IDAC_LAUNCH_ID", None)
    environment[key] = token
    return environment


def read_worker_identity(handle: DatabaseHandle, variable: str, *, timeout: float | None) -> str | None:
    """Read launch identity using only stdlib, independently of compatibility."""
    execution = handle.execute_python(
        f"import os\nresult = os.environ.get({variable!r})",
        timeout=timeout,
        operation_label="idac: worker identity check",
        persist_globals=False,
        filename="<idac-worker-identity>",
    )
    if not isinstance(execution, dict) or "result" not in execution:
        raise NexusSessionError("Nexus returned an invalid worker identity response", kind="host_identity_error")
    token = execution["result"]
    if token is not None and not isinstance(token, str):
        raise NexusSessionError("Nexus returned an invalid worker identity", kind="host_identity_error")
    return token


def read_remote_environment(handle: DatabaseHandle, *, timeout: float | None = None) -> dict[str, object]:
    """Read runtime versions and host identity before any database operation."""

    execution = handle.execute_python(
        REMOTE_ENVIRONMENT_CODE,
        timeout=timeout,
        operation_label="idac: compatibility check",
        persist_globals=False,
        filename="<idac-compatibility>",
    )
    environment = execution.get("result") if isinstance(execution, dict) else None
    if not isinstance(environment, dict):
        raise NexusSessionError(
            "Nexus returned an invalid remote environment response",
            kind="unsupported_remote_environment",
        )
    return environment


def validate_remote_environment(environment: dict[str, object]) -> None:
    """Validate a client or persistent owner's remote runtime before use."""
    mismatches = compatibility_mismatches(environment)
    if mismatches:
        raise NexusSessionError(
            "unsupported remote IDA environment: " + "; ".join(mismatches),
            kind="unsupported_remote_environment",
            details={"environment": environment, "mismatches": mismatches},
        )


# A launch UUID requires a matching worker token before discard.
_DiscardAuthority = uuid.UUID | Literal["authorized"]


@dataclass(frozen=True)
class _UncertainChanges:
    """A headless worker must discard. A failed save must also be reported at close."""

    save_error: BaseException | None = None


class NexusSession:
    """One lazily acquired Nexus database lease for a top-level idac command."""

    def __init__(
        self,
        locator: str | Path | None = None,
        instance_id: str | None = None,
        timeout: float | None = None,
        *,
        api: NexusApi | None = None,
        remote_module_path: str | Path = REMOTE_OPS_PATH,
    ) -> None:
        if locator is not None and instance_id is not None:
            raise ValueError("locator and instance_id are mutually exclusive")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number or None")

        locator_text = str(locator).strip() if locator is not None else None
        if locator_text == "":
            raise ValueError("locator must not be empty")
        if locator_text is not None:
            lowered = locator_text.lower()
            if lowered.endswith(".idb"):
                raise ValueError("convert the .idb database to .i64")
            if lowered.startswith(("db:", "pid:", "module:")):
                raise ValueError("pass an .i64 or binary path, or use an exact Nexus record ID")

        instance_text = instance_id.strip() if instance_id is not None else None
        if instance_text == "":
            raise ValueError("instance_id must not be empty")

        self.locator = locator_text
        self.instance_id = instance_text
        self.timeout = float(timeout) if timeout is not None else None
        self._api = api
        self._remote_module_path = Path(remote_module_path)
        self._handle: DatabaseHandle | None = None
        self._dispatch: RemoteDispatch | None = None
        self._active_operation_label: str | None = None
        self._changes: Literal["clean", "dirty"] | _UncertainChanges = "clean"
        self._closed = False
        self._terminal_error: BaseException | None = None
        self._host_command: HostedCommand | None = None

    @property
    def handle(self) -> DatabaseHandle:
        """Return the session's single handle, acquiring it on first use."""

        return self._get_handle()

    def execute_operation(
        self,
        op: str,
        params: dict[str, object],
        *,
        preview: bool = False,
        operation_label: str | None = None,
    ) -> object:
        """Dispatch one JSON-native idac operation through ``RemoteModule``."""

        self._ensure_open()
        if not isinstance(op, str) or not op.strip():
            raise ValueError("op must be a non-empty string")
        if not isinstance(params, dict):
            raise TypeError("params must be a dictionary")
        if not isinstance(preview, bool):
            raise TypeError("preview must be a boolean")
        if op not in REMOTE_OPERATIONS:
            raise ValueError(f"unsupported operation: {op}")

        self._checkpoint_before_request()
        remote_dispatch = self._get_dispatch()
        handle = self._get_handle()
        self._active_operation_label = operation_label or f"idac: {op}"
        mode: RequestMode = "read"
        if op in MUTATING_OPERATIONS:
            mode = "preview" if preview else "write"
        try:
            return self._execute_request(lambda: remote_dispatch(handle, op, dict(params), preview), mode=mode)
        finally:
            self._active_operation_label = None

    def execute_python(
        self,
        code: str,
        *,
        filename: str | None = None,
        operation_label: str | None = None,
        validate_result: Callable[[object], None] | None = None,
    ) -> PythonExecutionResult:
        """Execute Python and validate its result before making the write eligible for checkpointing."""

        self._ensure_open()
        if not isinstance(code, str) or not code.strip():
            raise ValueError("code must be a non-empty string")
        self._checkpoint_before_request()
        handle = self._get_handle()

        def validate(execution: PythonExecutionResult) -> None:
            if (
                not isinstance(execution, dict)
                or "result" not in execution
                or not isinstance(execution.get("stdout"), str)
                or not isinstance(execution.get("stderr"), str)
            ):
                raise NexusSessionError("Nexus returned an invalid Python result", kind="invalid_python_result")
            if validate_result is not None:
                validate_result(execution["result"])

        return self._execute_request(
            lambda: handle.execute_python(
                code,
                timeout=self.timeout,
                operation_label=operation_label or "idac: py exec",
                persist_globals=False,
                filename=filename,
            ),
            mode="write",
            opaque_write=True,
            validate_result=validate,
        )

    def _checkpoint_before_request(self) -> None:
        """Preserve completed headless edits if the next request is interrupted and the worker must be discarded."""
        if self._changes == "dirty" and self._get_handle().instance.backend in HEADLESS_BACKENDS:
            self.save_database()

    def _execute_request(
        self,
        action: Callable[[], _Result],
        *,
        mode: RequestMode,
        opaque_write: bool = False,
        validate_result: Callable[[_Result], None] | None = None,
    ) -> _Result:
        """Apply the same failure and interruption semantics to both execution entry points."""
        reply_received = False
        try:
            result = self._call_nexus(action)
            reply_received = True
            if validate_result is not None:
                validate_result(result)
            if mode == "preview":
                try:
                    PREVIEW_RECEIPT.validate_python(result, strict=True)
                except ValidationError as exc:
                    fields = ", ".join(
                        ".".join(map(str, error["loc"])) or "response" for error in exc.errors(include_input=False)
                    )
                    raise NexusSessionError(
                        f"invalid mutation preview response ({fields}); rollback could not be confirmed",
                        kind="invalid_preview_result",
                    ) from exc
            elif mode == "write":
                if not isinstance(result, dict):
                    raise NexusSessionError("Nexus returned an invalid mutation result", kind="invalid_mutation_result")
                if not opaque_write and "idac_restore_failed" in result:
                    message = result.get("idac_restore_failed")
                    raise NexusSessionError(
                        message if isinstance(message, str) and message else "could not confirm mutation rollback",
                        kind="restore_failed",
                        details={"traceback": result.get("traceback")},
                    )
                if opaque_write or result.get("success") is not False:
                    self._changes = "dirty"
            return result
        except Exception as exc:
            if mode == "preview":
                self._poison_uncertain_session(
                    exc,
                    gui_note=(
                        "the failed GUI preview may have left unsaved in-memory changes; "
                        "inspect or undo them in IDA before saving"
                    ),
                )
            elif mode == "write":
                if isinstance(exc, NexusSessionError) and exc.kind == "restore_failed":
                    self._poison_uncertain_session(
                        exc, gui_note="the GUI mutation could not be restored; inspect in-memory changes before saving"
                    )
                elif not reply_received and _is_settled_operation_error(exc):
                    self._changes = "dirty"
                else:
                    self._poison_uncertain_session(
                        exc, gui_note="the GUI mutation has no usable reply; inspect in-memory changes before saving"
                    )
            raise
        except BaseException as exc:
            # Control can leave a synchronous request while the worker is still executing it.
            if mode != "read":
                self._poison_uncertain_session(
                    exc,
                    gui_note=(
                        "the interrupted GUI request may have left unsaved in-memory changes; idac did not save them"
                    ),
                )
            else:
                self._terminal_error = exc
            raise

    def save_database(self) -> dict[str, object]:
        """Explicitly checkpoint the selected database, including GUI databases."""

        self._ensure_open()
        handle = self._get_handle()
        try:
            return self._save_handle(handle)
        except BaseException as exc:
            # A failed save has an uncertain outcome. Do not issue another save
            # from close() or allow later operations to continue on this session.
            self._changes = _UncertainChanges(save_error=exc)
            self._terminal_error = exc
            raise

    def _save_handle(self, handle: DatabaseHandle) -> dict[str, object]:
        path = self._call_nexus(lambda: save_checkpoint(handle))
        self._changes = "clean"
        return {"saved": True, "path": path}

    def list_targets(self) -> list[dict[str, object]]:
        """Return sanitized public discovery records without acquiring a lease."""

        self._ensure_open()
        discovered = self._call_nexus(self._discover_databases)
        rows = [_target_row(item) for item in discovered]
        return sorted(rows, key=lambda row: str(row["record_id"]))

    def close(self) -> None:
        """Deterministically finalize and release this session once."""

        with defer_sigint() as interruptible:
            self._finalize(interruptible)

    def _finalize(self, interruptible: Callable[[], AbstractContextManager[None]]) -> None:
        if self._closed:
            return
        handle = self._handle
        failure: BaseException | None = None
        discard = False
        try:
            self._closed = True
            self._handle = None
            self._dispatch = None
            if handle is not None:
                headless = handle.instance.backend in HEADLESS_BACKENDS
                match self._changes:
                    case _UncertainChanges(save_error=failure):
                        discard = headless
                    case "dirty":
                        if headless:
                            with interruptible():
                                self._save_handle(handle)
                    case "clean":
                        pass
                    case unhandled:
                        assert_never(unhandled)
        except BaseException as exc:
            failure = self._terminal_error = exc
            discard = handle is not None and handle.instance.backend in HEADLESS_BACKENDS
        finally:
            try:
                if handle is not None:
                    if discard:
                        self._discard_headless_handle(handle, authority="authorized")
                    else:
                        self._call_nexus(partial(release_lease, handle))
            except BaseException as cleanup_error:
                context = (
                    "discarding the headless worker after save failure also failed"
                    if discard
                    else "releasing the Nexus lease also failed"
                )
                failure = cleanup_error if failure is None else combine_failures(failure, cleanup_error, context)
            finally:
                self._handle = None
                self._dispatch = None
                if self._host_command is not None:
                    try:
                        self._host_command.finish(
                            uncertain=isinstance(self._changes, _UncertainChanges) or failure is not None
                        )
                    except BaseException as exc:
                        failure = (
                            exc
                            if failure is None
                            else combine_failures(failure, exc, "finalizing hosted command state also failed")
                        )
        if failure is not None:
            raise failure

    def _discard_headless_handle(self, handle: DatabaseHandle, *, authority: _DiscardAuthority) -> None:
        """Hand off custody and retire the worker only if any required launch proof matches."""

        if self._host_command is not None:
            # The host owns shutdown. close()/initialization cleanup records
            # recovery_required before releasing the command lock, so no other
            # cooperating client can checkpoint the uncertain database.
            self._call_nexus(partial(release_lease, handle))
            return
        instance = handle.instance
        deadline = time.monotonic() + DISCARD_TIMEOUT_SECONDS
        release_error: BaseException | None = None
        cleanup = DiscardCleanup()
        discard_handle: DatabaseHandle | None = None
        required_after_discard: bool | None = None
        interrupted = request_may_be_running(self._terminal_error)
        packed_before_close = cleanup.requires_packed_file(Path(instance.idb_path))
        try:
            # Keep custody through the handoff. An interrupted RPC may need a
            # fresh handle, but releasing the last lease starts the idle-save timer.
            def take_custody(fresh: DatabaseHandle) -> None:
                nonlocal discard_handle
                discard_handle = fresh

            release_error = self._call_nexus(
                lambda: handoff_worker_lease(
                    handle, self._nexus.DatabaseHandle.attach, take_custody, retry_deadline=deadline
                )
            )
            recovery = discard_handle
            assert recovery is not None
            if release_error is not None and not isinstance(release_error, Exception):
                cleanup.record(release_error, "releasing the Nexus lease also failed")
                release_error = None

            # The original lease may still be live with an unread RPC reply. All
            # recovery requests, including an outstanding identity check, use the new lease.
            if authority == "authorized" or authority.hex == self._call_nexus(
                lambda: read_worker_identity(
                    recovery,
                    "IDAC_LAUNCH_ID",
                    timeout=_discard_remaining(deadline, instance, "verifying worker ownership"),
                )
            ):
                required_after_discard = self._call_nexus(
                    lambda: request_worker_discard(
                        recovery,
                        require_packed=packed_before_close,
                        cleanup=cleanup,
                        wait_for_release=self._nexus.wait_database_released,
                        timeout=_discard_remaining(deadline, instance, "requesting discard"),
                        retry_while_leased=True,
                        wait_for_interrupted_work=interrupted,
                    )
                )
        except BaseException as exc:
            cleanup.record(exc, "requesting discard also failed")
        finally:
            if discard_handle is not None:
                try:
                    self._call_nexus(partial(release_lease, discard_handle))
                except BaseException as exc:
                    cleanup.record(exc, "releasing the discard lease also failed")
        if required_after_discard is not None:
            try:
                released = self._call_nexus(
                    lambda: self._nexus.wait_database_released(
                        instance,
                        timeout=max(0.0, deadline - time.monotonic()),
                    )
                )
                if released is not True:
                    raise NexusSessionError(
                        f"Nexus worker {instance.record_id} at {instance.idb_path} "
                        "did not terminate after accepting discard",
                        kind="discard_timeout",
                        details={"record_id": instance.record_id, "idb_path": instance.idb_path},
                    )
                self._call_nexus(
                    lambda: verify_retired_database(
                        instance.record_id,
                        instance.idb_path,
                        require_packed=required_after_discard,
                        timeout=max(0.0, deadline - time.monotonic()),
                    )
                )
                if time.monotonic() > deadline:
                    raise NexusSessionError(
                        f"discard was verified after the deadline for Nexus worker {instance.record_id} "
                        f"at {instance.idb_path}",
                        kind="discard_timeout",
                        details={"record_id": instance.record_id, "idb_path": instance.idb_path},
                    )
            except BaseException as exc:
                cleanup.record(exc, "waiting for the discarded Nexus worker also failed")
        if cleanup.error is not None:
            failure = combine_failures(cleanup.error, release_error, "releasing the Nexus lease also failed")
            if required_after_discard is None and not (
                isinstance(failure, NexusSessionError) and failure.details.get("record_id") == instance.record_id
            ):
                failure.add_note(
                    f"Discard is unconfirmed for Nexus worker {instance.record_id} at {instance.idb_path}."
                )
            if (
                required_after_discard is None
                and authority == "authorized"
                and isinstance(failure, NexusSessionError)
                and failure.kind == "discard_timeout"
            ):
                failure.add_note(
                    "If the worker is still running, attach to its exact record with ida_nexus and call "
                    "shutdown_database(save=False) once it is idle. Nexus may save when its keepalive expires."
                )
            raise failure
        if release_error is not None:
            if isinstance(release_error, self._nexus.NexusError):
                raise translate_nexus_error(release_error) from release_error
            raise release_error

    def _poison_uncertain_session(self, error: BaseException, *, gui_note: str) -> None:
        """Prevent further use and select discard semantics for uncertain state."""

        self._changes = _UncertainChanges()
        self._terminal_error = error
        if self._handle is not None and self._handle.instance.backend == "gui":
            error.add_note(gui_note)

    def __enter__(self) -> NexusSession:
        self._ensure_open()
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        exc: BaseException | None,
        _traceback: object | None,
    ) -> None:
        if exc is None:
            self.close()
        else:
            cleanup_after_error(self.close, exc, SESSION_FINALIZATION_DETAIL)

    @property
    def _nexus(self) -> NexusApi:
        if self._api is None:
            self._api = load_nexus_api()
        return self._api

    def _get_handle(self) -> DatabaseHandle:
        self._ensure_open()
        if self._handle is not None:
            return self._handle
        try:
            with defer_sigint() as interruptible:
                return self._initialize(interruptible)
        except KeyboardInterrupt as exc:
            if self._handle is not None:
                # Initialization finished before the deferred signal was delivered.
                cleanup_after_error(self.close, exc, SESSION_FINALIZATION_DETAIL)
            raise

    def _initialize(self, interruptible: Callable[[], AbstractContextManager[None]]) -> DatabaseHandle:
        authority: _DiscardAuthority | None = None
        handle = None
        uncertain = False

        def take_custody(lease: DatabaseHandle, launch: uuid.UUID | None) -> None:
            nonlocal handle, authority
            handle = self._handle = lease
            authority = launch

        try:
            with interruptible():
                self._call_nexus(partial(self._open_handle, take_custody))
                active = handle
                assert active is not None
                self._acquire_host_command(active.instance.record_id)
                environment = self._call_nexus(lambda: read_remote_environment(active, timeout=self.timeout))
                host_id = environment.get("idac_host_id")
                if host_id is not None and host_id != "":
                    # Registration may have appeared during the probe. Only the exact
                    # record mapping authorizes admission; a host token can be inherited.
                    authority = None
                    if not isinstance(host_id, str):
                        raise NexusSessionError("Nexus returned an invalid worker identity", kind="host_identity_error")
                    self._acquire_host_command(active.instance.record_id, expected_host_id=host_id)
                elif authority is not None:
                    authority = "authorized" if environment.get("idac_launch_id") == authority.hex else None
                validate_remote_environment(environment)
                if active.instance.backend in HEADLESS_BACKENDS:
                    # Autoanalysis can change the database. The preceding environment probe only reads metadata.
                    uncertain = True
                    analysis_timeout = self.timeout if self.timeout is not None else DEFAULT_ANALYSIS_TIMEOUT_SECONDS
                    analysis = self._call_nexus(lambda: active.wait_autoanalysis(timeout=analysis_timeout))
                    if not isinstance(analysis, dict) or analysis.get("complete") is not True:
                        raise NexusSessionError(
                            "Nexus did not confirm that headless autoanalysis completed",
                            kind="analysis_incomplete",
                        )
        except BaseException as exc:
            failure = exc
            self._terminal_error = exc
            try:
                if handle is not None:
                    if (
                        authority is not None
                        and handle.instance.managed
                        and handle.instance.backend in HEADLESS_BACKENDS
                    ):
                        self._discard_headless_handle(handle, authority=authority)
                    else:
                        self._call_nexus(partial(release_lease, handle))
            except BaseException as close_error:
                uncertain = True
                failure = combine_failures(
                    exc,
                    close_error,
                    "cleaning up the Nexus lease after initialization failure also failed",
                )
            finally:
                self._handle = None
                self._dispatch = None
                if self._host_command is not None:
                    try:
                        self._host_command.finish(uncertain=uncertain)
                    except BaseException as state_error:
                        stage = "attachment" if handle is None else "initialization"
                        failure = combine_failures(
                            failure, state_error, f"recording hosted {stage} failure also failed"
                        )
            if failure is not exc:
                self._terminal_error = failure
                raise failure from exc
            raise
        return active

    def _open_handle(self, take_custody: Callable[[DatabaseHandle, uuid.UUID | None], None]) -> None:
        if self.locator is not None:
            # Locate a hosted worker before taking a lease. Queued idac
            # clients must not keep extra leases alive while the owner drains.
            instance = (
                self._nexus.find_database_owner(self.locator)
                if self.timeout is None
                else self._nexus.find_database_owner(self.locator, timeout=self.timeout)
            )
            if instance is None or not self._acquire_host_command(instance.record_id):
                launch = uuid.uuid4()
                open_options = partial(
                    self._nexus.DatabaseOpenOptions,
                    keepalive=KEEPALIVE_SECONDS,
                    auto_analysis=True,
                    worker_env=worker_environment("IDAC_LAUNCH_ID", launch.hex),
                )
                options = open_options() if self.timeout is None else open_options(startup_timeout=self.timeout)
                # The public provider combines startup and lease acquisition.
                with defer_sigint():
                    take_custody(self._nexus.DatabaseHandle.open(self.locator, options=options), launch)
                return
        else:
            instance = self._select_instance()
            self._acquire_host_command(instance.record_id)
        with defer_sigint():
            take_custody(self._nexus.DatabaseHandle.attach(instance, keepalive=KEEPALIVE_SECONDS), None)

    def _acquire_host_command(self, record_id: str, *, expected_host_id: str | None = None) -> bool:
        """Reserve the exact hosted command, reusing admission if already held."""
        from .host import HostedCommand, reject_legacy_host

        if self._host_command is None:
            self._host_command = HostedCommand.for_instance(record_id)
            if self._host_command is None:
                reject_legacy_host(record_id)
        if expected_host_id is not None and (
            self._host_command is None or self._host_command.directory.name != expected_host_id
        ):
            raise NexusSessionError(
                "worker is starting or lacks a matching idac host registration", kind="host_unavailable"
            )
        if self._host_command is None:
            return False
        if self._host_command.lock.fd is None:
            self._host_command.acquire(self.timeout or DEFAULT_ANALYSIS_TIMEOUT_SECONDS)
        return True

    def _select_instance(self) -> DatabaseInstance:
        discovered = self._discover_databases()
        ready_state = self._nexus.InstanceState.READY
        record_id = self.instance_id
        if record_id is None:
            ready = [item.instance.record_id for item in discovered if item.state == ready_state]
            if not ready:
                unavailable = ", ".join(f"{item.instance.record_id} ({item.state.value})" for item in discovered)
                suffix = f"; discovered: {unavailable}" if unavailable else ""
                raise NexusSelectionError(f"no READY Nexus database instance found{suffix}", kind="no_ready_instance")
            if len(ready) > 1:
                records = ", ".join(sorted(ready))
                raise NexusSelectionError(
                    f"multiple READY Nexus database instances found: {records}; pass --instance or --context",
                    kind="ambiguous_instance",
                )
            (record_id,) = ready

        matches = [item for item in discovered if item.instance.record_id == record_id]
        if not matches:
            available = ", ".join(sorted(item.instance.record_id for item in discovered)) or "none"
            raise NexusSelectionError(
                f"Nexus instance {record_id!r} was not found; available record IDs: {available}",
                kind="instance_not_found",
            )
        if len(matches) != 1:
            raise NexusSelectionError(f"multiple Nexus records have ID {record_id!r}", kind="ambiguous_instance")
        (selected,) = matches
        if selected.state != ready_state:
            detail = f": {selected.detail}" if selected.detail else ""
            raise NexusSelectionError(
                f"Nexus instance {record_id!r} is {selected.state.value}{detail}", kind="instance_not_ready"
            )
        return selected.instance

    def _discover_databases(self) -> list[DiscoveredDatabase]:
        if self.timeout is None:
            return self._nexus.discover_databases()
        return self._nexus.discover_databases(timeout=self.timeout)

    def _get_dispatch(self) -> RemoteDispatch:
        if self._dispatch is not None:
            return self._dispatch
        if not self._remote_module_path.is_file():
            raise NexusSessionError(
                f"idac remote operation bundle is missing: {self._remote_module_path}",
                kind="remote_bundle_missing",
            )
        module = self._nexus.RemoteModule(
            self._remote_module_path,
            codec="json",
            operation_label=lambda: self._active_operation_label,
        )
        self._dispatch = module.function(database=True, timeout=self.timeout)(dispatch)
        return self._dispatch

    def _call_nexus(self, action: Callable[[], _Result]) -> _Result:
        api = self._nexus
        try:
            return action()
        except api.NexusError as exc:
            raise translate_nexus_error(exc) from exc

    def _ensure_open(self) -> None:
        if self._closed:
            raise NexusSessionError("Nexus session is closed", kind="session_closed")
        if self._terminal_error is not None:
            raise self._terminal_error


__all__ = [
    "DEFAULT_ANALYSIS_TIMEOUT_SECONDS",
    "DISCARD_TIMEOUT_SECONDS",
    "KEEPALIVE_SECONDS",
    "NexusApi",
    "NexusSelectionError",
    "NexusSession",
    "NexusSessionError",
    "list_targets",
    "load_nexus_api",
    "translate_nexus_error",
]
