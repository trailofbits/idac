"""Host-owned Nexus workers and cooperative command finalization on Linux.

The files here belong to idac, not Nexus's registry. Database access and shutdown
always use Nexus's public API. Every cooperating idac command holds the command
lock through checkpoint/release; an abandoned command requires explicit discard.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shlex
import signal
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from packaging.version import InvalidVersion, Version

from .errors import cleanup_after_error, cleanup_on_exit, combine_failures, defer_sigint, exception_message
from .host_state import (
    HOST_PROTOCOL_VERSION,
    HOST_RECORD,
    HOST_REGISTRATION,
    BusyHost,
    DeadHost,
    FailedHost,
    HostRecord,
    HostRegistration,
    IdleHost,
    LiveHost,
    ReadyNotice,
    RetiringHost,
    ShutdownOutcome,
    StoppedHost,
    StoppingHost,
    stopped_record,
)
from .nexus import (
    DEFAULT_TIMEOUT_SECONDS,
    HEADLESS_BACKENDS,
    KEEPALIVE_SECONDS,
    DiscardCleanup,
    NexusSessionError,
    handoff_worker_lease,
    read_remote_environment,
    read_worker_identity,
    release_lease,
    request_may_be_running,
    request_worker_discard,
    save_checkpoint,
    translate_nexus_error,
    validate_remote_environment,
    verify_retired_database,
    worker_environment,
    worker_lease,
)

if TYPE_CHECKING:
    from ida_nexus import DatabaseHandle

DEFAULT_IDLE_TIMEOUT_SECONDS = 600.0


class HostLock:
    """A process-scoped lock that is released even when a client is killed."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd: int | None = None

    def acquire(self, timeout: float = 0.0, *, shared: bool = False, busy_message: str | None = None) -> bool:
        if sys.platform != "linux":
            raise NexusSessionError("persistent idac targets currently require Linux", kind="host_unsupported")
        import fcntl

        deadline = time.monotonic() + timeout
        mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        fd = None

        def release_unclaimed() -> None:
            if fd is not None and self.fd != fd:
                with defer_sigint():
                    os.close(fd)

        try:
            with cleanup_on_exit(release_unclaimed, f"closing unclaimed {self.path.name} also failed"):
                try:
                    with defer_sigint():
                        fd = os.open(self.path, os.O_RDONLY if shared else os.O_CREAT | os.O_RDWR, 0o600)
                except FileNotFoundError as exc:
                    raise NexusSessionError(f"missing host lock: {self.path}", kind="host_state_error") from exc
                while True:
                    try:
                        fcntl.flock(fd, mode | fcntl.LOCK_NB)
                        self.fd = fd
                        return True
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            if busy_message is not None:
                                raise NexusSessionError(busy_message, kind="host_busy") from None
                            return False
                        time.sleep(min(0.05, remaining))
        except BaseException as exc:
            if fd is not None and self.fd == fd:
                cleanup_after_error(self.release, exc, f"releasing {self.path.name} also failed")
            raise

    def release(self) -> None:
        with defer_sigint():
            if self.fd is not None:
                fd, self.fd = self.fd, None
                # Linux consumes the descriptor even when close reports a late error.
                os.close(fd)


def _host_root() -> Path:
    from ida_nexus import get_state_dir

    return get_state_dir().resolve() / "idac-hosts"


def _record_path(record_id: str, *, legacy: bool = False) -> Path:
    # The 0.20.0 client reads record-*.json and uses a different host lock and state format.
    prefix = "record" if legacy else "worker"
    return _host_root() / f"{prefix}-{hashlib.sha256(record_id.encode()).hexdigest()}.json"


def reject_legacy_host(record_id: str, *, discard: bool = False) -> None:
    if _record_path(record_id, legacy=True).is_file():
        command = f"./scripts/close-legacy-host.py close --instance {shlex.quote(record_id)}"
        if discard:
            command += " --discard"
        raise NexusSessionError(
            f"worker {record_id} belongs to an idac 0.20.0 host. Run `{command}` from the idac skill directory, "
            "then reopen the database",
            kind="legacy_host",
        )


def _read_state(directory: Path) -> HostRecord:
    try:
        state = HOST_RECORD.validate_json(
            (directory / "state.json").read_text(encoding="utf-8"), strict=True, extra="forbid"
        )
        if state["host_id"] != directory.name:
            raise ValueError("invalid host identity")
        return state
    except (OSError, ValueError) as exc:
        raise NexusSessionError(f"cannot read host {directory.name}: {exc}", kind="host_state_error") from exc


def _write_json(path: Path, value: HostRecord | HostRegistration) -> None:
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    handle = None

    def unlink() -> None:
        if handle is not None:
            temporary.unlink(missing_ok=True)

    def close() -> None:
        if handle is not None:
            handle.close()

    with defer_sigint() as interruptible, cleanup_on_exit(unlink, "removing temporary host state also failed"):
        with cleanup_on_exit(close, "closing temporary host state also failed"):
            handle = temporary.open("x", encoding="utf-8")
            with interruptible():
                handle.write(json.dumps(value, indent=2) + "\n")
        with interruptible():
            temporary.replace(path)


def _write_state(directory: Path, state: HostRecord) -> None:
    _write_json(directory / "state.json", state)


@dataclass(frozen=True)
class _ClientAdmissionWindow:
    """The owner released the command lock, so clients may have changed its last published record."""

    directory: Path
    command_fd: int
    _last_published: HostRecord

    def try_acquire(self) -> HostRecord | None:
        import fcntl

        try:
            fcntl.flock(self.command_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        return _read_state(self.directory)

    def drain_for_recovery(self, failure: BaseException) -> tuple[HostRecord | None, BaseException]:
        import fcntl

        primary = failure
        for _ in range(2):
            try:
                fcntl.flock(self.command_fd, fcntl.LOCK_EX)
                break
            except BaseException as lock_error:
                primary = combine_failures(primary, lock_error, "locking host failure cleanup also failed")
        else:
            primary.add_note("could not drain active clients; worker retirement requires recovery")
            return None, primary
        for _ in range(2):
            try:
                return _read_state(self.directory), primary
            except BaseException as read_error:
                primary = combine_failures(primary, read_error, "could not refresh host state during cleanup")
        # The unreadable record may contain a save request accepted since publication.
        state = self._last_published.copy()
        if state.get("saved") is not True:
            state.setdefault("shutdown_error", exception_message(failure))
        return state, primary


def _record_failed_host(directory: Path, state: HostRecord, primary: BaseException) -> BaseException:
    """Keep the worker cleanup running when its recovery record cannot be written."""
    try:
        _write_state(directory, state)
    except BaseException as exc:
        return combine_failures(primary, exc, "could not record host cleanup")
    return primary


def _finish_cleanup(actions: list[tuple[str, Callable[[], object]]], primary: BaseException | None) -> None:
    """Attempt every release and retain failures in the order they occurred."""
    error = primary
    for context, action in actions:
        try:
            action()
        except BaseException as exc:
            error = exc if error is None else combine_failures(error, exc, context)
    if error is not None and error is not primary:
        raise error


def _abandoned_command(state: BusyHost, now: float) -> IdleHost:
    return {
        **state,
        "status": "recovery_required",
        "error": "a previous idac command exited without finalization",
        "idle_deadline": now + state["idle_timeout"],
    }


class HostedCommand:
    """Serialize one complete idac command against a hosted worker."""

    def __init__(self, host_id: str) -> None:
        self.directory = _host_directory(host_id)
        self.lock = HostLock(self.directory / "command.lock")

    @classmethod
    def for_instance(cls, record_id: str) -> HostedCommand | None:
        path = _record_path(record_id)
        if not path.exists():
            return None
        try:
            registration = HOST_REGISTRATION.validate_json(path.read_text(encoding="utf-8"), strict=True)
            if registration["protocol_version"] != HOST_PROTOCOL_VERSION:
                return None
            return cls(registration["host_id"])
        except (OSError, ValueError) as exc:
            raise NexusSessionError("invalid idac host registration", kind="host_state_error") from exc

    def acquire(self, timeout: float) -> None:
        try:
            self.lock.acquire(timeout, busy_message="timed out waiting for another hosted idac command")
            owner = HostLock(self.directory / "lifetime.lock")
            owner_dead = "the idac host process is gone; do not save this worker"
            with cleanup_on_exit(owner.release, "releasing the lifetime lock also failed"):
                if owner.acquire(shared=True):
                    raise NexusSessionError(owner_dead, kind="host_dead")
                state = _read_state(self.directory)
                if state["status"] == "busy":
                    state = _abandoned_command(state, time.monotonic())
                    _write_state(self.directory, state)
                if state["status"] != "ready":
                    raise NexusSessionError(
                        f"database is {state['status']}; inspect `idac targets list --json`",
                        kind="host_unavailable",
                    )
                _write_state(self.directory, {**state, "status": "busy"})
                # Commit admission after the busy record is published. If the
                # owner died during publication, leave the record for recovery.
                try:
                    owner_is_absent = owner.acquire(shared=True)
                except BaseException as exc:
                    cleanup_after_error(
                        partial(_write_state, self.directory, state), exc, "restoring the ready record also failed"
                    )
                    raise
                if owner_is_absent:
                    raise NexusSessionError(owner_dead, kind="host_dead")
        except BaseException as exc:
            cleanup_after_error(self.lock.release, exc, "releasing the command lock also failed")
            raise

    def finish(self, *, uncertain: bool) -> None:
        if self.lock.fd is None:
            return
        with cleanup_on_exit(self.lock.release, "releasing the command lock also failed"):
            state = _read_state(self.directory)
            if state["status"] == "busy":
                idle: IdleHost = {
                    **state,
                    "status": "recovery_required" if uncertain else "ready",
                    "idle_deadline": time.monotonic() + state["idle_timeout"],
                }
                if uncertain:
                    idle["error"] = "command state is uncertain; use database close --discard before reopening"
                _write_state(self.directory, idle)


def _host_directory(host_id: str) -> Path:
    if not isinstance(host_id, str) or len(host_id) != 32 or any(c not in "0123456789abcdef" for c in host_id):
        raise NexusSessionError("invalid host ID", kind="host_not_found")
    return _host_root() / host_id


def _observe_host(directory: Path) -> tuple[HostRecord, bool]:
    """Read the record alongside its owner's lifetime lock, including during failure cleanup."""
    owner = HostLock(directory / "lifetime.lock")
    with cleanup_on_exit(owner.release, "releasing the lifetime lock also failed"):
        owner_is_absent = owner.acquire(shared=True)
        return _read_state(directory), owner_is_absent


def host_status(host_id: str) -> HostRecord | DeadHost:
    state, owner_is_absent = _observe_host(_host_directory(host_id))
    if owner_is_absent and state["status"] not in {"stopped", "failed"}:
        return {**state, "status": "dead", "error": "host process is not running"}
    return state


def recover_unregistered_host(record_id: str, *, timeout: float) -> HostedCommand | None:
    """Recover the registration of an exact worker whose owner died during startup."""
    from ida_nexus import DatabaseHandle, InstanceState, NexusError, discover_databases

    deadline = time.monotonic() + timeout

    def remaining() -> float:
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise NexusSessionError("timed out identifying the unregistered worker", kind="host_stop_timeout")
        return budget

    try:
        matches = [
            row for row in discover_databases(timeout=min(remaining(), 1.0)) if row.instance.record_id == record_id
        ]
        if len(matches) != 1 or matches[0].state is not InstanceState.READY:
            return HostedCommand.for_instance(record_id)
        instance = matches[0].instance
        if not instance.managed or instance.backend not in HEADLESS_BACKENDS:
            return None
        with worker_lease(DatabaseHandle.attach, instance) as handle:
            host_id = read_worker_identity(handle, "IDAC_HOST_ID", timeout=remaining())
    except NexusError as exc:
        # A peer can publish the registration and drain the worker after
        # discovery, including while this client is acquiring its probe lease.
        if (registered := HostedCommand.for_instance(record_id)) is not None:
            return registered
        raise translate_nexus_error(exc) from exc
    if host_id is None:
        return HostedCommand.for_instance(record_id)

    # Release our probe lease before waiting on the lock used for retirement.
    command = HostedCommand(host_id)
    with cleanup_on_exit(command.lock.release, "releasing the command lock also failed"):
        command.lock.acquire(remaining(), busy_message="timed out waiting for startup recovery")
        owner = HostLock(command.directory / "lifetime.lock")
        with cleanup_on_exit(owner.release, "releasing the lifetime lock also failed"):
            owner_is_absent = owner.acquire(shared=True)
            if (registered := HostedCommand.for_instance(record_id)) is not None:
                if registered.directory != command.directory:
                    raise NexusSessionError(
                        "worker registration changed during recovery", kind="host_identity_mismatch"
                    )
                return registered
            if not owner_is_absent:
                raise NexusSessionError("the worker's host is still starting", kind="host_unavailable")
            state = _read_state(command.directory)
            database = Path(state["database"]).resolve()
            paths = {Path(path).resolve() for path in (instance.idb_path, instance.exe_path) if path}
            if (
                state["status"] not in {"starting", "failed"}
                or database not in paths
                or state.get("record_id", record_id) != record_id
                or state.get("pid", instance.pid) != instance.pid
                or state.get("started_at", instance.started_at) != instance.started_at
            ):
                raise NexusSessionError("worker does not match the interrupted host", kind="host_identity_mismatch")
            with DiscardCleanup() as cleanup:
                failed: FailedHost = {
                    **state,
                    "status": "failed",
                    "record_id": record_id,
                    "pid": instance.pid,
                    "started_at": instance.started_at,
                    "idb_path": instance.idb_path,
                    "exe_path": instance.exe_path,
                    "packed_before_close": state.get("packed_before_close", False)
                    or cleanup.requires_packed_file(Path(instance.idb_path)),
                }
                _write_state(command.directory, failed)
                _OwnedWorker(record_id, command.directory).register()
            return command


def _require_matching_nexus(version: str, *, source: str) -> None:
    local = metadata.version("ida-nexus")
    try:
        if Version(version) == Version(local):
            return
    except InvalidVersion:
        pass
    raise NexusSessionError(
        f"ida-nexus version mismatch: idac uses {local}, {source} reports {version}. "
        "Use the same ida-nexus release for idac and IDA.",
        kind="nexus_version_mismatch",
        details={"local_version": local, "detected_version": version, "source": source},
    )


def _check_idat_nexus_version(deadline: float) -> None:
    """Check the plugin and explicitly configured interpreter before opening the target."""
    from ida_nexus.paths import find_ida_executable, idalib_only, nexus_plugin_installed

    if idalib_only() or not nexus_plugin_installed() or find_ida_executable("idat") is None:
        return

    profiles = [
        Path(entry.strip()).expanduser() for entry in os.environ.get("IDAUSR", "").split(os.pathsep) if entry.strip()
    ]
    for profile in profiles or [Path.home() / ".idapro"]:
        manifest = profile / "plugins" / "ida-nexus" / "ida-plugin.json"
        if not manifest.is_file():
            continue
        try:
            release = json.loads(manifest.read_text(encoding="utf-8"))["plugin"]["version"]
        except (OSError, ValueError, KeyError, TypeError):
            break
        if isinstance(release, str):
            _require_matching_nexus(release, source=f"the IDA plugin at {manifest}")
        break

    executable = os.environ.get("IDAPYTHON_VENV_EXECUTABLE")
    if not executable or not Path(executable).is_file():
        return
    try:
        probe = subprocess.run(
            [
                executable,
                "-I",
                "-c",
                "from importlib.metadata import distributions\n"
                "print(next((item.version for item in distributions(name='ida-nexus')), 'not installed'))",
            ],
            capture_output=True,
            text=True,
            timeout=_startup_remaining(deadline),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    if probe.returncode == 0 and (release := probe.stdout.strip()):
        _require_matching_nexus(release, source=f"IDAPython at {executable}")


def _startup_remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NexusSessionError("host startup timed out", kind="host_start_timeout")
    return remaining


def run_host(
    database: Path,
    *,
    on_ready: Callable[[ReadyNotice], None],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
) -> StoppedHost:
    """Own one worker in the foreground until idle, explicit or signalled shutdown."""
    from ida_nexus import NexusError, find_database_owner

    if sys.platform != "linux":
        raise NexusSessionError("persistent idac targets currently require Linux", kind="host_unsupported")
    if (
        isinstance(idle_timeout, bool)
        or not isinstance(idle_timeout, (int, float))
        or not math.isfinite(idle_timeout)
        or idle_timeout <= 0
    ):
        raise ValueError("idle_timeout must be a positive finite number")
    database = database.expanduser().resolve(strict=True)
    if not database.is_file() or database.suffix.lower() == ".idb":
        raise NexusSessionError("host requires an .i64 database or input binary", kind="invalid_context")
    root = _host_root()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    startup = HostLock(root / "startup.lock")
    deadline = time.monotonic() + timeout

    def ready(state: ReadyNotice) -> None:
        startup.release()
        on_ready(state)

    with cleanup_on_exit(startup.release, "releasing the startup lock also failed"):
        startup.acquire(timeout, busy_message="another idac host is starting")
        try:
            instance = find_database_owner(str(database), timeout=_startup_remaining(deadline))
            _startup_remaining(deadline)
            if instance is not None:
                reject_legacy_host(instance.record_id)
                raise NexusSessionError(
                    f"database already has a worker; use --instance {instance.record_id} to attach",
                    kind="host_existing_worker",
                )
            _check_idat_nexus_version(deadline)
            _startup_remaining(deadline)
            directory = root / uuid.uuid4().hex
            directory.mkdir(mode=0o700)
            _write_state(
                directory,
                {
                    "host_id": directory.name,
                    "database": str(database),
                    "status": "starting",
                    "idle_timeout": float(idle_timeout),
                    "idle_deadline": None,
                },
            )
            _serve(directory.name, timeout, startup_deadline=deadline, on_ready=ready)
            state = _read_state(directory)
            if state["status"] != "stopped":
                raise NexusSessionError("host exited without a stopped record", kind="host_state_error")
            return _stopped_result(state, intent="owner")
        except NexusError as exc:
            raise translate_nexus_error(exc) from exc


@dataclass
class _OwnedWorker:
    record_id: Final[str]
    directory: Final[Path]
    _registered: bool = field(default=False, init=False)

    @classmethod
    def identify(
        cls, handle: DatabaseHandle, directory: Path, *, remaining: Callable[[], float | None]
    ) -> _OwnedWorker | None:
        """Return None for a foreign worker. A failed probe leaves ownership unchecked for recovery."""
        instance = handle.instance
        if (
            instance.backend in HEADLESS_BACKENDS
            and instance.managed
            and read_worker_identity(handle, "IDAC_HOST_ID", timeout=remaining()) == directory.name
        ):
            return cls(instance.record_id, directory)
        return None

    def register(self) -> None:
        if not self._registered:
            _write_json(
                _record_path(self.record_id),
                {"host_id": self.directory.name, "protocol_version": HOST_PROTOCOL_VERSION},
            )
            self._registered = True

    def retire(
        self,
        handle: DatabaseHandle,
        state: RetiringHost,
        cleanup: DiscardCleanup,
        *,
        timeout: float,
        wait_for_interrupted_work: bool = False,
    ) -> ShutdownOutcome | BaseException:
        """Return the acknowledged outcome, or the failure publishing it."""
        from ida_nexus import wait_database_released

        if handle.instance.record_id != self.record_id:
            raise NexusSessionError("the retirement lease belongs to another worker", kind="host_identity_mismatch")

        def remember_checkpoint() -> None:
            state["packed_before_close"] = True
            error = _publish_retirement_state(self.directory, state)
            if error is not None:
                cleanup.record(error, "recording the packed checkpoint also failed")

        if not state["packed_before_close"] and cleanup.requires_packed_file(Path(handle.instance.idb_path)):
            remember_checkpoint()
        request_worker_discard(
            handle,
            require_packed=state["packed_before_close"],
            cleanup=cleanup,
            on_packed_required=remember_checkpoint,
            wait_for_release=wait_database_released,
            timeout=timeout,
            wait_for_interrupted_work=wait_for_interrupted_work,
        )
        outcome: ShutdownOutcome = "saved" if state.get("saved") is True else "discarded"
        state["shutdown_outcome"] = outcome
        error = _publish_retirement_state(self.directory, state)
        return outcome if error is None else error


def _release_retired_worker(handle: DatabaseHandle, *, require_packed: bool, timeout: float) -> None:
    """Release the owner's lease and verify the database left by this worker."""
    from ida_nexus import wait_database_released

    instance = handle.instance
    release_lease(handle)
    if not wait_database_released(instance, timeout=timeout):
        raise NexusSessionError("worker did not release its database", kind="host_stop_timeout")
    verify_retired_database(instance.record_id, instance.idb_path, require_packed=require_packed, timeout=timeout)


def _publish_retirement_state(directory: Path, state: HostRecord) -> BaseException | None:
    """Retry an idempotent record update while retaining any publication failure."""
    try:
        _write_state(directory, state)
    except BaseException as primary:
        try:
            _write_state(directory, state)
        except BaseException as retry_error:
            failure = combine_failures(primary, retry_error, "retrying retirement publication also failed")
            failure.add_note(f"could not confirm the retirement record at {directory / 'state.json'}")
            return failure
        return primary
    return None


def _recover_shutdown(directory: Path, state: LiveHost, cleanup: DiscardCleanup, *, deadline: float) -> StoppedHost:
    """Verify an acknowledged shutdown, or discard the absent owner's exact surviving worker."""
    from ida_nexus import (
        DatabaseHandle,
        InstanceState,
        NexusError,
        discover_databases,
        wait_database_released,
    )

    def remaining() -> float:
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise NexusSessionError("timed out recovering the host worker", kind="host_stop_timeout")
        return budget

    record_id = state.get("record_id")
    pid = state.get("pid")
    if record_id is None or pid is None:
        raise NexusSessionError("host has no recorded worker identity to discard", kind="host_state_error")
    if "packed_before_close" not in state or "started_at" not in state:
        raise NexusSessionError("host has incomplete worker state", kind="host_state_error")
    try:
        matches = [item for item in discover_databases(timeout=remaining()) if item.instance.record_id == record_id]
        if len(matches) > 1:
            raise NexusSessionError("the recorded host worker identity is ambiguous", kind="host_identity_mismatch")
        outcome = state.get("shutdown_outcome")
        if outcome is not None:
            instance = matches[0].instance if matches else None
            idb_path = state.get("idb_path")
            if not idb_path:
                raise NexusSessionError("acknowledged shutdown has no recorded database path", kind="host_state_error")
        else:
            if not matches or matches[0].state is not InstanceState.READY:
                raise NexusSessionError("the recorded host worker is no longer READY", kind="host_worker_unavailable")
            instance = matches[0].instance
            idb_path = instance.idb_path
            if (
                instance.pid != pid
                or instance.backend not in HEADLESS_BACKENDS
                or not instance.managed
                or instance.started_at != state["started_at"]
            ):
                raise NexusSessionError("the recorded host worker identity changed", kind="host_identity_mismatch")
            # A failed identity check must not introduce a zero-keepalive lease
            # whose release could cause Nexus to save this uncertain database.
            remaining()
            with worker_lease(DatabaseHandle.attach, instance) as handle:
                ownership = _OwnedWorker.identify(handle, directory, remaining=remaining)
                if ownership is None:
                    raise NexusSessionError(
                        "the recorded worker belongs to another host", kind="host_identity_mismatch"
                    )
                state = {
                    **state,
                    "status": "stopping",
                    "discard": True,
                    "idb_path": idb_path,
                    "packed_before_close": state["packed_before_close"] or cleanup.requires_packed_file(Path(idb_path)),
                }
                state.pop("error", None)
                if (publication_error := _publish_retirement_state(directory, state)) is not None:
                    raise publication_error
                outcome = ownership.retire(handle, state, cleanup, timeout=remaining())
                if isinstance(outcome, BaseException):
                    raise outcome
        if instance is not None and not wait_database_released(instance, timeout=remaining()):
            raise NexusSessionError("worker did not release its database", kind="host_stop_timeout")
        verify_retired_database(
            record_id,
            idb_path,
            require_packed=state["packed_before_close"] or outcome == "saved",
            timeout=remaining(),
        )
        if time.monotonic() > deadline:
            cleanup.record(
                NexusSessionError("worker retirement was verified after the deadline", kind="host_stop_timeout"),
                "verifying host retirement timing",
            )
    except NexusError as exc:
        raise translate_nexus_error(exc) from exc
    state.pop("error", None)
    stopped = stopped_record(state, outcome)
    _write_state(directory, stopped)
    return stopped


def _stopped_result(state: StoppedHost, *, intent: Literal["owner", "save", "discard"]) -> StoppedHost:
    if intent != "discard" and "shutdown_error" in state:
        raise NexusSessionError(f"host shutdown failed: {state['shutdown_error']}", kind="host_stop_failed")
    if intent == "save" and state["shutdown_outcome"] == "discarded":
        raise NexusSessionError("host discarded the database without a shutdown checkpoint", kind="host_not_saved")
    return state


def _request_stop(directory: Path, *, discard: bool, deadline: float, nonblocking: bool) -> StoppedHost | None:
    """Under the command lock, submit a decision or finish an absent owner's recovery."""
    command = HostLock(directory / "command.lock")
    with cleanup_on_exit(command.release, "releasing the command lock also failed"):
        command.acquire(
            max(0.0, deadline - time.monotonic()), busy_message="timed out waiting for the active idac command"
        )
        state = _read_state(directory)
        if state["status"] == "stopped":
            return state
        if not nonblocking and time.monotonic() >= deadline:
            raise NexusSessionError(f"host shutdown still pending: {directory.name}", kind="host_stop_timeout")
        owner = HostLock(directory / "lifetime.lock")
        with cleanup_on_exit(owner.release, "releasing the lifetime lock also failed"):
            if owner.acquire(shared=True):
                retirement_pending = state.get("saved") is True or (
                    state["status"] == "stopping" and state.get("discard") is True
                )
                if "shutdown_outcome" not in state and not discard and not retirement_pending:
                    raise NexusSessionError(
                        "the idac host process is gone; use --discard to close without saving", kind="host_uncertain"
                    )
                with DiscardCleanup() as cleanup:
                    return _recover_shutdown(directory, state, cleanup, deadline=deadline)
        if state["status"] == "failed":
            return None  # The live owner is finishing cleanup under its lifetime lock.
        if state["status"] == "starting":
            raise NexusSessionError("cannot stop host in state starting", kind="host_unavailable")
        if state["status"] in {"busy", "recovery_required"} and not discard:
            raise NexusSessionError(
                "host state is uncertain; use --discard to close without saving", kind="host_uncertain"
            )
        # A submitted shutdown decision is immutable. In particular, a second
        # caller must never turn an accepted discard of poisoned state into a
        # save while the owner is waiting to acquire this lock.
        if state["status"] != "stopping":
            stopping: StoppingHost = {**state, "status": "stopping", "discard": discard}
            stopping.pop("error", None)
            _write_state(directory, stopping)
    return None


def stop_host(host_id: str, *, discard: bool = False, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> StoppedHost:
    deadline = time.monotonic() + timeout
    nonblocking = timeout == 0
    directory = _host_directory(host_id)
    intent: Literal["discard", "save"] = "discard" if discard else "save"
    state, _ = _observe_host(directory)
    if state["status"] == "stopped":
        return _stopped_result(state, intent=intent)

    def completed(state: StoppedHost) -> StoppedHost:
        if not nonblocking and time.monotonic() > deadline:
            raise NexusSessionError(f"host shutdown confirmed after the deadline: {host_id}", kind="host_stop_timeout")
        return _stopped_result(state, intent=intent)

    while True:
        result = _request_stop(directory, discard=discard, deadline=deadline, nonblocking=nonblocking)
        if result is not None:
            return completed(result)
        while True:
            state, owner_is_absent = _observe_host(directory)
            if state["status"] == "stopped":
                return completed(state)
            if not owner_is_absent and state["status"] not in {"stopping", "failed"}:
                raise NexusSessionError(
                    f"host shutdown failed: {state.get('error', state['status'])}", kind="host_stop_failed"
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NexusSessionError(f"host shutdown still pending: {host_id}", kind="host_stop_timeout")
            if owner_is_absent:
                break  # Recheck the record and authority to recover under both locks.
            time.sleep(min(0.05, remaining))


def _serve(
    host_id: str,
    timeout: float,
    *,
    on_ready: Callable[[ReadyNotice], None],
    startup_deadline: float | None = None,
) -> None:
    import fcntl

    from ida_nexus import DatabaseHandle, DatabaseOpenOptions

    deadline = time.monotonic() + timeout if startup_deadline is None else startup_deadline
    directory = _host_directory(host_id)
    owner = HostLock(directory / "lifetime.lock")
    command = HostLock(directory / "command.lock")
    handle = None
    ownership: _OwnedWorker | Literal["unchecked"] | None = "unchecked"
    primary_error: BaseException | None = None
    stop_requested = False
    disconnected: str | None = None

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    def record_disconnect(_handle: DatabaseHandle, reason: str) -> None:
        nonlocal disconnected
        disconnected = reason

    def startup_remaining() -> float:
        if disconnected is not None:
            raise NexusSessionError(f"host worker disconnected: {disconnected}", kind="host_disconnected")
        if stop_requested:
            raise NexusSessionError("host startup was cancelled", kind="host_start_cancelled")
        return _startup_remaining(deadline)

    previous_signals = {}
    state: HostRecord | _ClientAdmissionWindow | None = None
    try:
        owner.acquire(busy_message="host is already running")
        initial = _read_state(directory)
        if initial["status"] != "starting":
            raise NexusSessionError("host is no longer starting", kind="host_unavailable")
        state = initial
        for signum in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            previous_signals[signum] = signal.signal(signum, request_stop)
        handle = DatabaseHandle.open(
            state["database"],
            options=DatabaseOpenOptions(
                keepalive=KEEPALIVE_SECONDS,
                idle_timeout=None,
                startup_timeout=startup_remaining(),
                worker_env=worker_environment("IDAC_HOST_ID", host_id),
                auto_analysis=False,
            ),
            on_disconnect=record_disconnect,
        )
        instance = handle.instance
        state.update(
            record_id=instance.record_id,
            pid=instance.pid,
            idb_path=instance.idb_path,
            exe_path=instance.exe_path,
            started_at=instance.started_at,
        )
        # Keep the exact identity available to recovery even if the first filesystem read is interrupted.
        with DiscardCleanup() as opening:
            state["packed_before_close"] = opening.requires_packed_file(Path(instance.idb_path))
        _write_state(directory, state)
        ownership = _OwnedWorker.identify(handle, directory, remaining=startup_remaining)
        if ownership is None:
            raise NexusSessionError("Nexus reused a worker this host did not launch", kind="host_existing_worker")
        ownership.register()
        environment = read_remote_environment(handle, timeout=startup_remaining())
        if isinstance(release := environment.get("ida_nexus"), str) and release:
            _require_matching_nexus(release, source="the IDA worker")
        validate_remote_environment(environment)
        analysis = handle.wait_autoanalysis(timeout=startup_remaining())
        if analysis.get("complete") is not True:
            raise NexusSessionError("headless autoanalysis did not complete", kind="analysis_incomplete")
        while not command.acquire():
            time.sleep(min(0.05, startup_remaining()))
        # Discovery keeps reporting starting until READY output succeeds. The
        # command lock fences clients that receive the record before that write.
        startup_remaining()
        on_ready({**state, "status": "ready"})
        state = {**state, "status": "ready", "idle_deadline": time.monotonic() + state["idle_timeout"]}
        _write_state(directory, state)
        # Reuse this descriptor so cleanup can drain the same lock even if the
        # state directory subsequently becomes inaccessible by path.
        assert command.fd is not None
        state = _ClientAdmissionWindow(directory, command.fd, state)
        fcntl.flock(command.fd, fcntl.LOCK_UN)
        while True:
            if disconnected is not None:
                raise NexusSessionError(f"host worker disconnected: {disconnected}", kind="host_disconnected")
            current = state.try_acquire()
            if current is not None:
                state = current
                with DiscardCleanup() as cleanup:
                    now = time.monotonic()
                    if state["status"] == "busy":
                        # Holding command.lock proves no live command owns this
                        # busy state. Never checkpoint an abandoned command.
                        state = _abandoned_command(state, now)
                        _write_state(directory, state)
                    idle_expired = (
                        state["status"] == "ready" or state["status"] == "recovery_required"
                    ) and now >= state["idle_deadline"]
                    if (stop_requested or idle_expired) and state["status"] != "stopping":
                        state = {**state, "status": "stopping", "discard": state["status"] != "ready"}
                        stop_requested = False
                        _write_state(directory, state)
                    if state["status"] == "stopping":
                        discard = state["discard"]
                        outcome: ShutdownOutcome | BaseException | None = None
                        try:
                            if not discard and state.get("saved") is not True:
                                save_checkpoint(handle)
                                # Record the checkpoint while the command lock still fences clients.
                                # A successor can then finish retirement without saving again.
                                state.update(saved=True, packed_before_close=True)
                                outcome = _publish_retirement_state(directory, state)
                            if outcome is None:
                                outcome = ownership.retire(handle, state, cleanup, timeout=timeout)
                        except Exception as exc:
                            message = exception_message(exc)
                            # Preserve the failure even if a later discard completes.
                            state.setdefault("shutdown_error", message)
                            state = {
                                **state,
                                "status": "recovery_required",
                                "error": message,
                                "idle_deadline": time.monotonic() + state["idle_timeout"],
                            }
                            try:
                                _write_state(directory, state)
                            except BaseException as write_error:
                                if (
                                    combine_failures(exc, write_error, "recording shutdown failure also failed")
                                    is write_error
                                ):
                                    raise
                                # Recovery uses the worker error's cause to detect a lost reply.
                                raise exc from exc.__cause__
                            if cleanup.error is not None:
                                cleanup.record(exc, "worker retirement also failed")
                        else:
                            if isinstance(outcome, BaseException):
                                raise outcome
                            _release_retired_worker(
                                handle, require_packed=state["packed_before_close"], timeout=timeout
                            )
                            stopped = stopped_record(state, outcome)
                            _write_state(directory, stopped)
                            state = stopped
                            return
                state = _ClientAdmissionWindow(directory, command.fd, state)
                fcntl.flock(command.fd, fcntl.LOCK_UN)
            time.sleep(0.05)
    except BaseException as exc:
        primary_error = exc
        if state is None:
            raise
        if isinstance(state, _ClientAdmissionWindow):
            current, primary_error = state.drain_for_recovery(exc)
            if current is None:
                raise primary_error from primary_error.__cause__
            state = current
        elif state["status"] == "stopped":
            raise
        if state["status"] == "stopping" and state.get("discard") is False and state.get("saved") is not True:
            # Cleanup may discard even if the accepted save never reached the worker.
            state.setdefault("shutdown_error", exception_message(exc))
        state = {**state, "status": "failed", "error": exception_message(exc)}
        interrupted = request_may_be_running(exc)
        if (
            handle is not None
            and (interrupted or disconnected is not None)
            and ownership is not None
            and handle.instance.backend in HEADLESS_BACKENDS
            and handle.instance.managed
            and "shutdown_outcome" not in state
        ):

            def take_custody(fresh: DatabaseHandle) -> None:
                nonlocal handle
                handle = fresh

            try:
                release_error = handoff_worker_lease(handle, DatabaseHandle.attach, take_custody)
                primary_error = combine_failures(
                    primary_error, release_error, "releasing the original worker lease also failed"
                )
            except BaseException as lease_error:
                handle = None  # The handoff already attempted release.
                state["cleanup_error"] = (
                    f"could not attach to the worker for recovery: {exception_message(lease_error)}"
                )
                primary_error = combine_failures(primary_error, lease_error, "acquiring a recovery lease failed")
        if handle is not None and ownership == "unchecked":
            # A failed identity request proves nothing about launch ownership.
            # Retry this read-only check once, without cancelling operations or
            # touching a potentially reused worker's database.
            try:
                ownership = _OwnedWorker.identify(handle, directory, remaining=lambda: timeout)
            except BaseException as identity_error:
                state["cleanup_error"] = (
                    f"could not verify worker ownership; worker was not retired: {exception_message(identity_error)}"
                )
                primary_error = combine_failures(
                    primary_error, identity_error, f"could not verify ownership of worker {handle.instance.record_id}"
                )
        if handle is not None and isinstance(ownership, _OwnedWorker):
            try:
                ownership.register()
            except BaseException as registration_error:
                primary_error = combine_failures(
                    primary_error, registration_error, "could not register worker during cleanup"
                )
        primary_error = _record_failed_host(directory, state, primary_error)
        if handle is not None and isinstance(ownership, _OwnedWorker) and "shutdown_outcome" not in state:
            cleanup = DiscardCleanup(primary_error)
            retirement_state: FailedHost = {
                **state,
                "discard": True,
                "packed_before_close": state.get("packed_before_close", False),
            }
            try:
                outcome = ownership.retire(
                    handle, retirement_state, cleanup, timeout=timeout, wait_for_interrupted_work=interrupted
                )
                state = retirement_state
                if isinstance(outcome, BaseException):
                    cleanup.record(outcome, "could not record host cleanup")
                _release_retired_worker(handle, require_packed=state["packed_before_close"], timeout=timeout)
            except BaseException as cleanup_error:
                state["packed_before_close"] = retirement_state["packed_before_close"]
                state["cleanup_error"] = exception_message(cleanup_error)
                failure = cleanup.record(cleanup_error, f"worker cleanup failed for {handle.instance.record_id}")
                primary_error = _record_failed_host(directory, state, failure)
            else:
                if cleanup.error is not None:
                    primary_error = cleanup.error
        if primary_error is not exc:
            raise primary_error from exc
        raise
    finally:
        actions: list[tuple[str, Callable[[], object]]] = []
        if handle is not None:
            actions.append(("releasing the worker lease also failed", partial(release_lease, handle)))
        actions.extend(
            [
                ("releasing the command lock also failed", command.release),
                ("releasing the lifetime lock also failed", owner.release),
            ]
        )
        actions.extend(
            (f"restoring {signum.name} also failed", partial(signal.signal, signum, handler))
            for signum, handler in previous_signals.items()
        )
        _finish_cleanup(actions, primary_error)
