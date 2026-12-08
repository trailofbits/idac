"""The JSON records published by the host and its cooperating clients."""

from __future__ import annotations

from typing import Annotated, Literal, NotRequired, Required, assert_never

from pydantic import Field, FiniteFloat, TypeAdapter
from typing_extensions import TypedDict

from .wire import StrictFalse, StrictTrue

# Bump when owners and clients can no longer share lock or state semantics.
HOST_PROTOCOL_VERSION = 1
ShutdownOutcome = Literal["saved", "discarded"]


class HostRegistration(TypedDict):
    host_id: str
    protocol_version: int


class _Fields(TypedDict, total=False):
    host_id: Required[str]
    idle_timeout: Required[Annotated[FiniteFloat, Field(gt=0)]]
    database: Required[str]
    record_id: str
    pid: int
    started_at: float
    idb_path: str
    exe_path: str
    error: str
    cleanup_error: str
    shutdown_error: str
    packed_before_close: bool


class _LiveFields(_Fields, total=False):
    saved: bool
    shutdown_outcome: ShutdownOutcome


class _UntimedFields(_LiveFields, total=False):
    idle_deadline: FiniteFloat | None
    discard: bool


class StartingHost(_UntimedFields):
    status: Literal["starting"]


class BusyHost(_UntimedFields):
    status: Literal["busy"]


class FailedHost(_UntimedFields):
    status: Literal["failed"]


class ReadyNotice(_UntimedFields):
    """READY output is delivered before the host starts its idle countdown."""

    status: Literal["ready"]


class DeadHost(_UntimedFields):
    """A reader observed the owner's absence while holding the lifetime lock."""

    status: Literal["dead"]


class IdleHost(_LiveFields):
    status: Literal["ready", "recovery_required"]
    idle_deadline: FiniteFloat
    discard: NotRequired[bool]


class StoppingHost(_LiveFields):
    status: Literal["stopping"]
    idle_deadline: NotRequired[FiniteFloat | None]
    discard: bool


class _StoppedFields(_Fields):
    status: Literal["stopped"]
    idle_deadline: NotRequired[FiniteFloat | None]
    discard: NotRequired[bool]


class SavedHost(_StoppedFields):
    saved: StrictTrue
    shutdown_outcome: Literal["saved"]


class DiscardedHost(_StoppedFields):
    saved: StrictFalse
    shutdown_outcome: Literal["discarded"]


RetiringHost = StoppingHost | FailedHost
LiveHost = StartingHost | BusyHost | IdleHost | RetiringHost
StoppedHost = Annotated[SavedHost | DiscardedHost, Field(discriminator="shutdown_outcome")]
HostRecord = Annotated[LiveHost | StoppedHost, Field(discriminator="status")]
HOST_RECORD: TypeAdapter[HostRecord] = TypeAdapter(HostRecord)
HOST_REGISTRATION = TypeAdapter(HostRegistration)


def stopped_record(state: LiveHost, outcome: ShutdownOutcome) -> StoppedHost:
    if outcome == "saved":
        return {**state, "status": "stopped", "shutdown_outcome": "saved", "saved": True}
    if outcome == "discarded":
        return {**state, "status": "stopped", "shutdown_outcome": "discarded", "saved": False}
    assert_never(outcome)
