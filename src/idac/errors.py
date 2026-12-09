from __future__ import annotations

import signal
import threading
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from functools import partial
from types import FrameType
from typing import cast


def exception_message(error: BaseException) -> str:
    """Keep message-less exceptions identifiable in persisted and rendered diagnostics."""
    return str(error) or type(error).__name__


def combine_failures(primary: BaseException, secondary: BaseException | None, context: str) -> BaseException:
    """Propagate the first cancellation, or the first ordinary failure, after cleanup."""
    if secondary is None or secondary is primary:
        return primary
    if isinstance(primary, Exception) and not isinstance(secondary, Exception):
        primary, secondary = secondary, primary
        context = "earlier failure"
    primary.add_note(f"{context}: {exception_message(secondary)}")
    for note in getattr(secondary, "__notes__", ()):
        primary.add_note(note)
    return primary


def cleanup_after_error(action: Callable[[], object], primary: BaseException, detail: str) -> None:
    """Attach a cleanup failure to the primary error, or raise a higher-priority cancellation."""
    try:
        action()
    except BaseException as secondary:
        if combine_failures(primary, secondary, detail) is secondary:
            raise


@contextmanager
def cleanup_on_exit(action: Callable[[], object], detail: str) -> Generator[None, None, None]:
    """Run cleanup once and retain both outcomes if the body and cleanup fail."""
    try:
        yield
    except BaseException as primary:
        cleanup_after_error(action, primary, detail)
        raise
    else:
        action()


@contextmanager
def defer_sigint() -> Generator[Callable[[], AbstractContextManager[None]], None, None]:
    """Defer SIGINT through resource handoffs, and allow it inside explicit work regions."""
    if threading.current_thread() is not threading.main_thread():
        yield nullcontext
        return
    previous = signal.getsignal(signal.SIGINT)
    if not callable(previous):
        yield nullcontext
        return
    previous = cast(Callable[[int, FrameType | None], object], previous)

    pending: Callable[[], object] | None = None
    deferred = True

    def remember(signum: int, frame: FrameType | None) -> None:
        nonlocal pending
        if not deferred:
            previous(signum, frame)
        elif pending is None:
            pending = partial(previous, signum, frame)

    @contextmanager
    def interruptible() -> Generator[None, None, None]:
        nonlocal deferred, pending
        try:
            deferred = False
            if pending is not None:
                interrupted, pending = pending, None
                interrupted()
            yield
        finally:
            deferred = True

    signal.signal(signal.SIGINT, remember)
    try:
        try:
            yield interruptible
        finally:
            signal.signal(signal.SIGINT, previous)
    except BaseException as error:
        if pending is not None:
            cleanup_after_error(pending, error, "delivering deferred SIGINT also failed")
        raise
    else:
        if pending is not None:
            pending()
