from __future__ import annotations

from idac.errors import exception_message


class CliUserError(Exception):
    pass


def error_diagnostic(exc: BaseException, message: str | None = None) -> str:
    """Render the primary error and attached cleanup or recovery details for stderr."""
    lines = [message or exception_message(exc)]
    lines.extend(f"note: {note}" for note in getattr(exc, "__notes__", ()))
    return "\n".join(lines)
