from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

from .errors import cleanup_on_exit, defer_sigint

OutputFormat = Literal["text", "json", "jsonl"]

DEFAULT_INLINE_CHAR_LIMIT = 10_000


class OutputTooLargeError(RuntimeError):
    """Raised when stdout output exceeds the inline safety limit."""

    def __init__(
        self,
        *,
        chars: int,
        limit: int,
        out_flag: str = "--out",
        hint: str | None = None,
    ) -> None:
        message = f"output is {chars} characters, over the inline limit of {limit}"
        if hint:
            message += f"; {hint}"
        else:
            message += f"; rerun with `{out_flag}`"
        super().__init__(message)
        self.chars = chars
        self.limit = limit
        self.hint = hint


class Artifact(TypedDict):
    ok: Literal[True]
    artifact_path: str
    bytes: int
    format: OutputFormat
    sha256: str
    summary: dict[str, object]
    kind: NotRequired[str]
    identifier: NotRequired[str]
    chars: NotRequired[int]


@dataclass
class OutputResult:
    """Rendered stdout text plus optional on-disk artifact metadata."""

    rendered: str
    artifact: Artifact | None


def resolve_output_format(fmt: OutputFormat, out_path: Path | None, *, force_fmt: bool = False) -> OutputFormat:
    """Infer structured formats from output suffixes unless the caller explicitly forces fmt."""

    if not force_fmt and out_path is not None:
        suffix_format = out_path.suffix.lower().removeprefix(".")
        if suffix_format == "json" or suffix_format == "jsonl":
            return suffix_format
    return fmt


def _render_value(value: object, fmt: OutputFormat) -> str:
    if fmt == "jsonl":
        rows = value if isinstance(value, list) else [value]
        return "".join(json.dumps(item, sort_keys=True) + "\n" for item in rows)
    if fmt != "json" and isinstance(value, str):
        return value if value.endswith("\n") else value + "\n"
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def render_output_prefix(
    value: object, rendered: str, *, fmt: OutputFormat, limit: int, items_key: str | None = None
) -> str:
    """Fit complete lines or JSON items from an oversized result within the inline budget."""
    if fmt == "text" or (fmt == "jsonl" and isinstance(value, list)):
        return rendered[: rendered.rfind("\n", 0, limit) + 1]

    if isinstance(value, dict) and items_key is None:
        fields = [
            key
            for key, field in value.items()
            if isinstance(key, str)
            and ((isinstance(field, list) and field) or (isinstance(field, str) and "\n" in field))
        ]
        if len(fields) != 1:
            return ""
        items_key = fields[0]

    content = value.get(items_key) if isinstance(value, dict) and items_key is not None else value
    if not isinstance(content, (str, list)):
        return ""
    lines = content.splitlines(keepends=True) if isinstance(content, str) else None

    prefix = ""
    low, high = 1, min(len(lines if lines is not None else content), limit)
    while low <= high:
        count = (low + high) // 2
        head = "".join(lines[:count]) if lines is not None else content[:count]
        partial = {**value, items_key: head} if isinstance(value, dict) and items_key is not None else head
        candidate = _render_value(partial, fmt)
        if len(candidate) <= limit:
            prefix = candidate
            low = count + 1
        else:
            high = count - 1
    return prefix


def _artifact_summary(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        # Rendering already validated the JSON keys. Preserve numeric order and
        # use the JSON spelling for null, the only remaining supported key.
        keys = sorted(value, key=lambda key: key if isinstance(key, (str, int, float)) else json.dumps(key))
        return {"kind": "object", "count": len(value), "keys": keys[:10]}
    if isinstance(value, list):
        return {"kind": "array", "count": len(value)}
    if isinstance(value, str):
        return {"kind": "string", "chars": len(value)}
    return {"kind": type(value).__name__}


def write_artifact(value: object, *, path: Path, fmt: OutputFormat, force_fmt: bool = False) -> Artifact:
    """Publish a file atomically and return metadata for the bytes written."""
    fmt = resolve_output_format(fmt, path, force_fmt=force_fmt)
    rendered = _render_value(value, fmt)
    write_path = Path(os.path.realpath(path)) if path.is_symlink() else path
    write_path.parent.mkdir(parents=True, exist_ok=True)
    data = rendered.encode("utf-8")
    try:
        mode = write_path.stat().st_mode
    except FileNotFoundError:
        existing_mode = None
    else:
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
        existing_mode = stat.S_IMODE(mode)

    # The kernel applies the process umask when creating a new artifact.
    temp_path = write_path.with_name(f".idac-{uuid.uuid4().hex}.tmp")
    creation_mode = 0o666 if existing_mode is None else 0o600
    handle = None

    def remove_partial() -> None:
        if handle is not None:
            temp_path.unlink(missing_ok=True)

    def close_file() -> None:
        if handle is not None:
            handle.close()

    with defer_sigint() as interruptible, cleanup_on_exit(remove_partial, "removing the partial artifact also failed"):
        with cleanup_on_exit(close_file, "closing the artifact also failed"):
            handle = open(  # noqa: SIM115 -- cleanup_on_exit preserves cancellation if close also fails.
                temp_path, "xb", opener=lambda name, flags: os.open(name, flags, creation_mode)
            )
            with interruptible():
                if existing_mode is not None:
                    os.fchmod(handle.fileno(), existing_mode)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        with interruptible():
            os.replace(temp_path, write_path)
        if hasattr(os, "O_DIRECTORY"):
            dir_fd = None

            def close_directory() -> None:
                if dir_fd is not None:
                    os.close(dir_fd)

            with cleanup_on_exit(close_directory, "closing the artifact directory also failed"):
                dir_fd = os.open(write_path.parent, os.O_RDONLY | os.O_DIRECTORY)
                with interruptible():
                    os.fsync(dir_fd)
    return {
        "ok": True,
        "artifact_path": str(path),
        "bytes": len(data),
        "format": fmt,
        "sha256": hashlib.sha256(data).hexdigest(),
        "summary": _artifact_summary(value),
    }


def write_output_result(
    value: object,
    *,
    fmt: OutputFormat,
    out_path: Path | None,
    stem: str,
    inline_char_limit: int | None = DEFAULT_INLINE_CHAR_LIMIT,
    force_fmt: bool = False,
) -> OutputResult:
    """Render a command result either inline or as an output artifact."""

    if out_path is not None:
        artifact = write_artifact(value, path=out_path, fmt=fmt, force_fmt=force_fmt)
        return OutputResult(rendered="", artifact=artifact)

    rendered = _render_value(value, fmt)
    if inline_char_limit is not None and len(rendered) > inline_char_limit:
        raise OutputTooLargeError(chars=len(rendered), limit=inline_char_limit)
    return OutputResult(rendered=rendered, artifact=None)
