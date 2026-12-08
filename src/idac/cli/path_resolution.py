from __future__ import annotations

import contextlib
from collections.abc import Iterable
from pathlib import Path

from .errors import CliUserError


def database_paths(source: Path) -> tuple[Path, ...]:
    """Files IDA may create or reopen for this input, including unpacked components."""
    source = source.resolve(strict=False)
    packed = source if source.suffix.lower() in {".i64", ".idb"} else Path(f"{source}.i64")
    paths = [source, packed]
    for base in dict.fromkeys((packed, packed.resolve(strict=False))):
        paths.extend(base.with_suffix(suffix) for suffix in (".id0", ".id1", ".id2", ".nam", ".til"))
    return tuple(dict.fromkeys(paths))


def reject_output_aliases(
    output_path: Path | None,
    protected_paths: Iterable[tuple[str, Path | None]],
    *,
    option_label: str,
) -> None:
    """Reject output paths that resolve to protected files, including links."""

    if output_path is None:
        return
    resolved_output = output_path.resolve(strict=False)
    for protected_label, protected_path in protected_paths:
        if protected_path is None:
            continue
        aliases = resolved_output == protected_path.resolve(strict=False)
        if not aliases:
            with contextlib.suppress(OSError):
                aliases = output_path.samefile(protected_path)
        if aliases:
            raise CliUserError(f"{option_label} must not overwrite the {protected_label}: {protected_path}")
