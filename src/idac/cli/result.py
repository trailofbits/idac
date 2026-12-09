from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..output import Artifact


@dataclass
class CommandResult:
    render_op: str
    value: Any
    exit_code: int = 0
    stderr_lines: list[str] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    output_emitted: bool = False
