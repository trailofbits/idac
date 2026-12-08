from __future__ import annotations

import pytest

from idac import remote_ops
from tests.remote_ops_harness import dispatch_with_runtime

IdaOperationError = remote_ops.IdaOperationError
IdaRuntime = remote_ops.IdaRuntime


def _run_op(name: str, runtime: IdaRuntime, params: dict[str, object]):
    return dispatch_with_runtime(runtime, name, params)


class _FakeIdaLines:
    E_PREV = 1
    E_NEXT = 2

    def __init__(
        self,
        *,
        initial: dict[tuple[int, int], list[str]] | None = None,
        fail_on_update_index: int | None = None,
    ) -> None:
        self._comments = {} if initial is None else {key: list(value) for key, value in initial.items()}
        self._fail_on_update_index = fail_on_update_index

    def get_extra_cmt(self, ea: int, index: int):
        for (comment_ea, anchor), lines in self._comments.items():
            if comment_ea != ea:
                continue
            offset = index - anchor
            if 0 <= offset < len(lines):
                return lines[offset]
        return None

    def delete_extra_cmts(self, ea: int, anchor: int) -> None:
        self._comments.pop((ea, anchor), None)

    def update_extra_cmt(self, ea: int, index: int, line: str) -> bool:
        if self._fail_on_update_index == index:
            self._fail_on_update_index = None
            return False
        for (comment_ea, anchor), lines in self._comments.items():
            if comment_ea == ea and index == anchor + len(lines):
                lines.append(line)
                return True
        self._comments[(ea, index)] = [line]
        return True


class _FakeRuntime(IdaRuntime):
    def __init__(self, ida_lines: _FakeIdaLines) -> None:
        self.ida_bytes = object()
        self.ida_lines = ida_lines

    @staticmethod
    def resolve_address(identifier: str) -> int:
        return int(identifier, 0)


def test_write_extra_comment_restores_previous_text_on_failure() -> None:
    ida_lines = _FakeIdaLines(initial={(0x1000, 1): ["old one", "old two"]}, fail_on_update_index=2)
    runtime = _FakeRuntime(ida_lines)

    with pytest.raises(IdaOperationError, match="failed to set anterior comment"):
        _run_op(
            "comment_set",
            runtime,
            {"address": "0x1000", "scope": "anterior", "text": "new one\nnew two"},
        )

    assert _run_op("comment_get", runtime, {"address": "0x1000", "scope": "anterior"})["comment"] == (
        "old one\nold two"
    )


@pytest.mark.parametrize(
    "text",
    ["new one\nnew two\n", "top\n\nbottom", "line\n\n"],
    ids=["terminal-blank", "internal-blank", "multiple-terminal-blanks"],
)
def test_write_extra_comment_preserves_blank_lines(text: str) -> None:
    ida_lines = _FakeIdaLines(initial={(0x1000, 1): ["old one", "old two"]})
    runtime = _FakeRuntime(ida_lines)

    result = _run_op(
        "comment_set",
        runtime,
        {"address": "0x1000", "scope": "anterior", "text": text},
    )

    assert result["comment"] == text
    assert _run_op("comment_get", runtime, {"address": "0x1000", "scope": "anterior"})["comment"] == text
