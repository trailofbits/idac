from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from idac.remote_ops import IdaOperationError, SegmentRange, text_matches
from tests.crosshair_inputs import crosshair_inputs
from tests.remote_ops_harness import dispatch_with_runtime


def check_segment_filter(text: str, pattern: str, regex: bool, ignore_case: bool) -> None:
    runtime = SimpleNamespace(iter_segments=lambda: [SegmentRange(text, 0x1000, 0x1020)])

    def read_segments():
        return dispatch_with_runtime(
            runtime, "segment_list", {"pattern": pattern, "regex": regex, "ignore_case": ignore_case}
        )

    if regex:
        try:
            expression = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
        except re.error:
            with pytest.raises(IdaOperationError):
                read_segments()
            return
        matches = expression.search(text) is not None
    elif ignore_case:
        # The CLI promises case-insensitive matching, without prescribing a
        # particular equivalence between distinct non-ASCII characters.
        if not text.isascii() or not pattern.isascii():
            return
        matches = pattern.casefold() in text.casefold()
    else:
        matches = pattern in text

    rows = read_segments()
    assert isinstance(rows, list)
    assert [row["name"] for row in rows] == ([text] if matches else [])
    for row in rows:
        assert int(row["start"], 16) == 0x1000
        assert int(row["end"], 16) == 0x1020
        assert type(row["size"]) is int and row["size"] == 0x20


@given(text=st.text(), pattern=st.text(max_size=12), regex=st.booleans(), ignore_case=st.booleans())
@example(text="TEXT.code", pattern="t.c", regex=False, ignore_case=True)
@example(text="TEXT.code", pattern="^text[.]", regex=True, ignore_case=True)
@example(text="TEXT.code", pattern="^text[.]", regex=True, ignore_case=False)
@example(text="TEXT.code", pattern="[", regex=True, ignore_case=False)
@example(text="TEXT.code", pattern="", regex=False, ignore_case=False)
def test_segment_filter_preserves_matching_rows(text, pattern, regex, ignore_case) -> None:
    check_segment_filter(text, pattern, regex, ignore_case)


def test_segment_filter_on_generated_paths() -> None:
    for arguments in crosshair_inputs(text_matches):
        check_segment_filter(**arguments)
