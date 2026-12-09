from __future__ import annotations

from itertools import combinations
from types import SimpleNamespace

import pytest

from idac import remote_ops
from tests.remote_ops_harness import dispatch_with_runtime

IdaOperationError = remote_ops.IdaOperationError
IdaRuntime = remote_ops.IdaRuntime
SegmentRange = remote_ops.SegmentRange


def _run_search(runtime: IdaRuntime, params: dict[str, object]):
    return dispatch_with_runtime(runtime, "search_bytes", params)


class _CompiledPattern:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern

    def __len__(self) -> int:
        return 1


class _CompiledBinpatVecFactory:
    def __init__(self, *, error: str | None = None) -> None:
        self.error = error

    def parse(self, ea: int, text: str, radix: int, strlit_encoding: int) -> _CompiledPattern:
        del ea, radix, strlit_encoding
        if self.error is not None:
            raise RuntimeError(self.error)
        return _CompiledPattern(text)


class _FakeIdaBytes:
    BIN_SEARCH_FORWARD = 0x1
    BIN_SEARCH_NOBREAK = 0x2
    BIN_SEARCH_NOSHOW = 0x4

    def __init__(self, *, matches: list[int] | None = None, parse_error: str | None = None) -> None:
        self.compiled_binpat_vec_t = _CompiledBinpatVecFactory(error=parse_error)
        self._matches = [] if matches is None else list(matches)

    def bin_search(self, start_ea: int, end_ea: int, compiled, flags: int) -> tuple[int, int]:
        del compiled, flags
        for match in self._matches:
            if start_ea <= match < end_ea:
                return match, 0
        return _FakeIdaApi.BADADDR, 0


class _FakeIdaApi:
    BADADDR = -1


class _FakeRuntime(IdaRuntime):
    def __init__(self, ida_bytes: _FakeIdaBytes) -> None:
        self._segment_ranges = (
            SegmentRange(name="__TEXT:__text", start_ea=0x1000, end_ea=0x1002),
            SegmentRange(name="__DATA", start_ea=0x1002, end_ea=0x1003),
            SegmentRange(name="__TEXT:__stubs", start_ea=0x1003, end_ea=0x1004),
        )
        self.ida_bytes = ida_bytes
        self.idaapi = _FakeIdaApi()
        self.ida_ida = SimpleNamespace(
            inf_get_min_ea=lambda: 0x1000,
            inf_get_max_ea=lambda: 0x1004,
        )
        self.ida_funcs = SimpleNamespace(get_func=lambda ea: None)

    @staticmethod
    def resolve_address(identifier: str) -> int:
        return int(identifier, 0)

    def iter_segments(self) -> tuple[SegmentRange, ...]:
        return self._segment_ranges


def test_search_bytes_reports_invalid_pattern_as_user_error() -> None:
    ida_bytes = _FakeIdaBytes(parse_error="Could not parse pattern: bad digit")
    runtime = _FakeRuntime(ida_bytes)

    with pytest.raises(IdaOperationError, match="invalid byte pattern: bad digit"):
        _run_search(
            runtime,
            {"pattern": "zz", "segment": "__TEXT", "start": "0x1000", "end": "0x1004", "limit": 5},
        )


@pytest.mark.parametrize(
    ("bounds", "first_start", "last_end"),
    [
        ({}, 0x1000, 0x1004),
        ({"start": "0x1001"}, 0x1001, 0x1004),
        ({"end": "0x1003"}, 0x1000, 0x1002),
        ({"start": "0x1001", "end": "0x1003"}, 0x1001, 0x1002),
    ],
    ids=["whole-segment", "start-only", "end-only", "both-bounds"],
)
def test_search_bytes_walks_each_matching_segment_range(bounds, first_start, last_end) -> None:
    searchable = (0x1000, 0x1001, 0x1003)
    ranges = [{"name": "__TEXT:__text", "start": hex(first_start), "end": "0x1002"}]
    if last_end == 0x1004:
        ranges.append({"name": "__TEXT:__stubs", "start": "0x1003", "end": "0x1004"})
    for count in range(len(searchable) + 1):
        for hits in combinations(searchable, count):
            # A hit in __DATA and one past the last segment must never contribute to truncation.
            matches = sorted((*hits, 0x1002, 0x1004))
            runtime = _FakeRuntime(_FakeIdaBytes(matches=matches))
            expected = [ea for ea in hits if first_start <= ea < last_end]
            for limit in range(1, len(searchable) + 2):
                result = _run_search(runtime, {"pattern": "aa", "segment": "__TEXT", "limit": limit, **bounds})
                assert result["results"] == [{"address": hex(address)} for address in expected[:limit]]
                assert result["truncated"] is (len(expected) > limit)
                assert result["ranges"] == ranges
