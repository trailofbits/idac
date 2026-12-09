from __future__ import annotations

import hashlib
import json
import os
import stat
from asyncio import CancelledError
from pathlib import Path

import pytest

from idac.cli.result import CommandResult
from idac.cli.serialize import emit_result
from idac.output import OutputFormat, OutputTooLargeError, write_output_result


def test_write_output_result_renders_jsonl_rows() -> None:
    result = write_output_result(
        [{"b": 2, "a": 1}, {"a": 3}],
        fmt="jsonl",
        out_path=None,
        stem="rows",
    )

    assert [json.loads(line) for line in result.rendered.splitlines()] == [{"a": 1, "b": 2}, {"a": 3}]


def test_write_output_result_infers_jsonl_artifact_format(tmp_path: Path) -> None:
    out_path = tmp_path / "rows.jsonl"

    write_output_result(
        [{"b": 2, "a": 1}, {"a": 3}],
        fmt="text",
        out_path=out_path,
        stem="rows",
    )

    assert [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()] == [
        {"a": 1, "b": 2},
        {"a": 3},
    ]


def test_write_output_result_can_force_text_for_json_suffix(tmp_path: Path) -> None:
    out_path = tmp_path / "combined.json"

    write_output_result(
        "int main(void) { return 0; }\n",
        fmt="text",
        out_path=out_path,
        stem="decompile_bulk",
        force_fmt=True,
    )

    assert out_path.read_text(encoding="utf-8") == "int main(void) { return 0; }\n"


def test_write_output_result_preserves_symlink_output_target(tmp_path: Path) -> None:
    real_path = tmp_path / "real.txt"
    real_path.write_text("old\n", encoding="utf-8")
    link_path = tmp_path / "link.txt"
    link_path.symlink_to(real_path.name)

    write_output_result(
        "new through symlink\n",
        fmt="text",
        out_path=link_path,
        stem="decompile",
    )

    assert link_path.is_symlink()
    assert os.readlink(link_path) == real_path.name
    assert real_path.read_text(encoding="utf-8") == "new through symlink\n"
    assert link_path.resolve() == real_path.resolve()


def test_write_output_result_preserves_existing_mode_bits(tmp_path: Path) -> None:
    out_path = tmp_path / "shared.txt"
    out_path.write_text("old\n", encoding="utf-8")
    os.chmod(out_path, 0o664)

    write_output_result(
        "new\n",
        fmt="text",
        out_path=out_path,
        stem="decompile",
    )

    assert stat.S_IMODE(out_path.stat().st_mode) == 0o664


def test_write_output_result_honors_umask_for_new_artifact(tmp_path: Path, monkeypatch) -> None:
    out_path = tmp_path / "fresh.txt"
    sibling = tmp_path / "other-writer.txt"
    set_mask = os.umask  # noqa: TID251 -- exercise the caller's file-creation policy.
    previous_umask = set_mask(0o027)

    def interleave_file_creation(mask):
        previous = set_mask(mask)
        # Another writer in this process can create a file after any mask change.
        sibling.touch()
        return previous

    try:
        monkeypatch.setattr(os, "umask", interleave_file_creation)
        write_output_result(
            "new\n",
            fmt="text",
            out_path=out_path,
            stem="decompile",
        )
        sibling.touch()
    finally:
        set_mask(previous_umask)

    assert stat.S_IMODE(out_path.stat().st_mode) == 0o640
    assert stat.S_IMODE(sibling.stat().st_mode) == 0o640, "artifact write weakened another writer's permissions"


@pytest.mark.skipif(not hasattr(os, "O_DIRECTORY"), reason="directory sync requires O_DIRECTORY")
@pytest.mark.parametrize("cancel_during_sync", [False, True])
def test_artifact_directory_cleanup_preserves_cancellation(tmp_path, monkeypatch, cancel_during_sync):
    path = tmp_path / "result.json"
    cancellation = CancelledError("stopped")
    io_error = OSError("directory I/O failed")
    sync = os.fsync
    close = os.close

    def sync_fd(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise cancellation if cancel_during_sync else io_error
        sync(fd)

    def close_fd(fd):
        directory = stat.S_ISDIR(os.fstat(fd).st_mode)
        close(fd)
        if directory:
            raise io_error if cancel_during_sync else cancellation

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", sync_fd)
        patch.setattr(os, "close", close_fd)
        with pytest.raises(CancelledError) as caught:
            write_output_result({"done": True}, fmt="json", out_path=path, stem="result")
    assert caught.value is cancellation
    assert any(str(io_error) in note for note in cancellation.__notes__)
    assert json.loads(path.read_text()) == {"done": True}


def test_inline_limit_counts_rendered_characters_including_the_newline(tmp_path: Path) -> None:
    text = "café"
    rendered = text + "\n"
    result = write_output_result(text, fmt="text", out_path=None, stem="result", inline_char_limit=len(rendered))
    assert result.rendered == rendered
    assert result.artifact is None
    with pytest.raises(OutputTooLargeError) as oversized:
        write_output_result(text, fmt="text", out_path=None, stem="result", inline_char_limit=len(rendered) - 1)
    assert oversized.value.chars == len(rendered)

    out = tmp_path / "nested" / "results" / "result.txt"
    result = write_output_result(text, fmt="text", out_path=out, stem="result", inline_char_limit=1)
    assert out.read_text(encoding="utf-8") == rendered
    assert result.artifact is not None
    assert result.artifact["ok"] is True
    assert result.artifact["bytes"] == len(rendered.encode("utf-8"))
    assert result.artifact["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()


@pytest.mark.parametrize("fmt", ["text", "json", "jsonl"])
def test_large_function_list_keeps_complete_rows_up_to_the_inline_budget(fmt: OutputFormat, capsys) -> None:
    rows = [
        {"address": hex(0x1000 + index), "section": ".text", "name": f"function_{index:03d}"} for index in range(120)
    ]
    emit_result(CommandResult("function_list", rows[:50]), fmt=fmt, out_path=None)
    expected = capsys.readouterr().out
    assert len(expected) > 1200

    with pytest.raises(OutputTooLargeError) as oversized:
        emit_result(CommandResult("function_list", rows), fmt=fmt, out_path=None, inline_limit=len(expected) + 3)
    assert oversized.value.chars > oversized.value.limit
    assert capsys.readouterr().out == expected


@pytest.mark.parametrize("fmt", ["json", "jsonl"])
@pytest.mark.parametrize(("operation", "key"), [("search_bytes", "results"), ("function_frame", "members")])
def test_large_structured_result_keeps_metadata_and_complete_items(operation, key, fmt: OutputFormat, capsys) -> None:
    rows = [{"address": "0x1000"}, {"address": "0x2000"}]
    result = {key: rows, "name": "entry"}
    expected = {key: rows[:1], "name": "entry"}
    limit = len(write_output_result(expected, fmt=fmt, out_path=None, stem=operation).rendered)

    with pytest.raises(OutputTooLargeError):
        emit_result(CommandResult(operation, result), fmt=fmt, out_path=None, inline_limit=limit)
    rendered = capsys.readouterr().out
    assert len(rendered) == limit
    assert json.loads(rendered) == expected


@pytest.mark.parametrize("fmt", ["json", "jsonl"])
def test_large_structured_disassembly_keeps_complete_lines(fmt: OutputFormat, capsys) -> None:
    expected = {"text": 'db "example"\n', "name": "entry"}
    result = {**expected, "text": expected["text"] + "ret\n"}
    limit = len(write_output_result(expected, fmt=fmt, out_path=None, stem="disasm").rendered)

    with pytest.raises(OutputTooLargeError):
        emit_result(CommandResult("disasm", result), fmt=fmt, out_path=None, inline_limit=limit)
    assert json.loads(capsys.readouterr().out) == expected
