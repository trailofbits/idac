from __future__ import annotations

from pathlib import Path

import pytest

from tests.helpers import run_nexus, run_nexus_json


def test_nexus_function_metadata(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(
        idac_cmd,
        idac_env,
        copy_database(tiny_database),
        "function",
        "metadata",
        "main",
    )

    assert isinstance(payload, dict)
    assert payload["name"] == "main"
    assert payload["address"] == "0x100000460"
    assert payload["size"] == 80
    assert payload["prototype"] == "int __fastcall main(int argc, const char **argv, const char **envp)"


def test_nexus_disasm(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(idac_cmd, idac_env, copy_database(tiny_database), "disasm", "main")

    assert isinstance(payload, dict)
    text = "\n".join(" ".join(line.split()) for line in payload["text"].splitlines())
    assert "0x100000460: SUB" in text
    assert "BL add" in text
    assert 'ADRL X0, aTinyD; "tiny:%d\\n"' in text
    assert "BL _printf" in text


def test_nexus_disasm_range_excludes_the_end_instruction(
    idac_cmd: list[str], idac_env: dict[str, str], copy_database, tiny_database: Path
) -> None:
    result = run_nexus_json(
        idac_cmd, idac_env, copy_database(tiny_database), "disasm", "--start", "0x100000460", "--end", "0x100000468"
    )
    assert isinstance(result, dict)
    instructions = [line.split(":", 1) for line in result["text"].splitlines()]
    assert [int(address, 16) for address, _ in instructions] == [0x100000460, 0x100000464]
    assert instructions[0][1].split()[0].casefold() == "sub"


def test_nexus_strings_scan_range_query(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(
        idac_cmd,
        idac_env,
        copy_database(tiny_database),
        "search",
        "strings",
        "--scan",
        "tiny",
        "--segment",
        "__cstring",
        "--start",
        "0x1000004d0",
        "--end",
        "0x100000500",
        "--timeout",
        "10",
    )

    assert isinstance(payload, list)
    assert payload == [{"address": "0x1000004dc", "text": "tiny:%d\n"}]


def test_nexus_imports(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(idac_cmd, idac_env, copy_database(tiny_database), "imports")

    assert isinstance(payload, list)
    assert payload == [
        {
            "module": "/usr/lib/libSystem.B.dylib",
            "entries": [
                {
                    "address": "0x100004010",
                    "name": "_printf",
                    "ordinal": 0,
                }
            ],
        }
    ]


def test_nexus_proto_show(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(idac_cmd, idac_env, copy_database(tiny_database), "function", "prototype", "show", "add")

    assert isinstance(payload, dict)
    assert payload == {
        "address": "0x1000004b0",
        "prototype": "int __cdecl add(int a, int b)",
    }


@pytest.mark.parametrize(
    "command",
    [("function", "metadata"), ("disasm",), ("xrefs",)],
    ids=["metadata", "disasm", "xrefs"],
)
def test_nexus_cli_reports_missing_symbol(
    command: tuple[str, ...],
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    proc = run_nexus(
        idac_cmd,
        idac_env,
        copy_database(tiny_database),
        *command,
        "missing_symbol",
    )

    assert proc.returncode == 1
    assert "symbol not found: missing_symbol" in proc.stderr


def test_nexus_segment_list_reports_matching_fixture_addresses(idac_cmd, idac_env, copy_database, tiny_database):
    rows = run_nexus_json(idac_cmd, idac_env, copy_database(tiny_database), "segment", "list", "__cstring")
    assert [(row["name"], row["start"]) for row in rows] == [("__cstring", "0x1000004dc")]
