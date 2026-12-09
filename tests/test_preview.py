from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.helpers import (
    preview_snapshot,
    run_nexus,
    run_nexus_json,
    run_preview_json,
    shutdown_nexus_worker_without_save,
    tiny_sum_local,
)


@pytest.mark.parametrize(
    ("family", "expected"),
    [
        ([], {"audit_first", "audit_second", "audit_mode", "audit_kind"}),
        (["struct"], {"audit_first", "audit_second"}),
        (["enum"], {"audit_mode", "audit_kind"}),
    ],
    ids=["type", "struct", "enum"],
)
def test_unfiltered_type_list_preview_writes_complete_readback(
    family: list[str],
    expected: set[str],
    idac_cmd,
    idac_env,
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    seeded = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "type",
        "declare",
        "--decl",
        "struct audit_first { int a; }; struct audit_second { int b; }; "
        "enum audit_mode { AUDIT_MODE = 1 }; enum audit_kind { AUDIT_KIND = 2 };",
    )
    assert seeded["success"] is True
    proc, preview = run_preview_json(
        idac_cmd, idac_env, database, tmp_path / "list-preview.json", "type", *family, "list"
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert {row["name"] for row in preview["result"] if row["name"].startswith("audit_")} == expected
    assert preview["readback"] == preview["result"]
    assert preview["before"] == preview["after"] == preview["result"]
    assert preview["undo"] == {"status": "noop", "mode": "read_only", "persisted": False}


def test_comment_preview_does_not_persist(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    result = preview_snapshot(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=["comment", "show", "main"],
        preview_args=["comment", "set", "main", "preview comment"],
    )
    before = result["before"]
    preview = result["preview"]
    after = result["after_preview"]

    assert isinstance(preview, dict)
    assert preview["before"] == before
    assert preview["after"] == {
        "address": "0x100000460",
        "scope": "line",
        "repeatable": False,
        "comment": "preview comment",
    }
    assert preview["result"]["comment"] == "preview comment"
    assert preview["undo"]["mode"] == "rollback"
    assert after == before


def test_type_declare_preview_does_not_persist(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    proc, preview = run_preview_json(
        idac_cmd,
        idac_env,
        database,
        tmp_path / "type-preview.json",
        "type",
        "declare",
        "--decl",
        "typedef struct preview_record { int value; } preview_record;",
    )
    listed = run_nexus_json(idac_cmd, idac_env, database, "type", "list", "preview_record")

    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert isinstance(preview, dict)
    assert "preview_record" in preview["result"]["imported_types"]
    assert preview["before"]["type_count"] <= preview["after"]["type_count"]
    assert preview["undo"]["mode"] == "undo"
    assert listed == []


def test_local_apply_plan_previews_and_saves_only_requested_changes(
    idac_cmd, idac_env, copy_database, tiny_database: Path, tmp_path: Path
) -> None:
    database = copy_database(tiny_database)
    read = ["function", "locals", "list", "main"]
    before = run_nexus_json(idac_cmd, idac_env, database, *read)
    assert isinstance(before, dict)
    local = tiny_sum_local(before)
    argument = next(row for row in before["locals"] if row["name"] == "argc")
    plan = tmp_path / "locals.json"
    apply = ["function", "locals", "apply", "main", "--json-file", str(plan)]
    rename = {"local_id": local["local_id"], "rename": "sum_value"}
    plan.write_text(json.dumps([rename, {"name": "absent_local", "type": "unsigned int"}]), encoding="utf-8")

    failed = run_nexus(idac_cmd, idac_env, database, *apply)
    assert failed.returncode != 0
    assert run_nexus_json(idac_cmd, idac_env, database, *read) == before

    plan.write_text(json.dumps([rename, {"index": argument["index"], "type": "unsigned int"}]), encoding="utf-8")
    proc, preview = run_preview_json(idac_cmd, idac_env, database, tmp_path / "preview.json", *apply)
    assert proc.returncode == 0, proc.stderr
    assert run_nexus_json(idac_cmd, idac_env, database, *read) == before

    committed = run_nexus_json(idac_cmd, idac_env, database, *apply)
    shutdown_nexus_worker_without_save(database, idac_env)
    reopened = run_nexus_json(idac_cmd, idac_env, database, *read)
    expected = {row["local_id"]: (row["name"], row["type"]) for row in before["locals"]}
    expected[local["local_id"]] = ("sum_value", local["type"])
    expected[argument["local_id"]] = (argument["name"], "unsigned int")
    assert isinstance(preview, dict)
    for state in (preview["after"], committed, reopened):
        assert isinstance(state, dict)
        assert {row["local_id"]: (row["name"], row["type"]) for row in state["locals"]} == expected
