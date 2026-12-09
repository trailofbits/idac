from __future__ import annotations

from pathlib import Path

import pytest

from tests.helpers import run_nexus_json, tiny_sum_local


def test_nexus_local_list(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    payload = run_nexus_json(idac_cmd, idac_env, copy_database(tiny_database), "function", "locals", "list", "main")
    assert isinstance(payload, dict)
    assert payload["function"] == "main"
    locals_rows = payload["locals"]
    assert any(item["name"] == "argc" for item in locals_rows if isinstance(item, dict))
    assert tiny_sum_local(payload)["type"] == "int"
    ids = [row["local_id"] for row in locals_rows]
    assert all(isinstance(local_id, str) and local_id for local_id in ids)
    assert len(ids) == len(set(ids))


def test_nexus_local_id_remains_valid_after_rename(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    listed = run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main")
    target = tiny_sum_local(listed)

    renamed = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "rename",
        "main",
        "--local-id",
        target["local_id"],
        "--new-name",
        "sum_value",
    )
    assert isinstance(renamed, dict)
    assert tiny_sum_local(renamed)["name"] == "sum_value"
    assert tiny_sum_local(renamed)["local_id"] == target["local_id"]

    renamed = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "rename",
        "main",
        "--local-id",
        target["local_id"],
        "--new-name",
        "sum_value_again",
    )
    assert isinstance(renamed, dict)
    assert tiny_sum_local(renamed)["name"] == "sum_value_again"
    assert tiny_sum_local(renamed)["local_id"] == target["local_id"]


def test_nexus_local_update_accepts_stable_selectors_without_positional_selector(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    listed = run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main")
    target = tiny_sum_local(listed)

    updated = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "update",
        "main",
        "--local-id",
        target["local_id"],
        "--rename",
        "sum_value",
        "--decl",
        "unsigned int sum_value;",
    )
    assert isinstance(updated, dict)
    renamed = next(item for item in updated["locals"] if isinstance(item, dict) and item["name"] == "sum_value")
    assert renamed["type"] == "unsigned int"

    updated = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "update",
        "main",
        "--index",
        str(target["index"]),
        "--rename",
        "sum_value_2",
    )
    assert isinstance(updated, dict)
    assert tiny_sum_local(updated)["name"] == "sum_value_2"
    assert tiny_sum_local(updated)["local_id"] == target["local_id"]


def test_nexus_local_rename_accepts_stable_selector_without_positional_selector(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    listed = run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main")
    target = tiny_sum_local(listed)

    renamed = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "rename",
        "main",
        "--index",
        str(target["index"]),
        "--new-name",
        "sum_value",
    )
    assert isinstance(renamed, dict)
    assert tiny_sum_local(renamed)["name"] == "sum_value"
    assert tiny_sum_local(renamed)["local_id"] == target["local_id"]


@pytest.mark.parametrize(
    ("selector", "key", "type_option"),
    [
        ("--local-id", "local_id", "--decl"),
        ("--index", "index", "--type"),
    ],
    ids=["stable-id-with-declaration", "index-with-shorthand"],
)
def test_nexus_local_retype_accepts_stable_selectors(
    selector: str,
    key: str,
    type_option: str,
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    listed = run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main")
    target = tiny_sum_local(listed)

    retyped = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "function",
        "locals",
        "retype",
        "main",
        selector,
        str(target[key]),
        type_option,
        f"unsigned int {target['name']};" if type_option == "--decl" else "unsigned int",
    )
    assert isinstance(retyped, dict)
    updated = next(
        item for item in retyped["locals"] if isinstance(item, dict) and item["local_id"] == target["local_id"]
    )
    assert updated["type"] == "unsigned int"
