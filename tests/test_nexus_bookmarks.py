from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.helpers import preview_round_trip, run_nexus, run_nexus_json, shutdown_nexus_worker_without_save


def test_bookmark_list_returns_all_live_slots_only(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "5", "main", "--comment", "entry point")
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "2", "add", "--comment", "helper")

    result = run_nexus_json(idac_cmd, idac_env, database, "bookmark", "list")

    assert isinstance(result, dict)
    assert result["count"] == 2
    assert result["bookmarks"] == [
        {
            "slot": 2,
            "present": True,
            "address": "0x1000004b0",
            "comment": "helper",
        },
        {
            "slot": 5,
            "present": True,
            "address": "0x100000460",
            "comment": "entry point",
        },
    ]


def test_bookmark_show_reports_empty_slot(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    result = run_nexus_json(
        idac_cmd,
        idac_env,
        copy_database(tiny_database),
        "bookmark",
        "show",
        "5",
    )

    assert result == {
        "slot": 5,
        "present": False,
        "address": None,
        "comment": None,
    }


def test_bookmark_add_uses_lowest_free_slot(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
) -> None:
    database = copy_database(tiny_database)
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "2", "add", "--comment", "helper")
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "5", "main", "--comment", "entry point")

    added = run_nexus_json(idac_cmd, idac_env, database, "bookmark", "add", "main", "--comment", "auto slot")

    assert added == {
        "slot": 0,
        "present": True,
        "address": "0x100000460",
        "comment": "auto slot",
        "changed": True,
    }
    assert run_nexus_json(idac_cmd, idac_env, database, "bookmark", "show", "0") == {
        "slot": 0,
        "present": True,
        "address": "0x100000460",
        "comment": "auto slot",
    }


def test_bookmark_set_preview_then_persist_round_trip(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    result = preview_round_trip(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=["bookmark", "show", "5"],
        persist_args=["bookmark", "set", "5", "main", "--comment", "entry point"],
    )

    preview = result["preview"]
    after_preview = result["after_preview"]
    persisted = result["persisted"]
    after_persist = result["after_persist"]

    assert preview["before"] == {
        "slot": 5,
        "present": False,
        "address": None,
        "comment": None,
    }
    assert preview["after"] == {
        "slot": 5,
        "present": True,
        "address": "0x100000460",
        "comment": "entry point",
    }
    assert after_preview == preview["before"]
    assert persisted == {
        "slot": 5,
        "present": True,
        "address": "0x100000460",
        "comment": "entry point",
        "changed": True,
    }
    assert after_persist == preview["after"]


def test_bookmark_set_preview_then_persist_overwrites_existing_slot(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "5", "add", "--comment", "helper")

    result = preview_round_trip(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=["bookmark", "show", "5"],
        persist_args=["bookmark", "set", "5", "main", "--comment", "entry point"],
    )

    preview = result["preview"]
    assert preview["before"] == {
        "slot": 5,
        "present": True,
        "address": "0x1000004b0",
        "comment": "helper",
    }
    assert preview["after"] == {
        "slot": 5,
        "present": True,
        "address": "0x100000460",
        "comment": "entry point",
    }
    assert result["after_preview"] == preview["before"]
    assert result["persisted"] == {
        "slot": 5,
        "present": True,
        "address": "0x100000460",
        "comment": "entry point",
        "changed": True,
    }
    assert result["after_persist"] == preview["after"]


def test_bookmark_add_preview_then_persist_round_trip(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    result = preview_round_trip(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=["bookmark", "list"],
        persist_args=["bookmark", "add", "main"],
    )

    preview = result["preview"]
    after_preview = result["after_preview"]
    persisted = result["persisted"]
    after_persist = result["after_persist"]

    assert preview["before"] == {
        "slot": 0,
        "present": False,
        "address": None,
        "comment": None,
    }
    assert preview["after"] == {
        "slot": 0,
        "present": True,
        "address": "0x100000460",
        "comment": "0x100000460",
    }
    assert after_preview == {"bookmarks": [], "count": 0}
    assert persisted == {
        "slot": 0,
        "present": True,
        "address": "0x100000460",
        "comment": "0x100000460",
        "changed": True,
    }
    assert after_persist == {
        "bookmarks": [
            {
                "slot": 0,
                "present": True,
                "address": "0x100000460",
                "comment": "0x100000460",
            }
        ],
        "count": 1,
    }


@pytest.mark.parametrize("operation", ["delete", "set"])
def test_bookmark_noop_succeeds_with_undo_disabled(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
    operation: str,
) -> None:
    database = copy_database(tiny_database)
    if operation == "set":
        run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "5", "main")
        params = ["5", "main"]
        edit_args = ["bookmark", "delete", "5"]
    else:
        params = ["5"]
        edit_args = ["bookmark", "set", "5", "main"]
    run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "py",
        "exec",
        "--code",
        "import ida_undo\nida_undo.create_undo_point = lambda **kwargs: False",
    )

    read_args = ["bookmark", "show", "5"]
    result = preview_round_trip(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=read_args,
        persist_args=["bookmark", operation, *params],
    )
    preview = result["preview"]
    assert preview["before"] == preview["after"] == result["after_preview"] == result["after_persist"]
    assert preview["before"]["present"] is (operation == "set")
    assert preview["result"] == result["persisted"] == {**preview["before"], "changed": False}

    refused = run_nexus(idac_cmd, idac_env, database, *edit_args)
    assert refused.returncode == 1
    assert "requires IDA undo support" in refused.stderr
    assert run_nexus_json(idac_cmd, idac_env, database, *read_args) == preview["before"]


def test_bookmark_delete_preview_then_persist_round_trip(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "5", "main", "--comment", "entry point")

    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "8", "add")
    tree_setup = """import ida_dirtree as dt
tree = dt.get_std_dirtree(dt.DIRTREE_IDAPLACE_BOOKMARKS)
"""
    run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "py",
        "exec",
        "--code",
        tree_setup
        + """entry = dt.direntry_t(idc.get_name_ea_simple("add"), False)
path = tree.get_abspath(tree.find_entry(entry))
assert tree.mkdir("/reviewed") == dt.DTE_OK
assert tree.rename(path, "/reviewed" + path) == dt.DTE_OK
""",
    )
    run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", "8", "add", "--comment", "reviewed helper")
    survivor = run_nexus_json(idac_cmd, idac_env, database, "bookmark", "show", "8")
    result = preview_round_trip(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=["bookmark", "list"],
        persist_args=["bookmark", "delete", "5"],
    )

    preview = result["preview"]
    after_preview = result["after_preview"]
    persisted = result["persisted"]
    after_persist = result["after_persist"]

    assert preview["before"] == {
        "slot": 5,
        "present": True,
        "address": "0x100000460",
        "comment": "entry point",
    }
    assert preview["after"] == {
        "slot": 5,
        "present": False,
        "address": None,
        "comment": None,
    }
    assert preview["undo"]["mode"] == "undo"
    assert after_preview["bookmarks"] == [preview["before"], survivor]
    assert persisted == {
        "slot": 5,
        "present": False,
        "address": None,
        "comment": None,
        "changed": True,
    }
    assert after_persist == {"bookmarks": [survivor], "count": 1}
    folders = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "py",
        "exec",
        "--code",
        tree_setup
        + """entry = dt.direntry_t(idc.get_name_ea_simple("add"), False)
result = [tree.get_abspath(tree.find_entry(entry)).rsplit("/", 1)[0], tree.get_dir_size(dt.direntry_t.ROOTIDX)]
""",
    )
    assert folders["result"] == ["/reviewed", 1]


@pytest.mark.parametrize("route", ["restored", "unrestored", "batch"])
def test_failed_bookmark_delete_preserves_the_checkpoint(
    idac_cmd: list[str], idac_env: dict[str, str], copy_database, tiny_database: Path, tmp_path: Path, route: str
) -> None:
    database = copy_database(tiny_database)
    for slot, name in [("1", "main"), ("5", "add")]:
        run_nexus_json(idac_cmd, idac_env, database, "bookmark", "set", slot, name)
    before = run_nexus_json(idac_cmd, idac_env, database, "bookmark", "list")
    run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        "py",
        "exec",
        "--code",
        """import ida_moves
erase = ida_moves.bookmarks_t.erase
def fail_after_erase(*args):
    ida_moves.bookmarks_t.erase = staticmethod(erase)
    erase(*args)
    raise RuntimeError("injected failure after native bookmark erase")
ida_moves.bookmarks_t.erase = staticmethod(fail_after_erase)
"""
        + ("" if route == "restored" else "import ida_undo\nida_undo.perform_undo = lambda: False\n"),
    )
    if route == "batch":
        batch = tmp_path / "bookmarks.idac"
        batch.write_text("bookmark set 2 main --comment checkpointed\nbookmark delete 1\nbookmark set 3 add\n")
        journal = tmp_path / "bookmarks.json"
        failed = run_nexus(idac_cmd, idac_env, database, "batch", str(batch), "--out", str(journal))
        report = json.loads(journal.read_text())
        assert [row["exit_code"] for row in report["results"]] == [0, 1, 1]
        assert "IDA could not restore the mutation" in report["results"][1]["stderr"]
        first = next(row for row in before["bookmarks"] if row["slot"] == 1)
        before["bookmarks"].insert(1, {**first, "slot": 2, "comment": "checkpointed"})
        before["count"] += 1
    else:
        failed = run_nexus(idac_cmd, idac_env, database, "bookmark", "delete", "1")
    assert failed.returncode == 1
    if route == "restored":
        assert "injected failure after native bookmark erase" in failed.stderr
        shutdown_nexus_worker_without_save(database, idac_env)
    else:
        assert "IDA could not restore the mutation" in failed.stderr
    assert run_nexus_json(idac_cmd, idac_env, database, "bookmark", "list") == before
