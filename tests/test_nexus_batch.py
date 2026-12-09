from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.helpers import (
    assert_output_conflict,
    normalize_pseudocode_call_arguments,
    run_cli,
    run_nexus_json,
    run_nexus_text,
    shutdown_nexus_worker_without_save,
    tiny_sum_local,
)


def _local_type_map(payload: object) -> dict[str, str]:
    assert isinstance(payload, dict)
    return {item["name"]: item["type"] for item in payload["locals"] if isinstance(item, dict) and item.get("name")}


def _local_names(payload: object) -> set[str]:
    assert isinstance(payload, dict)
    return {item["name"] for item in payload["locals"] if isinstance(item, dict)}


@pytest.mark.parametrize("lint", [False, True])
@pytest.mark.parametrize("preview", [False, True])
def test_batch_child_output_preserves_sibling_input(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
    lint: bool,
    preview: bool,
) -> None:
    database = copy_database(tiny_database)
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    script = batch_dir / "script.py"
    source = "result = 'preserved script'\n"
    script.write_text(source, encoding="utf-8")
    batch = batch_dir / "pass.idac"
    output_command = "preview --out script.py function list" if preview else "function list --out script.py"
    batch.write_text(f"{output_command}\npy exec --script script.py\n", encoding="utf-8")
    journal = tmp_path / "journal.json"
    args = ["batch", str(batch), "--out", str(journal), "-c", str(database)]
    if lint:
        args.append("--lint")

    proc = run_cli(idac_cmd, idac_env, args)

    assert proc.returncode == 1, proc.stderr or proc.stdout
    assert_output_conflict(proc.stderr, script, "--out")
    assert script.read_text(encoding="utf-8") == source
    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["results"][0]["status"] == "failed"
    assert payload["results"][1]["status"] == "ok"
    if not lint:
        assert payload["results"][1]["result"]["result"] == "preserved script"


def test_batch_bulk_artifacts_preserve_sibling_input(
    idac_cmd: list[str], idac_env: dict[str, str], copy_database, tiny_database: Path, tmp_path: Path
) -> None:
    database = copy_database(tiny_database)
    script = tmp_path / "script.py"
    source = "result = 'preserved script'\n"
    script.write_text(source, encoding="utf-8")
    out_dir = tmp_path / "decomp"
    out_dir.mkdir()
    (out_dir / "manifest.json").symlink_to(script)
    batch = tmp_path / "pass.idac"
    batch.write_text("decompilemany main --out-dir decomp\npy exec --script script.py\n", encoding="utf-8")
    journal = tmp_path / "journal.json"

    proc = run_cli(idac_cmd, idac_env, "batch", str(batch), "--out", str(journal), "-c", str(database))

    assert proc.returncode == 1, proc.stderr or proc.stdout
    assert_output_conflict(proc.stderr, script, "--out-dir")
    assert script.read_text(encoding="utf-8") == source
    payload = json.loads(journal.read_text(encoding="utf-8"))
    assert payload["results"][0]["status"] == "failed"
    assert payload["results"][1]["result"]["result"] == "preserved script"
    assert list(out_dir.iterdir()) == [out_dir / "manifest.json"]


def test_batch_reuses_batch_dir_and_updates_prototypes_and_locals(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    target = tiny_sum_local(run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main"))
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()

    (batch_dir / "proto_decl.h").write_text(
        "long long __cdecl add(long long a, long long b)\n",
        encoding="utf-8",
    )
    (batch_dir / "local_decl.h").write_text("unsigned int sum_value;\n", encoding="utf-8")
    (batch_dir / "recovered_types.h").write_text(
        "typedef struct cli_batch_record { int value; } cli_batch_record;\n",
        encoding="utf-8",
    )
    (batch_dir / "recovery.idac").write_text(
        "\n".join(
            [
                "# batch commands inherit the wrapper's Nexus target",
                "type declare --decl-file recovered_types.h",
                "function prototype set add --decl-file proto_decl.h",
                f"function locals rename main --local-id {target['local_id']} --new-name sum_value",
                "function locals retype main sum_value --decl-file local_decl.h",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_path = batch_dir / "batch_apply.json"

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_dir / "recovery.idac"),
        "--out",
        str(out_path),
        "-c",
        str(database),
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert proc.stdout == ""
    result = json.loads(out_path.read_text(encoding="utf-8"))
    updated_proto = run_nexus_json(idac_cmd, idac_env, database, "function", "prototype", "show", "add")
    updated_locals = run_nexus_json(idac_cmd, idac_env, database, "function", "locals", "list", "main")
    type_info = run_nexus_json(idac_cmd, idac_env, database, "type", "show", "cli_batch_record")
    decompiled = normalize_pseudocode_call_arguments(
        run_nexus_text(idac_cmd, idac_env, database, "decompile", "--f5", "main")
    )

    assert isinstance(result, dict)
    assert result["ok"] is True
    assert result["commands_total"] == 4
    assert result["commands_failed"] == 0
    assert [step["status"] for step in result["results"]] == ["ok"] * 4

    assert isinstance(updated_proto, dict)
    assert "add(" in updated_proto["prototype"]
    assert "__int64" in updated_proto["prototype"]

    assert isinstance(updated_locals, dict)
    assert "sum_value" in _local_names(updated_locals)
    assert _local_type_map(updated_locals)["sum_value"] == "unsigned int"

    assert isinstance(type_info, dict)
    assert type_info["name"] == "cli_batch_record"

    assert re.search(r"\bunsigned\s+int\s+sum_value\s*;", decompiled)
    assert re.search(r"\bsum_value\s*=\s*add\s*\(\s*2\s*,\s*3\s*\)\s*;", decompiled)


def test_batch_saves_coordinated_function_rename_prototype_and_comment(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch = tmp_path / "edits.idac"
    batch.write_text(
        "misc rename 0x1000004b0 eval_add\n"
        "function prototype set 0x1000004b0 --preserve-cc --decl 'int __cdecl eval_add(int left, int right);'\n"
        "comment set 0x1000004b0 'coordinated edits' --scope function\n"
        "function prototype show 0x1000004b0\n"
        "comment show 0x1000004b0 --scope function\n"
    )
    journal = tmp_path / "edits.json"
    proc = run_cli(idac_cmd, idac_env, "batch", str(batch), "--fail-fast", "--out", str(journal), "-c", str(database))
    assert proc.returncode == 0, proc.stderr or proc.stdout
    result = json.loads(journal.read_text())
    assert result["ok"] is True
    assert result["commands_failed"] == 0
    prototype = run_nexus_json(idac_cmd, idac_env, database, "function", "prototype", "show", "eval_add")
    comment = run_nexus_json(idac_cmd, idac_env, database, "comment", "show", "eval_add", "--scope", "function")
    assert prototype["prototype"] == "int __cdecl eval_add(int left, int right)"
    assert result["results"][-2]["result"] == prototype
    assert result["results"][-1]["result"] == comment
    assert comment["comment"] == "coordinated edits"


def test_interrupted_batch_preview_preserves_only_completed_edits_on_reopen(
    idac_cmd, idac_env, copy_database, tiny_database, tmp_path
):
    database = copy_database(tiny_database)
    batch = tmp_path / "edits.idac"
    batch.write_text(
        "comment set main checkpointed\n"
        "preview --out preview.json comment set main provisional\n"
        "comment set main unexpected\n"
    )
    journal = tmp_path / "journal.json"
    # Deliver cancellation just after the nested preview artifact becomes visible.
    script = """
import os
import sys
from pathlib import Path
from unittest.mock import patch
from idac.cli import main
replace = os.replace
def publish(src, dst):
    replace(src, dst)
    if Path(dst).name == "preview.json":
        raise KeyboardInterrupt
with patch("os.replace", publish):
    sys.exit(main(sys.argv[1:]))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, "batch", str(batch), "-c", str(database), "--out", str(journal)],
        env=idac_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 130, result.stderr
    payload = json.loads(journal.read_text())
    assert [row["status"] for row in payload["results"]] == ["ok", "interrupted"]
    assert payload["finalization"]["stage"] == "child_output"
    assert json.loads((tmp_path / "preview.json").read_text())["undo"]["persisted"] is False
    shutdown_nexus_worker_without_save(database, idac_env)
    assert run_nexus_json(idac_cmd, idac_env, database, "comment", "show", "main")["comment"] == "checkpointed"


def test_batch_defaults_to_stdout_json_without_out(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "one.idac"
    batch_path.write_text("function prototype show add\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "-c",
        str(database),
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["commands_total"] == 1
    assert payload["results"][0]["status"] == "ok"
    assert payload["results"][0]["result"]["address"]
    assert "add(" in payload["results"][0]["result"]["prototype"]


def test_batch_lint_fixture_context_accepts_valid_batch(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "lint_valid.idac"
    batch_path.write_text("function prototype show add\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "--lint",
        "-c",
        str(database),
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["commands_total"] == 1
    assert payload["commands_linted"] == 1
    assert payload["results"][0]["status"] == "ok"


def test_batch_lint_fixture_context_reports_command_local_errors(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "lint_invalid.idac"
    out_path = tmp_path / "lint_invalid.json"
    batch_path.write_text("function locals update main v1\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "--lint",
        "--out",
        str(out_path),
        "-c",
        str(database),
    )

    assert proc.returncode == 1
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["errors_total"] == 1
    assert payload["results"][0]["status"] == "failed"
    diagnostic = payload["results"][0]["stderr"]
    assert "rename" in diagnostic
    assert "declaration" in diagnostic


def test_batch_writes_per_line_output_artifacts(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "artifact.idac"
    out_path = tmp_path / "batch.json"
    step_out = tmp_path / "step.json"
    batch_path.write_text("function prototype show add -j -ostep.json\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "--out",
        str(out_path),
        "-c",
        str(database),
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["results"][0]["status"] == "ok"
    artifact = payload["results"][0]["artifacts"][0]
    assert artifact["artifact_path"] == str(step_out)
    assert artifact["format"] == "json"
    assert artifact["ok"] is True
    written = json.loads(step_out.read_text(encoding="utf-8"))
    assert written["address"]
    assert "add(" in written["prototype"]


def test_batch_allows_per_line_json_without_step_out(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "bad_format.idac"
    out_path = tmp_path / "batch.json"
    batch_path.write_text("function prototype show add -j\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "--out",
        str(out_path),
        "-c",
        str(database),
    )

    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["results"][0]["status"] == "ok"
    assert payload["results"][0]["result"]["address"]
    assert "add(" in payload["results"][0]["result"]["prototype"]


def test_batch_reports_nexus_operation_failure(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    copy_database,
    tiny_database: Path,
    tmp_path: Path,
) -> None:
    database = copy_database(tiny_database)
    batch_path = tmp_path / "missing.idac"
    out_path = tmp_path / "missing.json"
    batch_path.write_text("function metadata missing_symbol\n", encoding="utf-8")

    proc = run_cli(
        idac_cmd,
        idac_env,
        "batch",
        str(batch_path),
        "--out",
        str(out_path),
        "-c",
        str(database),
    )

    assert proc.returncode == 1
    assert "batch line 1:" in proc.stderr
    assert "missing_symbol" in proc.stderr
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["commands_failed"] == 1
    assert "missing_symbol" in payload["results"][0]["stderr"]
