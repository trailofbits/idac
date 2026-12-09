from __future__ import annotations

import json
import re
import subprocess
import sys
from contextlib import contextmanager
from http.client import IncompleteRead, ResponseNotReady
from pathlib import Path

_PSEUDOCODE_STRING_OR_NAMED_CALL_ARGUMENT_RE = re.compile(
    r"""
    "(?:\\.|[^"\\])*"
    | '(?:\\.|[^'\\])*'
    | //[^\r\n]*
    | /\*.*?\*/
    | (?<=[(,])(?P<whitespace>\s*)[A-Za-z_][A-Za-z0-9_]*:(?!:)\s*
    """,
    re.DOTALL | re.VERBOSE,
)


def assert_output_conflict(diagnostic: str, protected: Path, *options: str, input_line: int | None = None) -> None:
    """Identify the protected file and the CLI options involved, in stderr or a batch journal."""
    path = re.escape(str(protected))
    assert re.search(rf"(?<![\w./-]){path}(?![\w/-]|\.[\w.-])", diagnostic), diagnostic
    flags = re.findall(r"--[a-zA-Z0-9-]+", diagnostic)
    for option in options:
        assert option in flags, diagnostic
    if input_line is not None:
        assert re.search(rf"(?:\bline\s*[:#]?\s*|:){input_line}\b", diagnostic, re.IGNORECASE), diagnostic


def assert_runtime_requirements_reported(messages: list[str], expected: dict[str, str]) -> None:
    """Each incompatible runtime must be identified alongside its own minimum version."""
    assert isinstance(messages, list)
    reported = []
    for message in messages:
        labels = re.findall(r"\b(?:ida[ -]?python|python|ida)\b", message.casefold())
        assert labels, message
        component = "python" if any("python" in label for label in labels) else "ida"
        assert component in expected, message
        versions = re.findall(r"\d+(?:\.\d+)+", message)
        assert expected[component] in versions, message
        reported.append(component)
    assert sorted(reported) == sorted(expected), messages


def _flatten_args(*args: object) -> list[str]:
    flattened: list[str] = []
    for arg in args:
        if isinstance(arg, (list, tuple)):
            flattened.extend(str(item) for item in arg)
            continue
        flattened.append(str(arg))
    return flattened


def normalize_pseudocode_call_arguments(text: str) -> str:
    """Remove optional argument-name annotations from Hex-Rays calls."""

    def replace(match: re.Match[str]) -> str:
        if match.group("whitespace") is None:
            return match.group()
        return match.group("whitespace")

    return _PSEUDOCODE_STRING_OR_NAMED_CALL_ARGUMENT_RE.sub(replace, text)


def run_cli(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    *args: object,
    input_text: str | None = None,
    use_json: bool = False,
) -> subprocess.CompletedProcess[str]:
    format_args = ["--format", "json"] if use_json else []
    return subprocess.run(
        [*idac_cmd, *_flatten_args(*args), *format_args],
        check=False,
        capture_output=True,
        text=True,
        env=idac_env,
        input=input_text,
    )


def run_cli_json(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    *args: object,
    input_text: str | None = None,
) -> object:
    proc = run_cli(idac_cmd, idac_env, *args, input_text=input_text, use_json=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return json.loads(proc.stdout)


@contextmanager
def open_foreground_database(idac_cmd: list[str], env: dict[str, str], database: Path, *options: str):
    """Keep a foreground owner alive while commands use its READY record."""
    import selectors

    owner = subprocess.Popen(
        [*idac_cmd, "database", "open", str(database), "--format", "jsonl", *options],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    state = None
    try:
        assert owner.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(owner.stdout, selectors.EVENT_READ)
            assert selector.select(timeout=120), "foreground owner did not announce readiness"
        line = owner.stdout.readline()
        if not line:
            stdout, stderr = owner.communicate(timeout=10)
            raise AssertionError(stderr or stdout or "foreground owner exited without a READY record")
        state = json.loads(line)
        assert state["status"] == "ready"
        assert owner.poll() is None
        yield owner, state
    finally:
        try:
            if state is not None:
                run_cli_json(idac_cmd, env, "database", "close", "--instance", state["record_id"], "--discard")
        finally:
            if state is None and owner.poll() is None:
                owner.terminate()
            try:
                owner.communicate(timeout=40)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.communicate(timeout=10)


def run_nexus(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    *args: object,
    input_text: str | None = None,
    use_json: bool = False,
) -> subprocess.CompletedProcess[str]:
    format_args = ["--format", "json"] if use_json else []
    return subprocess.run(
        [
            *idac_cmd,
            *_flatten_args(*args),
            "-c",
            str(database),
            *format_args,
        ],
        check=False,
        capture_output=True,
        text=True,
        env=idac_env,
        input=input_text,
    )


def run_nexus_json(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    *args: object,
    input_text: str | None = None,
) -> object:
    proc = run_nexus(idac_cmd, idac_env, database, *args, input_text=input_text, use_json=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return json.loads(proc.stdout)


def tiny_sum_local(listing: object) -> dict:
    """Find the stack local holding add(2, 3) in the tiny fixture's main."""
    assert isinstance(listing, dict)
    (local,) = [row for row in listing["locals"] if row["is_stack"] and not row["is_arg"]]
    return local


def run_nexus_text(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    *args: object,
    input_text: str | None = None,
) -> str:
    proc = run_nexus(idac_cmd, idac_env, database, *args, input_text=input_text, use_json=False)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return proc.stdout


def run_preview_json(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    out_path: Path,
    *args: object,
) -> tuple[subprocess.CompletedProcess[str], object]:
    proc = run_cli(idac_cmd, idac_env, "preview", "-o", str(out_path), "-c", str(database), *args)
    assert out_path.exists(), proc.stderr or proc.stdout
    return proc, json.loads(out_path.read_text(encoding="utf-8"))


def shutdown_fixture_worker(handle, *, save: bool, timeout: float) -> None:
    """Release an isolated fixture worker and check its lifetime lock before closing our lease."""
    from ida_nexus import DatabaseDisconnectedError, NexusConnectionError, probe_database_state, wait_database_released

    instance = handle.instance
    try:
        try:
            result = handle.shutdown_database(save=save)
        except DatabaseDisconnectedError:
            raise
        except NexusConnectionError as exc:
            if not isinstance(exc.__cause__, (OSError, IncompleteRead, ResponseNotReady)):
                raise
        else:
            assert result["shutting_down"] is True
            assert result["save"] is save
        if not wait_database_released(instance, timeout=timeout):
            raise TimeoutError(f"Nexus worker did not release {instance.record_id}")
        disk = probe_database_state(instance.idb_path)
        assert disk["state"] in ({"packed"} if save else {"packed", "missing"}), disk
    finally:
        handle.close()


def shutdown_nexus_worker_without_save(database: Path, env: dict[str, str]) -> dict[str, object]:
    """Release the exact managed worker without another save checkpoint."""

    code = r"""
import json
import sys

from ida_nexus import DatabaseHandle, find_database_owner
from tests.helpers import shutdown_fixture_worker

database = sys.argv[1]
instance = find_database_owner(database, timeout=5.0)
if instance is None:
    raise RuntimeError(f"no Nexus worker owns {database}")

shutdown_fixture_worker(DatabaseHandle.attach(instance, keepalive=300.0), save=False, timeout=30.0)
print(json.dumps({"record_id": instance.record_id}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(database.resolve())],
        cwd=Path(__file__).resolve().parents[1],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=45,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return json.loads(proc.stdout)


def preview_snapshot(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    tmp_path: Path,
    *,
    read_args: list[object] | tuple[object, ...],
    preview_args: list[object] | tuple[object, ...],
    filename: str = "preview.json",
) -> dict[str, object]:
    before = run_nexus_json(idac_cmd, idac_env, database, *read_args)
    proc, preview = run_preview_json(idac_cmd, idac_env, database, tmp_path / filename, *preview_args)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    after_preview = run_nexus_json(idac_cmd, idac_env, database, *read_args)
    return {
        "before": before,
        "preview": preview,
        "after_preview": after_preview,
    }


def preview_round_trip(
    idac_cmd: list[str],
    idac_env: dict[str, str],
    database: Path,
    tmp_path: Path,
    *,
    read_args: list[object] | tuple[object, ...],
    persist_args: list[object] | tuple[object, ...],
    preview_args: list[object] | tuple[object, ...] | None = None,
    after_persist_args: list[object] | tuple[object, ...] | None = None,
    filename: str = "preview.json",
) -> dict[str, object]:
    preview_result = preview_snapshot(
        idac_cmd,
        idac_env,
        database,
        tmp_path,
        read_args=read_args,
        preview_args=persist_args if preview_args is None else preview_args,
        filename=filename,
    )
    persisted = run_nexus_json(idac_cmd, idac_env, database, *persist_args)
    after_persist = run_nexus_json(
        idac_cmd,
        idac_env,
        database,
        *(read_args if after_persist_args is None else after_persist_args),
    )
    return {
        **preview_result,
        "persisted": persisted,
        "after_persist": after_persist,
    }


__all__ = [
    "normalize_pseudocode_call_arguments",
    "preview_round_trip",
    "preview_snapshot",
    "run_cli",
    "run_cli_json",
    "run_nexus",
    "run_nexus_json",
    "run_nexus_text",
    "run_preview_json",
    "shutdown_fixture_worker",
    "shutdown_nexus_worker_without_save",
    "tiny_sum_local",
]
