#!/usr/bin/env python3
"""Find and close Linux database hosts created by idac 0.20.0."""

import argparse
import fcntl
import hashlib
import http.client
import json
import os
import re
import shlex
import sys
import time
from contextlib import closing, suppress
from pathlib import Path
from uuid import uuid4

TIMEOUT = 120
POLL = 0.05
UNPACKED_SUFFIXES = (".id0", ".id1", ".id2", ".nam", ".til")


def host_state(path: Path) -> tuple[Path, dict]:
    host_id = json.loads(path.read_text())["host_id"]
    if not re.fullmatch(r"[0-9a-f]{32}", host_id):
        raise ValueError("Invalid legacy host ID")
    state_file = path.parent / host_id / "state.json"
    state = json.loads(state_file.read_text())
    record_id = state["record_id"]
    if not re.fullmatch(r"[1-9][0-9]*-[0-9a-f]{6}", record_id):
        raise ValueError("Invalid legacy Nexus record ID")
    digest = hashlib.sha256(record_id.encode()).hexdigest()
    if state["host_id"] != host_id or path.name != f"record-{digest}.json" or "idle_timeout" in state:
        raise ValueError("Registration does not match a 0.20.0 host")
    return state_file, state


def write_state(path: Path, state: dict) -> None:
    partial = path.with_name(f".state-{uuid4().hex}.tmp")
    try:
        with partial.open("x") as output:
            json.dump(state, output)
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)


def try_lock(file, mode: int) -> bool:
    try:
        fcntl.flock(file, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def poll(deadline: float, message: str) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError(message)
    time.sleep(min(POLL, remaining))


def worker_released(lock: Path) -> bool:
    try:
        with lock.open("rb") as worker:
            return try_lock(worker, fcntl.LOCK_SH)
    except FileNotFoundError:
        return True


def packed_checkpoint(database: Path) -> list[int] | None:
    try:
        info = database.stat()
    except FileNotFoundError:
        return None
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]


def unpacked_components(database: Path) -> list[Path]:
    return [part for suffix in UNPACKED_SUFFIXES if (part := database.with_suffix(suffix)).exists()]


def require_packed_or_missing(database: Path) -> None:
    if parts := unpacked_components(database):
        files = ", ".join(map(str, parts))
        raise RuntimeError(f"Legacy database at {database} still has unpacked components: {files}")


def discard_orphan(state_file: Path, state: dict, registry: Path, deadline: float) -> dict:
    record_id = state["record_id"]
    lock = registry / f"{record_id}.lock"
    database = Path(state["idb_path"])
    if state.get("discard_acknowledged") is not True and not worker_released(lock):
        instance = json.loads((registry / f"{record_id}.json").read_text())
        identity = ("record_id", "pid", "idb_path", "started_at")
        if (
            any(instance[key] != state[key] for key in identity)
            or type(instance["pid"]) is not int
            or instance["pid"] != int(record_id.split("-", 1)[0])
            or instance["backend"] != "idalib"
            or instance["managed"] is not True
            or instance["version"] not in (9, 10)
        ):
            raise ValueError("Registry does not identify the supported legacy worker")
        environment = Path(f"/proc/{instance['pid']}/environ").read_bytes().split(b"\0")
        if f"IDAC_HOST_ID={state['host_id']}".encode() not in environment:
            raise ValueError("Worker belongs to a different host")
        port, token = instance["port"], instance["token"]
        if type(port) is not int or not 0 < port <= 65535 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            raise ValueError("Invalid legacy Nexus endpoint")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        lease_id = uuid4().hex
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as lease:
            lease.request("GET", f"/health?sse=1&lease_id={lease_id}&keepalive=300", headers=headers)
            with lease.getresponse() as response:
                if response.status != 200 or response.readline(4096).strip() != b"event: health":
                    raise RuntimeError("Legacy Nexus worker did not grant a lease")
                health = json.loads(response.readline(8192).removeprefix(b"data: "))
                if any(health[key] != instance[key] for key in (*identity, "version", "backend", "managed")):
                    raise ValueError("Legacy Nexus worker identity changed")

                state.update(status="stopping", discard=True)
                had_ambiguous_request = "discard_checkpoint" in state
                try:
                    while True:
                        checkpoint = packed_checkpoint(database)
                        if checkpoint is not None:
                            state["discard_packed_required"] = True
                        state.setdefault("discard_checkpoint", checkpoint)
                        write_state(state_file, state)
                        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
                            body = json.dumps({"lease_id": lease_id, "save": False})
                            connection.request("POST", "/shutdown_database", body, headers)
                            with connection.getresponse() as reply:
                                payload = json.load(reply)
                                if reply.status == 200 and payload.get("result") == {
                                    "shutting_down": True,
                                    "save": False,
                                }:
                                    break
                                error = payload.get("error", {}).get("code")
                                if reply.status != 409 or error not in {"instance_shared", "instance_busy"}:
                                    raise RuntimeError(f"Legacy worker refused discard (HTTP {reply.status})")
                        # This request had no effect. A peer can checkpoint before
                        # the next attempt. Keep evidence from any earlier lost reply.
                        if not had_ambiguous_request:
                            state.pop("discard_checkpoint")
                            write_state(state_file, state)
                        poll(deadline, "Timed out waiting for an exclusive legacy worker lease")
                    state["discard_acknowledged"] = True
                    write_state(state_file, state)
                finally:
                    with (
                        suppress(OSError, http.client.HTTPException),
                        closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as connection,
                    ):
                        connection.request("POST", "/release_lease", json.dumps({"lease_id": lease_id}), headers)
                        connection.getresponse().close()
    while not worker_released(lock):
        poll(deadline, "Timed out waiting for the legacy worker to release the database")
    require_packed_or_missing(database)
    before = state.get("discard_checkpoint")
    after = packed_checkpoint(database)
    if state.get("discard_acknowledged") is True:
        if after is None and (before is not None or state.get("discard_packed_required") is True):
            raise RuntimeError("Legacy worker acknowledged discard but its packed checkpoint is missing")
    elif before is None:
        raise RuntimeError("Legacy worker already exited without a recorded discard checkpoint")
    elif after != before:
        raise RuntimeError("Legacy worker exited, but the packed checkpoint changed during discard")
    state.update(status="stopped", saved=False)
    state.pop("error", None)
    write_state(state_file, state)
    return state


def close_host(registration: Path, registry: Path, discard: bool) -> dict:
    state_file, _ = host_state(registration)
    deadline = time.monotonic() + TIMEOUT
    submitted = False
    while True:
        with state_file.with_name("command.lock").open("ab") as command:
            if try_lock(command, fcntl.LOCK_EX):
                current_file, state = host_state(registration)
                if current_file != state_file:
                    raise ValueError("Legacy host registration changed")
                status = state["status"]
                if status == "stopped":
                    database = Path(state["idb_path"])
                    require_packed_or_missing(database)
                    if not database.is_file():
                        if state.get("saved") is True:
                            raise RuntimeError("Legacy host reported a save but its packed database is missing")
                        if state.get("discard_packed_required") is True or state.get("discard_checkpoint") is not None:
                            raise RuntimeError("Legacy host reported a discard but its packed checkpoint is missing")
                    return state
                with state_file.with_name("owner.lock").open("rb") as owner:
                    if try_lock(owner, fcntl.LOCK_SH):
                        if discard or (status == "stopping" and state.get("discard") is True):
                            return discard_orphan(state_file, state, registry, deadline)
                        raise RuntimeError("Legacy owner has exited. Use --discard to close without saving")
                    if status == "stopping":
                        submitted = True
                    elif submitted or status in {"starting", "failed"}:
                        raise RuntimeError(f"Legacy host shutdown failed in state {status}: {state.get('error', '')}")
                    elif status == "ready" or (discard and status in {"busy", "recovery_required"}):
                        state.update(status="stopping", discard=discard)
                        state.pop("error", None)
                        write_state(state_file, state)
                        submitted = True
                    else:
                        raise RuntimeError(f"Legacy host is {status}. Use --discard to close without saving")
        poll(deadline, "Timed out closing the legacy host")


def active_hosts(hosts: Path, registry: Path) -> list[tuple[Path, dict]]:
    active = []
    for registration in sorted(hosts.glob("record-*.json")):
        state_file, row = host_state(registration)
        if row["status"] == "stopped":
            continue
        with state_file.with_name("owner.lock").open("rb") as owner:
            if try_lock(owner, fcntl.LOCK_SH):
                worker_lock = registry / f"{row['record_id']}.lock"
                if (
                    row.get("discard_acknowledged") is not True
                    and worker_released(worker_lock)
                    and "discard_checkpoint" not in row
                    and not unpacked_components(Path(row["idb_path"]))
                    and not (row["status"] == "stopping" and row.get("discard") is True)
                ):
                    continue
                row["status"] = "dead"
        active.append((registration, row))
    return active


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("list", help="List legacy sessions as JSON (default)")
    close = commands.add_parser("close", help="Close the sole legacy session or a selected record")
    close.add_argument("--instance", metavar="RECORD_ID", help="Exact record ID when several sessions exist")
    close.add_argument("--discard", action="store_true", help="Close without saving")
    args = parser.parse_args()

    profile = os.environ.get("IDAUSR", "").split(os.pathsep, 1)[0].strip()
    default = (Path(profile).expanduser() if profile else Path.home() / ".idapro") / "nexus"
    root = Path(os.environ.get("IDA_NEXUS_STATE_DIR") or default).expanduser().resolve()
    hosts = root / "idac-hosts"
    registry = root / "instances"
    try:
        if args.action != "close":
            print(json.dumps([row for _, row in active_hosts(hosts, registry)], indent=2))
            return 0
        if args.instance is not None:
            digest = hashlib.sha256(args.instance.encode()).hexdigest()
            registration = hosts / f"record-{digest}.json"
        else:
            candidates = active_hosts(hosts, registry)
            if not candidates:
                print("No legacy sessions to close", file=sys.stderr)
                return 0
            if len(candidates) > 1:
                print("Several legacy sessions exist. Choose an exact record with --instance.", file=sys.stderr)
                for _, row in candidates:
                    print(f"  {row['record_id']}  {row['status']}  {row['database']}", file=sys.stderr)
                return 1
            ((registration, row),) = candidates
            print(f"Closing {row['database']} ({row['record_id']})", file=sys.stderr)
        result = close_host(registration, registry, args.discard)
        if not args.discard and result.get("saved") is not True:
            raise RuntimeError("Legacy host closed without a confirmed shutdown checkpoint")
        print(json.dumps(result, indent=2))
        database = Path(result.get("idb_path") or result["database"])
        if not database.is_file():
            database = Path(result["database"])
        if database.is_file():
            reopen = shlex.join(["idac", "database", "open", str(database), "--json"])
            print(f"Reopen with {reopen}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
