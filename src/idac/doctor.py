from __future__ import annotations

import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Literal, TypedDict

from packaging.version import InvalidVersion, Version

from .compatibility import (
    MINIMUM_IDA_VERSION,
    REMOTE_ENVIRONMENT_CODE,
    compatibility_mismatches,
    runtime_requirements,
)
from .nexus import KEEPALIVE_SECONDS, _target_row

if TYPE_CHECKING:
    from ida_nexus import DatabaseInstance, DiscoveredDatabase


CheckStatus = Literal["ok", "warn", "error"]


class DoctorCheck(TypedDict):
    status: CheckStatus
    component: str
    name: str
    summary: str
    details: dict[str, object]


class DoctorReport(TypedDict):
    healthy: bool
    status: CheckStatus
    check_count: int
    checks: list[DoctorCheck]


HCLI_STATUS_COMMAND = (
    sys.executable,
    "-m",
    "hcli",
    "plugin",
    "status",
    "ida-nexus",
    "--skip-upgrade-check",
    "--json",
)

VersionGetter = Callable[[str], str]
CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
DiscoverDatabases = Callable[[float], Sequence["DiscoveredDatabase"]]
RemoteProbe = Callable[["DatabaseInstance", float | None], dict[str, object]]


def _check(status: CheckStatus, component: str, name: str, summary: str, **details: object) -> DoctorCheck:
    return {
        "status": status,
        "component": component,
        "name": name,
        "summary": summary,
        "details": details,
    }


def _first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:200]
    return ""


def _local_ida_check() -> DoctorCheck:
    """Check HCLI's configured installation without loading IDA or opening a database."""
    from hcli.lib.ida import find_current_ida_version

    required = ".".join(str(part) for part in MINIMUM_IDA_VERSION)
    try:
        installed = find_current_ida_version()
        supported = Version(installed) >= Version(required)
    except Exception as exc:
        return _check(
            "error",
            "runtime",
            "ida",
            f"could not determine the configured IDA version: {exc}",
            expected=f">={required}",
        )
    return _check(
        "ok" if supported else "error",
        "runtime",
        "ida",
        f"Configured IDA {installed}" if supported else f"Configured IDA {installed}; requires IDA {required} or newer",
        installed=installed,
        expected=f">={required}",
    )


def _run_hcli_status(
    *,
    timeout: float | None,
    runner: CommandRunner,
) -> DoctorCheck:
    expected = runtime_requirements()["ida-nexus"]
    environment = None
    if plugin_dir := os.environ.get("IDAC_NIX_PLUGIN_DIR"):
        from ida_nexus.paths import find_ida_install_dir

        # HCLI only checks its primary plugin directory. Resolve IDA using the personal profile.
        environment = {**os.environ, "HCLI_IDAUSR": plugin_dir}
        if install_dir := find_ida_install_dir():
            environment["IDADIR"] = str(install_dir)
    try:
        process = runner(
            list(HCLI_STATUS_COMMAND),
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        return _check(
            "error",
            "gui",
            "plugin",
            "timed out while checking the ida-nexus plugin with ida-hcli",
            expected=str(expected),
            command=list(HCLI_STATUS_COMMAND),
            timeout=timeout,
        )
    except OSError as exc:
        return _check(
            "error",
            "gui",
            "plugin",
            f"failed to run the ida-hcli status command: {exc}",
            expected=str(expected),
            command=list(HCLI_STATUS_COMMAND),
        )

    try:
        payload = json.loads(process.stdout)
    except (TypeError, json.JSONDecodeError):
        reason = _first_line(process.stderr) or _first_line(process.stdout)
        summary = "ida-hcli could not report plugin status"
        if reason:
            summary = f"{summary}: {reason}"
        return _check(
            "error",
            "gui",
            "plugin",
            summary,
            expected=str(expected),
            returncode=process.returncode,
            stdout=(process.stdout or "")[:4000],
            stderr=(process.stderr or "")[:4000],
        )

    plugins = payload.get("plugins") if isinstance(payload, dict) else None
    if not isinstance(plugins, list):
        plugins = []
    entry = next(
        (item for item in plugins if isinstance(item, dict) and item.get("name") == "ida-nexus"),
        None,
    )
    if (
        entry is not None
        and entry.get("installed") is False
        and process.returncode in {0, 1}
        and not (process.stderr or "").strip()
    ):
        return _check(
            "warn",
            "gui",
            "plugin",
            "Optional ida-nexus GUI component is not installed; headless databases remain available. "
            "Run `idac setup gui` to attach to live IDA sessions.",
            expected=str(expected),
            installed=None,
            returncode=process.returncode,
        )
    installed = entry.get("version") if entry is not None and entry.get("installed") is True else None
    if process.returncode != 0 or installed is None:
        summary = "ida-hcli could not verify the ida-nexus GUI component"
        if reason := _first_line(process.stderr):
            summary = f"{summary}: {reason}"
        return _check(
            "error",
            "gui",
            "plugin",
            summary,
            expected=str(expected),
            installed=installed,
            returncode=process.returncode,
            stderr=(process.stderr or "")[:4000],
        )
    try:
        supported = str(installed) in expected
    except InvalidVersion:
        supported = False
    if not supported:
        return _check(
            "error",
            "gui",
            "plugin",
            "installed ida-nexus plugin version does not match the supported stack",
            expected=str(expected),
            installed=installed,
        )
    return _check(
        "ok",
        "gui",
        "plugin",
        "installed ida-nexus plugin version matches the supported stack",
        expected=str(expected),
        installed=installed,
    )


def _agent_plugin_checks(*, cli_version: str, timeout: float | None, runner: CommandRunner) -> list[DoctorCheck]:
    """Compare installed agent guidance with the CLI using each client's inventory."""

    checks: list[DoctorCheck] = []
    for client in ("codex", "claude"):
        if shutil.which(client) is None:
            continue
        command = [client, "plugin", "list", "--json"]
        try:
            process = runner(
                command, check=False, capture_output=True, text=True, timeout=2.0 if timeout is None else timeout
            )
            if process.returncode != 0:
                raise ValueError(_first_line(process.stderr) or f"plugin inventory exited with {process.returncode}")
            payload = json.loads(process.stdout)
            entries = payload.get("installed") if client == "codex" and isinstance(payload, dict) else payload
            if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
                raise ValueError("plugin inventory returned an invalid result")
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            checks.append(
                _check(
                    "warn",
                    "agent",
                    client,
                    f"could not check the installed idac plugin in {client}: {exc}",
                    expected=cli_version,
                )
            )
            continue

        for entry in entries:
            plugin_id = entry.get("pluginId") if client == "codex" else entry.get("id")
            if not isinstance(plugin_id, str) or plugin_id.split("@", 1)[0] != "idac":
                continue
            installed = entry.get("version")
            try:
                matches = isinstance(installed, str) and Version(installed) == Version(cli_version)
            except InvalidVersion:
                matches = False
            summary = f"{client} idac plugin version {installed or 'unknown'} "
            if matches:
                summary += f"matches CLI version {cli_version}"
            else:
                summary += f"does not match CLI version {cli_version}; update the CLI or Agent Plugin"
            checks.append(
                _check(
                    "ok" if matches else "warn",
                    "agent",
                    client,
                    summary,
                    plugin_id=plugin_id,
                    installed=installed,
                    expected=cli_version,
                    enabled=entry.get("enabled"),
                    scope=entry.get("scope"),
                )
            )
    return checks


def _discover_check(
    *,
    timeout: float,
    discover_databases_fn: DiscoverDatabases,
) -> tuple[DoctorCheck, list[DiscoveredDatabase]]:
    try:
        discovered = list(discover_databases_fn(timeout))
    except Exception as exc:
        return (
            _check(
                "error",
                "nexus",
                "discovery",
                f"Nexus discovery failed: {exc}",
                timeout=timeout,
            ),
            [],
        )

    rows = [_target_row(item) for item in discovered]
    ready = [item for item in discovered if item.state.value == "ready"]
    unavailable_count = len(discovered) - len(ready)
    if not discovered:
        return (
            _check(
                "warn",
                "nexus",
                "discovery",
                "no running Nexus database instances found",
                timeout=timeout,
                ready_count=0,
                unavailable_count=0,
                instances=[],
            ),
            [],
        )
    if not ready:
        return (
            _check(
                "error",
                "nexus",
                "discovery",
                "Nexus instances were found, but none are ready",
                timeout=timeout,
                ready_count=0,
                unavailable_count=unavailable_count,
                instances=rows,
            ),
            [],
        )
    status = "warn" if unavailable_count else "ok"
    summary = f"found {len(ready)} ready Nexus database instance(s)"
    if unavailable_count:
        summary += f" and {unavailable_count} unavailable instance(s)"
    return (
        _check(
            status,
            "nexus",
            "discovery",
            summary,
            timeout=timeout,
            ready_count=len(ready),
            unavailable_count=unavailable_count,
            instances=rows,
        ),
        ready,
    )


def _default_remote_probe(instance: DatabaseInstance, timeout: float | None) -> dict[str, object]:
    from ida_nexus import DatabaseHandle

    with DatabaseHandle.attach(instance, keepalive=KEEPALIVE_SECONDS) as handle:
        execution = handle.execute_python(
            REMOTE_ENVIRONMENT_CODE,
            timeout=timeout,
            operation_label="idac: doctor",
            persist_globals=False,
            filename="<idac-doctor>",
        )
    result = execution.get("result") if isinstance(execution, dict) else None
    if not isinstance(result, dict):
        raise ValueError("remote environment probe returned an invalid result")
    return result


def _remote_checks(
    ready: Sequence[DiscoveredDatabase],
    *,
    timeout: float | None,
    remote_probe_fn: RemoteProbe,
) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    for discovered in ready:
        instance = discovered.instance
        identity = {
            "record_id": instance.record_id,
            "backend": instance.backend,
            "pid": instance.pid,
            "idb_path": instance.idb_path,
            "exe_path": instance.exe_path,
        }
        try:
            environment = remote_probe_fn(instance, timeout)
        except Exception as exc:
            checks.append(
                _check(
                    "error",
                    "nexus",
                    "remote_environment",
                    f"failed to probe Nexus instance {instance.record_id}: {exc}",
                    **identity,
                )
            )
            continue

        mismatches = compatibility_mismatches(environment)
        if mismatches:
            checks.append(
                _check(
                    "error",
                    "nexus",
                    "remote_environment",
                    f"Nexus instance {instance.record_id} does not match the supported stack",
                    **identity,
                    environment=environment,
                    mismatches=mismatches,
                )
            )
            continue
        checks.append(
            _check(
                "ok",
                "nexus",
                "remote_environment",
                f"Nexus instance {instance.record_id} matches the supported stack",
                **identity,
                environment=environment,
            )
        )
    return checks


def run_doctor(
    *,
    timeout: float | None = None,
    version_getter: VersionGetter = importlib.metadata.version,
    runner: CommandRunner = subprocess.run,
    discover_databases_fn: DiscoverDatabases | None = None,
    remote_probe_fn: RemoteProbe | None = None,
) -> DoctorReport:
    """Inspect the local and remote Nexus stack without changing any installation."""

    discovery_timeout = 1.0 if timeout is None else timeout
    checks = [
        _check(
            "ok", "runtime", "python", "Local Python version", version=sys.version.split()[0], executable=sys.executable
        ),
        *(
            _check(
                "ok",
                "runtime",
                distribution.replace("-", "_"),
                f"Installed {distribution} version",
                installed=version_getter(distribution),
            )
            for distribution in ("idac", "ida-nexus", "ida-domain", "ida-hcli")
        ),
        _local_ida_check(),
        _run_hcli_status(timeout=timeout, runner=runner),
        *_agent_plugin_checks(cli_version=version_getter("idac"), timeout=timeout, runner=runner),
    ]
    if discover_databases_fn is None:
        from ida_nexus import discover_databases

        discover_databases_fn = discover_databases
    discovery, ready = _discover_check(
        timeout=discovery_timeout,
        discover_databases_fn=discover_databases_fn,
    )
    checks.append(discovery)
    checks.extend(
        _remote_checks(
            ready,
            timeout=timeout,
            remote_probe_fn=remote_probe_fn if remote_probe_fn is not None else _default_remote_probe,
        )
    )

    statuses = {check["status"] for check in checks}
    overall_status: CheckStatus = "error" if "error" in statuses else "warn" if "warn" in statuses else "ok"
    return {
        "healthy": overall_status != "error",
        "status": overall_status,
        "check_count": len(checks),
        "checks": checks,
    }
