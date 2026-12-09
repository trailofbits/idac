from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

import click

from ...errors import exception_message
from ...nexus import NexusSessionError
from ...output import Artifact, write_artifact
from ..command import Action, Command, Invocation, OutputOption, pattern_options
from ..commands.common import remote_operation, send_op
from ..errors import CliUserError
from ..path_resolution import reject_output_aliases
from ..result import CommandResult

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_FILENAME_STEM = 180


ExtraOperation = Literal["disasm", "ctree"]
TextOperation = Literal["decompile"] | ExtraOperation
DisasmRequest = tuple[Literal["disasm", "disasm_range"], dict[str, object]]


class FunctionTarget(TypedDict):
    identifier: str
    name: str
    address: str


class FailedFunction(FunctionTarget):
    ok: Literal[False]
    error: str


class DecompiledFunction(FunctionTarget):
    ok: Literal[True]
    chars: int
    disasm_chars: NotRequired[int]
    ctree_chars: NotRequired[int]
    artifacts: NotRequired[dict[str, str]]
    artifact_path: NotRequired[str]
    artifact_stem: NotRequired[str]
    filename_truncated: NotRequired[Literal[True]]


@dataclass(frozen=True)
class ArtifactDirectory:
    path: Path
    extra_operations: tuple[ExtraOperation, ...]


@dataclass(frozen=True)
class FunctionFile:
    path: Path
    identifiers: tuple[str, ...]


class FunctionPattern(TypedDict):
    pattern: str
    regex: bool
    ignore_case: bool


@dataclass(frozen=True)
class DecompileManyRequest:
    selector: FunctionPattern | FunctionFile
    output: Path | ArtifactDirectory
    no_cache: bool


def _decompilemany_request(args: Invocation) -> DecompileManyRequest:
    patterns = [item for item in args.params["patterns"] if item]
    if len(patterns) > 1:
        examples = " ".join(patterns[:4]).strip()
        suffix = f": {examples}" if examples else ""
        raise CliUserError(
            "decompilemany accepts one FUNCTION_FILTER, not multiple exact function names"
            f"{suffix}. For multiple exact functions, write one function name or address per line "
            "and pass --functions-file/--file <path>."
        )
    if patterns and args.params["file"] is not None:
        raise CliUserError("decompilemany accepts either FUNCTION_FILTER or --functions-file/--file, not both")
    if not patterns and args.params["file"] is None:
        raise CliUserError("decompilemany requires either FUNCTION_FILTER or --functions-file/--file")
    extra_ops = tuple(
        op for op, enabled in (("disasm", args.params["disasm"]), ("ctree", args.params["ctree"])) if enabled
    )
    if args.params["out_file"] is not None:
        if extra_ops:
            raise CliUserError("decompilemany --disasm/--ctree require --out-dir")
        reject_output_aliases(args.params["out_file"], [("command --out output", args.out)], option_label="--out-file")
        output = args.params["out_file"]
    else:
        output = ArtifactDirectory(args.params["out_dir"], extra_ops)
    if patterns:
        selector = FunctionPattern(
            pattern=patterns[0], regex=args.params["regex"], ignore_case=args.params["ignore_case"]
        )
    else:
        path: Path = args.params["file"]
        lines = args.read_text(path).splitlines()
        identifiers = tuple(name for line in lines if (name := line.strip()) and not name.startswith("#"))
        if not identifiers:
            raise CliUserError("no functions matched")
        selector = FunctionFile(path, identifiers)
    return DecompileManyRequest(selector, output, no_cache=args.params["no_cache"])


def _stem_for_function(name: str, address: str, identifier: str) -> tuple[str, bool]:
    safe_name = _SAFE_FILENAME_RE.sub("_", name).strip("._-") or "function"
    safe_address = _SAFE_FILENAME_RE.sub("_", address).strip("._-") or "ea"
    full_stem = f"{safe_name}_{safe_address}"
    if len(full_stem) <= _MAX_FILENAME_STEM:
        return full_stem, False

    identity = "\0".join((name, address, identifier)).encode("utf-8")
    digest = f"{zlib.crc32(identity) & 0xFFFFFFFF:08x}"
    suffix = f"_{digest}_{safe_address}"
    available = max(24, _MAX_FILENAME_STEM - len(suffix) - 1)
    head_len = max(12, (available * 2) // 3)
    tail_len = max(8, available - head_len)
    head = safe_name[:head_len].rstrip("._-") or safe_name[:head_len]
    tail = safe_name[-tail_len:].lstrip("._-") or safe_name[-tail_len:]
    return f"{head}_{tail}{suffix}", True


def _decompilemany_targets(args: Invocation, selector: FunctionPattern | FunctionFile) -> list[FunctionTarget]:
    if isinstance(selector, FunctionFile):
        seen: set[str] = set()
        items: list[FunctionTarget] = []
        for identifier in selector.identifiers:
            function_result = send_op(args, op="function_show", params={"identifier": identifier})
            value = function_result.value
            if not isinstance(value, dict):
                continue
            address = str(value.get("address") or "")
            if address in seen:
                continue
            seen.add(address)
            items.append({"identifier": identifier, "name": str(value.get("name") or identifier), "address": address})
        return items

    rows = send_op(args, op="function_list", params=dict(selector)).value
    if not isinstance(rows, list):
        return []
    return [
        {
            "identifier": str(item.get("name") or item.get("address") or ""),
            "name": str(item.get("name") or item.get("address") or "function"),
            "address": str(item.get("address") or ""),
        }
        for item in rows
        if isinstance(item, dict)
    ]


def _run_text_operation(args: Invocation, *, op: TextOperation, params: dict[str, object]) -> str:
    result = send_op(args, op=op, params=params)
    value = result.value
    if not isinstance(value, dict) or not isinstance(value.get("text"), str):
        raise RuntimeError(f"{op} returned an unexpected result shape")
    return value["text"]


def disasm_request(args: Invocation) -> DisasmRequest:
    if args.params["start"] is not None or args.params["end"] is not None:
        if args.params["start"] is None or args.params["end"] is None:
            raise CliUserError("disasm range requires both --start and --end")
        if args.params["function"]:
            raise CliUserError("disasm range uses --start/--end; omit the function argument")
        return "disasm_range", {"start": args.params["start"], "end": args.params["end"]}
    if not args.params["function"]:
        raise CliUserError("disasm requires a function or --start/--end")
    return "disasm", {"identifier": args.params["function"]}


def _run_disasm(args: Invocation, request: DisasmRequest) -> CommandResult:
    operation, params = request
    return send_op(args, op=operation, params=params)


def _ctree_params(args: Invocation) -> dict[str, object]:
    params: dict[str, object] = {"identifier": args.params["function"], "level": args.params["level"]}
    if args.params["maturity"]:
        params["maturity"] = args.params["maturity"]
    return params


@dataclass(frozen=True)
class FunctionFiles:
    pseudocode: Path
    truncated: bool
    extras: dict[ExtraOperation, Path]


def _plan_directory_files(
    output: ArtifactDirectory,
    targets: list[FunctionTarget],
    protected: list[tuple[str, Path | None]],
) -> list[tuple[FunctionTarget, FunctionFiles]]:
    """Check every destination before the first function can publish an artifact."""
    planned: list[tuple[FunctionTarget, FunctionFiles]] = []
    manifest = output.path / "manifest.json"
    reject_output_aliases(manifest, protected, option_label="--out-dir artifact")
    destinations = {manifest.resolve(): manifest}
    for item in targets:
        stem, truncated = _stem_for_function(item["name"], item["address"], item["identifier"])
        extras: dict[ExtraOperation, Path] = {
            kind: output.path / f"{stem}.{suffix}"
            for kind, suffix in (("disasm", "asm"), ("ctree", "ctree"))
            if kind in output.extra_operations
        }
        files = FunctionFiles(output.path / f"{stem}.c", truncated, extras)
        for path in (files.pseudocode, *files.extras.values()):
            reject_output_aliases(path, protected, option_label="--out-dir artifact")
            destination = path.resolve()
            if destination in destinations:
                raise CliUserError(f"--out-dir artifacts {path} and {destinations[destination]} share an output file")
            destinations[destination] = path
        planned.append((item, files))
    output.path.mkdir(parents=True, exist_ok=True)
    return planned


def run_decompilemany(args: Invocation, request: DecompileManyRequest) -> CommandResult:
    targets = _decompilemany_targets(args, request.selector)
    if not targets:
        raise CliUserError("no functions matched")

    entries: list[DecompiledFunction | FailedFunction] = []
    artifacts: list[Artifact] = []
    combined_sections: list[str] = []
    output = request.output
    if isinstance(output, ArtifactDirectory):
        planned = _plan_directory_files(output, targets, [*args.protected_inputs, ("command --out output", args.out)])
    else:
        planned = ((item, None) for item in targets)
    for item, files in planned:
        identifier = item["identifier"]
        try:
            text = _run_text_operation(
                args, op="decompile", params={"identifier": identifier, "no_cache": request.no_cache}
            )
            extras = (
                [
                    (op, path, _run_text_operation(args, op=op, params={"identifier": identifier}))
                    for op, path in files.extras.items()
                ]
                if files
                else []
            )
        except (NexusSessionError, CliUserError) as exc:
            entries.append({**item, "ok": False, "error": exception_message(exc)})
            continue
        entry: DecompiledFunction = {**item, "ok": True, "chars": len(text)}
        if files is None:
            combined_sections.append(text)
        else:
            entry_artifacts: dict[str, str] = {}
            for kind, path, content in (("decompile", files.pseudocode, text), *extras):
                artifact = write_artifact(content, path=path, fmt="text")
                artifact.update({"kind": kind, "identifier": identifier, "chars": len(content)})
                artifacts.append(artifact)
                entry_artifacts[kind] = str(path)
                if kind == "disasm":
                    entry["disasm_chars"] = len(content)
                elif kind == "ctree":
                    entry["ctree_chars"] = len(content)
            entry["artifact_path"] = str(files.pseudocode)
            entry["artifact_stem"] = files.pseudocode.stem
            if files.truncated:
                entry["filename_truncated"] = True
            entry["artifacts"] = entry_artifacts
        entries.append(entry)

    if isinstance(request.selector, FunctionFile):
        pattern, selection_file = None, str(request.selector.path)
    else:
        pattern, selection_file = request.selector["pattern"], None
    failures = [row for row in entries if not row["ok"]]
    failed = len(failures)
    summary = {
        "ok": failed == 0,
        "pattern": pattern,
        "file": selection_file,
        "functions_total": len(targets),
        "functions_succeeded": len(targets) - failed,
        "functions_failed": failed,
        "functions": entries,
    }
    if isinstance(output, Path):
        combined = "\n\n\n".join(combined_sections)
        artifact = write_artifact(combined, path=output, fmt="text", force_fmt=True)
        artifact["kind"] = "combined_text"
        summary["out_file"] = str(output)
    else:
        summary["out_dir"] = str(output.path)
        manifest_path = output.path / "manifest.json"
        artifact = write_artifact(summary, path=manifest_path, fmt="json")
        artifact["kind"] = "manifest"
        summary["manifest_path"] = str(manifest_path)
    artifacts.append(artifact)
    stderr_lines = []
    if failed:
        stderr_lines.append(f"decompilemany failed for {failed}/{len(targets)} function(s)")
        for failure in failures[:10]:
            label = failure["identifier"] or failure["name"] or failure["address"] or "<unknown>"
            stderr_lines.append(f"{label}: {failure['error'].strip()}")
        if failed > 10:
            stderr_lines.append(f"... {failed - 10} more failure(s)")
    return CommandResult(
        render_op="decompile_bulk",
        value=summary,
        exit_code=0 if failed == 0 else 1,
        stderr_lines=stderr_lines,
        artifacts=artifacts,
    )


def register(root: click.Group) -> None:
    root.add_command(
        Command(
            "decompile",
            "Decompile one function",
            remote_operation("decompile"),
            params=[
                click.Argument(["identifier"], metavar="FUNCTION", help="Function name or address"),
                click.Option(
                    ["--no-cache", "--f5"],
                    is_flag=True,
                    help="Force a fresh Hex-Rays decompilation instead of reusing cached pseudocode",
                ),
            ],
        )
    )
    root.add_command(
        Command(
            "decompilemany",
            "Decompile functions selected by name filter or target file",
            Action(_decompilemany_request, run_decompilemany),
            allow_preview=False,
            require_one=(("out_file", "out_dir"),),
            epilog="""examples:
  # Decompile every function whose name contains Handler_
  idac decompilemany Handler_ --out-dir decomp -c sample.i64

  # Decompile an explicit set of functions
  printf '%s\\n' main sub_401000 0x401234 > funcs.txt
  idac decompilemany --functions-file funcs.txt --out-dir decomp -c sample.i64

  # Write explicit functions into one combined output file
  idac decompilemany --functions-file funcs.txt --out-file decompile.c -c sample.i64
""",
            params=[
                click.Argument(
                    ["patterns"],
                    metavar="[FUNCTION_FILTER]...",
                    nargs=-1,
                    required=False,
                    help=(
                        "Select functions by name substring; with --regex, treat as a regex. This is not a "
                        "list of function names; use --file for multiple exact functions."
                    ),
                ),
                click.Option(
                    ["--file", "--functions-file", "file"],
                    type=Path,
                    help=(
                        "Read exact function identifiers from this file, one per line. Identifiers may be "
                        "function names or addresses; blank lines and # comments are ignored. Use this for "
                        "multiple explicit functions."
                    ),
                ),
                OutputOption(
                    ["--out-file"],
                    help="Write all selected pseudocode into one combined text file",
                ),
                OutputOption(
                    ["--out-dir"],
                    help="Write one .c file per selected function plus manifest.json",
                ),
                *pattern_options("FUNCTION_FILTER"),
                click.Option(
                    ["--no-cache", "--f5"],
                    is_flag=True,
                    help="Force a fresh Hex-Rays decompilation instead of reusing cached pseudocode",
                ),
                click.Option(
                    ["--disasm"],
                    is_flag=True,
                    help="With --out-dir, also write one .asm disassembly artifact per selected function",
                ),
                click.Option(
                    ["--ctree"],
                    is_flag=True,
                    help="With --out-dir, also write one .ctree Hex-Rays ctree artifact per selected function",
                ),
            ],
        )
    )
    root.add_command(
        Command(
            "disasm",
            "Disassemble a function or address range",
            Action(disasm_request, _run_disasm),
            params=[
                click.Argument(["function"], required=False, help="Function name or address"),
                click.Option(["--start"], help="Range start address or symbol"),
                click.Option(["--end"], help="Range end address or symbol"),
            ],
        )
    )
    root.add_command(
        Command(
            "ctree",
            "Inspect Hex-Rays ctree or microcode",
            remote_operation("ctree", _ctree_params),
            params=[
                click.Argument(["function"], help="Function name or address"),
                click.Option(
                    ["--level"],
                    type=click.Choice(("ctree", "micro")),
                    default="ctree",
                    help="Inspect ctree or microcode",
                ),
                click.Option(
                    ["--maturity"],
                    type=click.Choice(
                        ("generated", "preoptimized", "locopt", "calls", "glbopt1", "glbopt2", "glbopt3", "lvars")
                    ),
                    help="Requested microcode maturity when --level micro is used",
                ),
            ],
        )
    )
    root.add_command(
        Command(
            "xrefs",
            "Show incoming cross-references",
            remote_operation("xrefs"),
            params=[click.Argument(["identifier"], help="Function name, symbol, or address")],
        )
    )
    root.add_command(
        Command(
            "strings",
            "List strings",
            remote_operation("string_list"),
            params=[click.Option(["--segment"], help="Filter by segment")],
        )
    )
    root.add_command(
        Command(
            "imports",
            "List imports",
            remote_operation("imports"),
            params=[
                click.Option(
                    ["--demangle"],
                    is_flag=True,
                    help="Render imports with demangled display names when available",
                ),
            ],
        )
    )
