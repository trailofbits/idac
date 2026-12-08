"""Click command declarations and the parsed invocation shared by CLI, preview, and batch."""

from __future__ import annotations

import math
import os
import stat
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Generic, TypeVar, get_args

import click

from ..operations import MUTATING_OPERATIONS, RemoteOperation
from ..output import OutputFormat
from .errors import CliUserError
from .path_resolution import database_paths, reject_output_aliases
from .result import CommandResult

if TYPE_CHECKING:
    from ..nexus import NexusSession


class OutputOption(click.Option):
    """An artifact destination. All other filesystem arguments are protected inputs."""

    def __init__(self, flags: Sequence[str], *, help: str):
        super().__init__(flags, type=Path, help=help)


class DatabasePath(click.ParamType):
    """A database or binary whose packed file and components belong to the same input."""

    name = "path"

    def convert(self, value: str | Path, param: click.Parameter | None, ctx: click.Context | None) -> Path:
        value = str(value)
        if isinstance(param, click.Option):
            value = value.strip()
        if not value:
            self.fail("expected a database or binary path", param, ctx)
        try:
            return Path(value).expanduser()
        except RuntimeError as exc:
            self.fail(str(exc), param, ctx)


@dataclass(frozen=True)
class Selection:
    context: Path | None = None
    instance: str | None = None
    timeout: float | None = None


def read_input_text(path: Path, *, require_regular: bool = False) -> str:
    try:
        if not require_regular:
            return path.read_text(encoding="utf-8")
        # A POSIX FIFO can block on open, before fstat can identify it.
        open_flags = os.O_NONBLOCK if os.name == "posix" else 0
        with open(path, encoding="utf-8", opener=lambda name, flags: os.open(name, flags | open_flags)) as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise CliUserError(f"expected a regular input file: {path}")
            return source.read()
    except UnicodeDecodeError as exc:
        raise CliUserError(f"{path}: invalid UTF-8 at byte {exc.start}") from exc
    except OSError as exc:
        raise CliUserError(str(exc)) from exc


@dataclass
class Invocation:
    command: Command
    command_path: str
    params: dict[str, Any]
    selection: Selection
    out: Path | None
    format: OutputFormat
    session: NexusSession | None = None
    in_preview: bool = False
    in_batch: bool = False
    read_text: Callable[[Path], str] = read_input_text
    wrapper_has_output: bool = False
    wrapped: Invocation | None = None
    protected_context_paths: tuple[Path, ...] = ()
    protected_batch_paths: tuple[tuple[str, Path | None], ...] = ()
    interrupted_batch: CommandResult | None = None
    batch_journal_pending: bool = False

    def inputs(self, *, include_database_files: bool = False) -> Iterator[tuple[str, Path]]:
        if include_database_files and self.selection.context is not None:
            for path in database_paths(self.selection.context):
                yield "--context", path
        for param in self.command.params:
            value = self.params.get(param.name)
            if isinstance(param, OutputOption) or not isinstance(value, Path):
                continue
            label = param.opts[0] if isinstance(param, click.Option) else param.human_readable_name
            if include_database_files and isinstance(param.type, DatabasePath):
                for path in database_paths(value):
                    yield label, path
            else:
                yield label, value

    @property
    def protected_inputs(self) -> list[tuple[str, Path | None]]:
        return [
            *(("selected input or database", path) for path in self.protected_context_paths),
            *self.protected_batch_paths,
            *((f"{name} input", path) for name, path in self.inputs()),
        ]

    @property
    def outputs(self) -> dict[str, Path]:
        paths = {"out": self.out} if self.out is not None else {}
        paths.update(
            (param.name, path)
            for param in self.command.params
            if param.name and isinstance(param, OutputOption) and isinstance(path := self.params.get(param.name), Path)
        )
        return paths

    def check_file_outputs(self, protected: Sequence[tuple[str, Path | None]], *, prefix: str = "") -> None:
        for name, path in self.outputs.items():
            # Bulk output directories are checked against each planned artifact filename.
            if name != "out_dir":
                reject_output_aliases(path, protected, option_label=f"{prefix}--{name.replace('_', '-')}")


RequestT = TypeVar("RequestT")


def command_options(builder: Callable[..., RequestT]) -> Callable[[Invocation], RequestT]:
    """Call a typed request builder with the command-specific values converted by Click."""
    return lambda invocation: builder(**invocation.params)


def pattern_options(label: str) -> list[click.Option]:
    return [
        click.Option(["--regex"], is_flag=True, help=f"Interpret {label} as a regular expression"),
        click.Option(["-i", "--ignore-case"], is_flag=True, help=f"Match {label} without case sensitivity"),
    ]


@dataclass(frozen=True)
class Action(Generic[RequestT]):
    """Lint and execution use the same command-specific request builder."""

    prepare: Callable[[Invocation], RequestT]
    execute: Callable[[Invocation, RequestT], CommandResult]
    operation: RemoteOperation | None = None

    def bind(self, args: Invocation) -> Callable[[], CommandResult]:
        return partial(self.execute, args, self.prepare(args))


def positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise click.BadParameter("must be a number") from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise click.BadParameter("must be a positive finite number")
    return timeout


def target_options(*, timeout_help: str) -> list[click.Parameter]:
    return [
        click.Option(
            ["-c", "--context"],
            type=DatabasePath(),
            metavar="PATH",
            help="Open or attach to an .i64 database or input binary through ida-nexus",
        ),
        click.Option(
            ["--instance"],
            metavar="RECORD_ID",
            help="Attach to one exact READY ida-nexus discovery record. Use either --instance or --context.",
        ),
        click.Option(["--timeout"], type=positive_timeout, metavar="SECONDS", help=timeout_help),
    ]


def _full_help(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    queue = deque([ctx])
    while queue:
        current = queue.popleft()
        click.echo(f"# {current.command_path}\n\n{current.get_help()}")
        if isinstance(current.command, click.Group):
            for name in current.command.list_commands(current):
                child = current.command.get_command(current, name)
                if child is not None:
                    queue.append(click.Context(child, info_name=name, parent=current))
        if queue:
            click.echo()
    ctx.exit()


def full_help_option() -> click.Option:
    return click.Option(
        ["--full-help"],
        is_flag=True,
        is_eager=True,
        expose_value=False,
        callback=_full_help,
        help="Print full help for this command tree and exit",
    )


def add_group(parent: click.Group, name: str, help_text: str) -> click.Group:
    group = click.Group(name, help=help_text, params=[full_help_option()])
    parent.add_command(group)
    return group


class Command(click.Command):
    """Parse a leaf into a plan. The executor owns sessions and dispatches the plan."""

    def __init__(
        self,
        name: str,
        help_text: str,
        handler: Callable[[Invocation], CommandResult] | Action[Any],
        *,
        params: list[click.Parameter] | None = None,
        nexus: bool = True,
        allow_batch: bool = True,
        allow_preview: bool = True,
        mutating: bool = False,
        timeout_required_for: str | None = None,
        output_format: OutputFormat | None = "text",
        exclusive: tuple[tuple[str, ...], ...] = (),
        require_one: tuple[tuple[str, ...], ...] = (),
        epilog: str | None = None,
        forward_tokens: bool = False,
    ) -> None:
        options: list[click.Parameter] = [full_help_option()]
        if nexus:
            options.extend(
                target_options(
                    timeout_help="Nexus operation timeout in seconds; required for this command"
                    if timeout_required_for
                    else "Nexus startup, analysis, and operation timeout in seconds"
                )
            )
        if output_format is not None:
            options.extend(
                [
                    click.Option(
                        ["--format"],
                        type=click.Choice(get_args(OutputFormat)),
                        default=output_format,
                        help="Output format to render on stdout or write to --out",
                    ),
                    click.Option(["-j", "--json", "format"], flag_value="json", help="Shortcut for --format json"),
                    OutputOption(
                        ["-o", "--out"],
                        help="Write command output to a file and keep stdout empty",
                    ),
                ]
            )
        options.extend(params or ())
        super().__init__(
            name,
            help=help_text,
            params=options,
            # Click preserves line breaks in paragraphs prefixed with a backspace.
            epilog="\b\n" + epilog.strip().replace("\n\n", "\n\n\b\n") if epilog else None,
            context_settings={"allow_interspersed_args": False} if forward_tokens else None,
        )
        self.handler = handler
        self.operation = handler.operation if isinstance(handler, Action) else None
        self.nexus = nexus
        self.allow_batch = allow_batch
        self.allow_preview = allow_preview
        self.mutating = mutating or self.operation in MUTATING_OPERATIONS
        self.timeout_required_for = timeout_required_for
        if nexus:
            exclusive = (("context", "instance"), *exclusive)
        flags = {p.name: p.opts[-1] for p in options if isinstance(p, click.Option)}
        self.option_groups = [
            (required, {name: flags[name] for name in group})
            for required, groups in ((False, exclusive), (True, require_one))
            for group in groups
        ]

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        super().format_options(ctx, formatter)
        groups = [
            ("Exactly one required" if required else "Mutually exclusive", ", ".join(options.values()))
            for required, options in self.option_groups
            if set(options) != {"context", "instance"}
        ]
        if groups:
            with formatter.section("Option groups"):
                formatter.write_dl(groups)

    def invoke(self, ctx: click.Context) -> Invocation:
        for required, options in self.option_groups:
            count = sum(ctx.get_parameter_source(name) == click.core.ParameterSource.COMMANDLINE for name in options)
            if count > 1:
                raise click.UsageError(f"Options are mutually exclusive: {', '.join(options.values())}", ctx)
            if required and count == 0:
                raise click.UsageError(f"One of these options is required: {', '.join(options.values())}", ctx)
        params = ctx.params.copy()
        root = ctx.find_root()
        selected = {
            key: value for key in ("context", "instance", "timeout") if (value := params.pop(key, None)) is not None
        }
        selection_params = {**root.params, **selected}
        if ctx.obj is not None:
            params = {key: ctx.obj / value if isinstance(value, Path) else value for key, value in params.items()}
            if (locator := selection_params.get("context")) is not None:
                selection_params["context"] = ctx.obj / locator
        return Invocation(
            self,
            ctx.command_path,
            params,
            Selection(**selection_params),
            params.pop("out", None),
            params.pop("format", "text"),
        )


def parse_command(root: click.Group, argv: Sequence[str], *, base_dir: Path | None = None) -> Invocation:
    if any("\0" in token for token in argv):
        raise click.UsageError("command arguments cannot contain NUL bytes")

    def parse_leaf(tokens: Sequence[str]) -> Invocation:
        with root.make_context(root.name, list(tokens), obj=base_dir) as ctx:
            if ctx.params.get("context") is not None and ctx.params.get("instance") is not None:
                raise click.UsageError("--context and --instance are mutually exclusive", ctx)
            return root.invoke(ctx)

    selected = parse_leaf(argv)
    if selected.command.name == "preview":
        tokens = selected.params["command_tokens"]
        if not tokens:
            raise CliUserError("preview requires a command to wrap")
        selected.wrapped = parse_leaf(tokens)
        if selected.wrapped.command.name == "preview":
            raise CliUserError("preview cannot wrap another preview")
    return selected


def read_decl_text(args: Invocation) -> str:
    decl = read_decl_text_if_present(args)
    if decl is None:
        raise CliUserError("missing declaration input")
    return decl


def read_decl_text_if_present(args: Invocation) -> str | None:
    decl = args.params.get("decl")
    if decl not in (None, ""):
        return str(decl)
    decl_file = args.params.get("decl_file")
    if decl_file is not None:
        return args.read_text(decl_file)
    return None


def read_decl_or_type_text(args: Invocation) -> str:
    decl = read_decl_text_if_present(args)
    if decl is not None:
        return decl
    if type_text := args.params.get("type_text"):
        normalized = str(type_text).strip().rstrip(";").rstrip()
        if normalized:
            return f"{normalized} __idac_local;"
    raise CliUserError("missing declaration or type input")
