from __future__ import annotations

import click

from ..command import Command, add_group, command_options, pattern_options
from ..commands.common import remote_operation
from ..errors import CliUserError


@command_options
def _bytes_params(pattern: str, segment: str, limit: int, start: str | None, end: str | None) -> dict[str, object]:
    params: dict[str, object] = {"pattern": pattern, "segment": segment, "limit": limit}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return params


@command_options
def _strings_params(
    pattern: str | None, regex: bool, ignore_case: bool, segment: str, scan: bool, start: str | None, end: str | None
) -> dict[str, object]:
    if not scan and (start is not None or end is not None):
        raise CliUserError("`--start` and `--end` are only valid with `search strings --scan`")
    params: dict[str, object] = {"pattern": pattern, "regex": regex, "ignore_case": ignore_case, "segment": segment}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    if scan:
        params["scan"] = True
    return params


def register(root: click.Group) -> None:
    search_group = add_group(root, "search", "Search operations")
    search_group.add_command(
        Command(
            "bytes",
            "Search for a byte pattern",
            remote_operation("search_bytes", _bytes_params),
            timeout_required_for="`idac search bytes`",
            epilog="""examples:
  # Search defined bytes with IDA byte-pattern syntax, not regex/text matching
  idac search bytes '48 8B ?? ??' --segment __TEXT --timeout 30 -c sample.i64

  # Restrict the search to an address range inside the segment
  idac search bytes 'DE AD BE EF' --segment __TEXT --start 0x401000 --end 0x402000 --timeout 30
""",
            params=[
                click.Argument(
                    ["pattern"],
                    metavar="BYTE_PATTERN",
                    help="IDA byte pattern to search for, for example '48 8B ??' or 'DE AD BE EF'; this is not a regex",
                ),
                click.Option(
                    ["--segment"],
                    required=True,
                    help=(
                        "Segment scope: full visible segment name, segment prefix before `:`, or exact suffix after `:`"
                    ),
                ),
                click.Option(["--start"], help="Start address for range operations"),
                click.Option(["--end"], help="End address for range operations"),
                click.Option(
                    ["--limit"], type=click.IntRange(min=1), default=100, help="Maximum number of results to return"
                ),
            ],
        )
    )
    search_group.add_command(
        Command(
            "strings",
            "List defined strings",
            remote_operation("strings", _strings_params),
            timeout_required_for="`idac search strings`",
            epilog="""examples:
  # Filter already-defined strings by text
  idac search strings error --segment __cstring --timeout 30 -c sample.i64

  # Regex-filter defined strings
  idac search strings 'error|warning' --regex --segment __cstring --timeout 30

  # Scan a bounded range for string-like data instead of listing defined strings
  idac search strings --scan --segment __TEXT --start 0x401000 --end 0x402000 --timeout 30
""",
            params=[
                click.Option(
                    ["--segment"],
                    required=True,
                    help=(
                        "Segment scope: full visible segment name, segment prefix before `:`, or exact suffix after `:`"
                    ),
                ),
                click.Argument(
                    ["pattern"],
                    metavar="[TEXT_FILTER]",
                    required=False,
                    help=(
                        "Optional string-text substring filter; with --regex, treat as a regex. Omit it with "
                        "--scan to scan a bounded range for string-like data."
                    ),
                ),
                click.Option(
                    ["--scan"],
                    is_flag=True,
                    help="Search a bounded address range for string-like data instead of listing defined strings",
                ),
                click.Option(["--start"], help="Start address for range operations"),
                click.Option(["--end"], help="End address for range operations"),
                *pattern_options("TEXT_FILTER"),
            ],
        )
    )
