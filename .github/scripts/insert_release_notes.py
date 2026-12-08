"""Insert the editor's release body, preserving published changelog sections byte for byte."""

import os
import re
import stat
import sys
from pathlib import Path

changelog = Path("CHANGELOG.md")
version = sys.argv[1].encode("ascii")
body_path = Path(sys.argv[2])
body_open_flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    if not stat.S_ISREG(body_path.lstat().st_mode):
        sys.exit("expected a regular release body file")
    with open(body_path, "rb", opener=lambda name, flags: os.open(name, flags | body_open_flags)) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            sys.exit("expected a regular release body file")
        body = source.read().strip()
except OSError as exc:
    sys.exit(f"cannot read release body: {exc}")
if not body or re.search(rb"^#{1,2}(?:\s|$)", body, re.MULTILINE):
    sys.exit("expected a release body without a top-level heading")

previous = changelog.read_bytes()
title = re.match(rb"\A# Changelog\r?\n", previous)
if not title:
    sys.exit("missing changelog title")
sections = previous[title.end() :].lstrip(b"\r\n")
if re.search(rb"^## " + re.escape(version) + rb"\r?$", sections, re.MULTILINE):
    sys.exit("release section already exists")
draft = re.match(rb"## Unreleased\r?(?:\n|$)", sections)
if draft:
    published = re.compile(rb"^## ", re.MULTILINE).search(sections, draft.end())
    sections = sections[published.start() :] if published else b""
entry = b"## " + version + b"\n\n" + body + b"\n"
changelog.write_bytes(title[0] + b"\n" + entry + (b"\n" + sections if sections else b""))
