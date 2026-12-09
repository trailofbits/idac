"""Contracts used by the release workflows before pushing a tag or branch."""

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def test_catalog_resolves_versioned_plugin_with_shipped_skill():
    root = SCRIPTS.parents[1]
    catalog = json.loads((root / ".agents/plugins/marketplace.json").read_text())
    (entry,) = [plugin for plugin in catalog["plugins"] if plugin["name"] == "idac"]
    plugin = root / entry["source"]["path"]
    manifest = json.loads((plugin / "plugin.json").read_text())
    package = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    assert manifest["name"] == entry["name"]
    assert manifest["version"] == package["version"]
    assert (plugin / "skills" / manifest["name"] / "SKILL.md").is_file()


@pytest.mark.parametrize(
    ("proposed", "tags", "allowed"),
    [
        ("1.0", "", True),
        ("1.10.0", "v-invalid\nv1.9.9", True),
        ("2.0", "v1.9\nv2.1\nv1.0", False),
        ("2.0", "v2.0.0", False),
        ("2.0", "v2.0rc1", True),
        ("2.0", "v2.0.post1", False),
        ("2.0.dev2", "v2.0.dev1", True),
        ("2.0+local", "", False),
    ],
)
def test_release_requires_strictly_newer_version(proposed, tags, allowed):
    result = subprocess.run(
        [sys.executable, SCRIPTS / "check_release_version.py"],
        env={**os.environ, "RELEASE_VERSION": proposed, "RELEASE_TAGS": tags},
        capture_output=True,
    )
    assert (result.returncode == 0) is allowed, result.stderr


def test_release_sync_preserves_plugin_metadata(tmp_path):
    original = {"name": "idac", "version": "1.0", "metadata": {"tags": ["analysis"]}}
    manifest = tmp_path / "plugins/idac/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps(original))
    version = "2.1.42"

    subprocess.run([sys.executable, SCRIPTS / "sync_agent_plugin_version.py", version], cwd=tmp_path, check=True)
    assert json.loads(manifest.read_text()) == {**original, "version": version}


@pytest.mark.parametrize("draft", [b"", b"## Unreleased\n\nDraft bullet.\n\n"])
def test_release_body_keeps_published_history_byte_for_byte(tmp_path, draft):
    published = b"## 1.0\n\nHistorical  text.\n"
    path = tmp_path / "CHANGELOG.md"
    path.write_bytes(b"# Changelog\n\n" + draft + published)
    notes = tmp_path / "notes"
    notes.write_bytes(b"Release summary.\n\n- User-visible feature.\n")
    command = [sys.executable, "-I", SCRIPTS / "insert_release_notes.py", "1.1", notes]
    subprocess.run(command, cwd=tmp_path, check=True)
    expected = b"# Changelog\n\n## 1.1\n\n" + notes.read_bytes() + b"\n" + published
    assert path.read_bytes() == expected
    assert subprocess.run(command, cwd=tmp_path).returncode != 0
    assert path.read_bytes() == expected


@pytest.mark.skipif(os.name == "nt", reason="requires symbolic links without elevated permissions")
def test_release_body_rejects_a_symlink(tmp_path):
    changelog = tmp_path / "CHANGELOG.md"
    original = b"# Changelog\n\n## 1.0\n\nHistorical text.\n"
    changelog.write_bytes(original)
    text = tmp_path / "notes.txt"
    text.write_text("Release summary.\n", encoding="utf-8")
    notes = tmp_path / "release-body.tmp"
    notes.symlink_to(text)

    result = subprocess.run(
        [sys.executable, "-I", SCRIPTS / "insert_release_notes.py", "1.1", notes],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
    )

    assert result.returncode == 1
    assert "expected a regular release body file" in result.stderr
    assert changelog.read_bytes() == original
