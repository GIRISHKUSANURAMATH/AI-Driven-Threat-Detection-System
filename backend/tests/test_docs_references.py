"""Every document the project points to exists.

Source files, scripts and documents refer to ``docs/<NAME>.md`` files and link to each
other. A reference to a missing file sends the reader nowhere (the training help text
once named a dataset document under docs/ that never existed).
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "scripts" / "release_manifest.sha256"
SOURCES = (".py", ".ps1", ".ts", ".tsx", ".md")


def _files(suffixes: tuple[str, ...]) -> list[Path]:
    """The release's own files (scripts/release_manifest.sha256), not whatever else the
    project folder holds (dependencies, logs, backups, personal notes)."""
    out = []
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        rel = line.split("  ", 1)[1].replace("\\", "/")
        path = ROOT / rel
        if path.suffix in suffixes and path.is_file():
            out.append(path)
    assert out, "the manifest lists no files"
    return out


def test_referenced_docs_exist() -> None:
    missing = set()
    for path in _files(SOURCES):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(r"docs[\\/]([A-Za-z0-9_]+\.md)", text):
            if not (ROOT / "docs" / match.group(1)).is_file():
                missing.add(f"{path.relative_to(ROOT)} -> docs/{match.group(1)}")
    assert not missing, sorted(missing)


def test_relative_markdown_links_resolve() -> None:
    broken = set()
    for path in _files((".md",)):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(r"\]\(([^)\s]+)\)", text):
            target = match.group(1).split("#", 1)[0]
            if not target or re.match(r"[a-z]+:", target):
                continue
            if not (path.parent / target).exists():
                broken.add(f"{path.relative_to(ROOT)} -> {match.group(1)}")
    assert not broken, sorted(broken)
