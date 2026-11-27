"""Read a ``pip install --dry-run --report`` file and refuse any change to installed packages.

Usage: python check_install_plan.py REPORT.json

Exit 0: the plan only ADDS packages (or re-installs the exact installed version).
Exit 1: the plan would upgrade or downgrade at least one installed package; nothing
        is installed and the differences are printed.
Uses the standard library only. Reads the report; writes nothing.
"""

from __future__ import annotations

import json
import sys
from importlib import metadata


def _key(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_install_plan.py REPORT.json")
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        report = json.load(handle)
    installed = {_key(d.metadata["Name"]): d.version for d in metadata.distributions()}
    added, unchanged, changed = [], [], []
    for item in report.get("install", []):
        name, version = item["metadata"]["name"], item["metadata"]["version"]
        current = installed.get(_key(name))
        if current is None:
            added.append(f"{name}=={version}")
        elif current == version:
            unchanged.append(f"{name}=={version}")
        else:
            changed.append(f"{name}: installed {current} -> planned {version}")
    print(f"Packages to add ({len(added)}):")
    for line in sorted(added, key=str.lower):
        print(f"  + {line}")
    if unchanged:
        print(f"Already installed at the same version ({len(unchanged)}): {', '.join(unchanged)}")
    if changed:
        print(f"REFUSED: the plan would change {len(changed)} installed package(s):")
        for line in changed:
            print(f"  ! {line}")
        return 1
    print("OK: no installed package would change version.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
