# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib


def workspace_root() -> Path:
    return Path(__file__).resolve().parent.parent


def collect_deny_lints(manifest_path: Path) -> list[str]:
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    lints = manifest.get("workspace", {}).get("lints", {}).get("clippy", {})
    names: list[str] = []
    for name, value in lints.items():
        if value == "deny" or (isinstance(value, dict) and value.get("level") == "deny"):
            names.append(name)
    return names


def build_commands(manifest_path: Path) -> list[list[str]]:
    first = [
        "cargo",
        "clippy",
        "--workspace",
        "--lib",
        "--bins",
        "--features",
        "auth,default,websocket,bgs,core,full,pds,sync,host-adapter",
        "--locked",
        "--keep-going",
    ]
    second = [
        "cargo",
        "clippy",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--",
        "-D",
        "warnings",
    ]
    for name in collect_deny_lints(manifest_path):
        second.extend(["-A", f"clippy::{name}"])
    return [first, second]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print", action="store_true", dest="print_only")
    args = parser.parse_args(argv)

    root = workspace_root()
    commands = build_commands(root / "Cargo.toml")

    if args.print_only:
        for command in commands:
            print(shlex.join(command))
        return 0

    for command in commands:
        result = subprocess.run(command, cwd=root, check=False)
        if result.returncode != 0:
            return result.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
