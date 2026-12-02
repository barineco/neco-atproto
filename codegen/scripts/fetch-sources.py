#!/usr/bin/env python3
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ROOT / "codegen" / "inputs"


@dataclass(frozen=True)
class SourceEntry:
    group: str
    identity: str
    url: str
    target: Path
    expected_bytes: int
    expected_sha256: str
    expected_git_blob_sha1: str | None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_sha1_hex(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def github_raw_url(repository: str, revision: str, path: str) -> str:
    encoded_path = urllib.parse.quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{repository}/{revision}/{encoded_path}"


def safe_target(base: Path, relative: str) -> Path:
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts or "\\" in relative:
        raise ValueError(f"unsafe relative cache path: {relative}")
    resolved_base = base.resolve()
    candidate = (resolved_base / rel).resolve()
    if not candidate.is_relative_to(resolved_base):
        raise ValueError(f"cache path escapes base directory: {relative}")
    return candidate


def load_lexicon_entries() -> list[SourceEntry]:
    base = INPUTS / "lexicon"
    manifest = json.loads((base / "source-manifest.json").read_text())
    entries: list[SourceEntry] = []
    for row in manifest["files"]:
        url = row.get("url") or row.get("source_url") or github_raw_url(
            row["repository"], row["revision"], row["path"]
        )
        entries.append(
            SourceEntry(
                group="lexicon",
                identity=row["identity"],
                url=url,
                target=safe_target(base, row["cache"]),
                expected_bytes=int(row["bytes"]),
                expected_sha256=row["sha256"],
                expected_git_blob_sha1=row.get("git_blob_sha1"),
            )
        )
    return entries


def load_protocol_entries(car_fixture_only: bool = False) -> list[SourceEntry]:
    base = INPUTS / "protocol"
    manifest = json.loads((base / "source-manifest.json").read_text())
    car_ids = {"carv1-fixture-binary", "carv1-fixture-layout"}
    entries: list[SourceEntry] = []
    for row in manifest["files"]:
        if car_fixture_only and row["id"] not in car_ids:
            continue
        url = row.get("source_url") or row.get("url") or github_raw_url(
            row["repository"], row["revision"], row["path"]
        )
        entries.append(
            SourceEntry(
                group="car-fixture" if car_fixture_only else "protocol",
                identity=row["id"],
                url=url,
                target=safe_target(base, row["cache"]),
                expected_bytes=int(row["bytes"]),
                expected_sha256=row["sha256"],
                expected_git_blob_sha1=row.get("git_blob_sha1"),
            )
        )
    return entries


def load_permission_entries() -> list[SourceEntry]:
    base = INPUTS / "permission"
    manifest = json.loads((base / "source-manifest.json").read_text())
    entries: list[SourceEntry] = []
    for row in manifest["files"]:
        if "cache" not in row:
            continue
        url = row.get("source_url") or row.get("url") or github_raw_url(
            row["repository"], row["revision"], row["path"]
        )
        entries.append(
            SourceEntry(
                group="permission",
                identity=row["id"],
                url=url,
                target=safe_target(base, row["cache"]),
                expected_bytes=int(row["bytes"]),
                expected_sha256=row["sha256"],
                expected_git_blob_sha1=row.get("git_blob_sha1"),
            )
        )
    return entries


def load_pds_entries() -> list[SourceEntry]:
    manifest = json.loads(
        (INPUTS / "permission" / "corpus-359-manifest.json").read_text()
    )
    base = INPUTS / "pds-lexicon-cache" / "json"
    entries: list[SourceEntry] = []
    for row in manifest["files"]:
        rel_path = row["path"]
        local = rel_path.removeprefix("lexicons/")
        entries.append(
            SourceEntry(
                group="pds",
                identity=row["id"],
                url=github_raw_url(row["repository"], row["revision"], rel_path),
                target=safe_target(base, local),
                expected_bytes=int(row["bytes"]),
                expected_sha256=row["sha256"],
                expected_git_blob_sha1=row.get("git_blob_sha1"),
            )
        )
    return entries


def collect_entries(group: str) -> list[SourceEntry]:
    if group == "car-fixture":
        return load_protocol_entries(car_fixture_only=True)
    if group == "lexicon":
        return load_lexicon_entries()
    if group == "protocol":
        return load_protocol_entries(car_fixture_only=False)
    if group == "permission":
        return load_permission_entries()
    if group == "pds":
        return load_pds_entries()
    if group == "codegen":
        return (
            load_lexicon_entries()
            + load_protocol_entries(car_fixture_only=False)
            + load_permission_entries()
        )
    if group == "all":
        return (
            load_lexicon_entries()
            + load_protocol_entries(car_fixture_only=False)
            + load_permission_entries()
            + load_pds_entries()
        )
    raise ValueError(f"unknown group: {group}")


def verify_bytes(entry: SourceEntry, data: bytes) -> str | None:
    if len(data) != entry.expected_bytes:
        return f"byte length mismatch: expected {entry.expected_bytes}, got {len(data)}"
    digest = sha256_hex(data)
    if digest != entry.expected_sha256:
        return f"sha256 mismatch: expected {entry.expected_sha256}, got {digest}"
    if entry.expected_git_blob_sha1 is not None:
        blob = git_blob_sha1_hex(data)
        if blob != entry.expected_git_blob_sha1:
            return f"git blob sha1 mismatch: expected {entry.expected_git_blob_sha1}, got {blob}"
    return None


def download_bytes(url: str, timeout: float = 30.0, retries: int = 3) -> bytes:
    last_error: Exception | None = None
    for attempt in range(retries):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "neco-atproto-fetch-sources/1"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"failed to fetch {url}: {last_error}")


def process_entry(entry: SourceEntry, check_only: bool, force: bool) -> str:
    if not force and entry.target.is_file():
        existing = entry.target.read_bytes()
        mismatch = verify_bytes(entry, existing)
        if mismatch is None:
            return "cached"
        if check_only:
            raise RuntimeError(f"{entry.identity}: {mismatch}")
    elif check_only:
        raise RuntimeError(f"{entry.identity}: missing ({entry.target})")

    data = download_bytes(entry.url)
    mismatch = verify_bytes(entry, data)
    if mismatch is not None:
        raise RuntimeError(f"{entry.identity} ({entry.url}): {mismatch}")

    entry.target.parent.mkdir(parents=True, exist_ok=True)
    tmp = entry.target.with_name(f".{entry.target.name}.{os.getpid()}.tmp")
    tmp.write_bytes(data)
    tmp.replace(entry.target)
    return "downloaded"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch and verify pinned upstream inputs for neco-atproto."
    )
    parser.add_argument(
        "--group",
        choices=("all", "codegen", "lexicon", "protocol", "permission", "pds", "car-fixture"),
        default="codegen",
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args(argv)

    entries = collect_entries(args.group)
    cached = 0
    downloaded = 0
    errors: list[str] = []

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {
            pool.submit(process_entry, entry, args.check, args.force): entry
            for entry in entries
        }
        for future in as_completed(futures):
            try:
                status = future.result()
                if status == "cached":
                    cached += 1
                else:
                    downloaded += 1
            except Exception as exc:
                errors.append(str(exc))

    if errors:
        for error in sorted(errors):
            print(f"error: {error}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "ok",
                "group": args.group,
                "total": len(entries),
                "cached": cached,
                "downloaded": downloaded,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
