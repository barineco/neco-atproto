# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

STD_CRATES = frozenset({"alloc", "core", "std"})
OWN_PREFIXES = ("neco_", "necoherence")
COUNTED_KINDS = ("function", "struct", "enum", "union", "trait", "type_alias")


def workspace_root() -> Path:
    return Path(__file__).resolve().parent.parent


def cargo_target_directory(root: Path) -> Path:
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"cargo metadata failed: {result.stderr.strip()}")
    metadata = json.loads(result.stdout)
    return Path(metadata["target_directory"])


def generate_rustdoc_json(root: Path, crate: str, features: str | None) -> Path:
    cmd = [
        "cargo",
        "+nightly-2026-10-06",
        "rustdoc",
        "-p",
        crate,
        "--lib",
    ]
    if features:
        cmd.extend(["--features", features])
    cmd.extend(["--", "-Z", "unstable-options", "--output-format", "json"])
    result = subprocess.run(cmd, cwd=root, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"cargo rustdoc failed with exit code {result.returncode}")
    target_dir = cargo_target_directory(root)
    json_path = target_dir / "doc" / f"{crate.replace('-', '_')}.json"
    if not json_path.is_file():
        raise FileNotFoundError(f"rustdoc JSON not found at {json_path}")
    return json_path


def is_public(item: dict) -> bool:
    return item.get("visibility") == "public"


def collect_resolved_path_ids(node: object, out: list[int]) -> None:
    if isinstance(node, dict):
        resolved = node.get("resolved_path")
        if isinstance(resolved, dict) and "id" in resolved:
            out.append(resolved["id"])
        for value in node.values():
            collect_resolved_path_ids(value, out)
    elif isinstance(node, list):
        for value in node:
            collect_resolved_path_ids(value, out)


def classify_crate_id(
    crate_id: int,
    external_crates: dict[str, dict],
) -> tuple[str, str | None]:
    if crate_id == 0:
        return ("self", None)
    entry = external_crates.get(str(crate_id))
    if entry is None:
        return ("unresolved", None)
    name = entry.get("name", "")
    if not name:
        return ("unresolved", None)
    if name in STD_CRATES:
        return ("std", name)
    if name.startswith(OWN_PREFIXES):
        return ("own", name)
    return ("third_party", name)


def resolve_ref_id(
    ref_id: int,
    index: dict[str, dict],
    paths: dict[str, dict],
    external_crates: dict[str, dict],
) -> tuple[str, str | None]:
    key = str(ref_id)
    if key in index:
        crate_id = index[key].get("crate_id")
    elif key in paths:
        crate_id = paths[key].get("crate_id")
    else:
        return ("unresolved", None)
    if crate_id is None:
        return ("unresolved", None)
    return classify_crate_id(crate_id, external_crates)


def analyze_surface(doc: dict) -> dict:
    index: dict[str, dict] = doc["index"]
    paths: dict[str, dict] = doc.get("paths", {})
    external_crates: dict[str, dict] = doc.get("external_crates", {})
    root_id = str(doc["root"])

    visited_modules: set[str] = set()
    public_items: dict[tuple[str, str], str] = {}
    items_for_ref_scan: set[str] = set()
    ref_ids: list[tuple[str, int]] = []
    unresolved_details: list[str] = []

    def record_type_refs(item_id: str, obj: object, label: str) -> None:
        ids: list[int] = []
        collect_resolved_path_ids(obj, ids)
        for rid in ids:
            ref_ids.append((f"{label} (item {item_id})", rid))

    def visit_impls(owner_id: str, impl_ids: list[int]) -> None:
        for impl_id in impl_ids:
            impl_key = str(impl_id)
            impl_item = index.get(impl_key)
            if impl_item is None:
                continue
            impl_data = impl_item.get("inner", {}).get("impl")
            if not isinstance(impl_data, dict):
                continue
            if impl_data.get("is_synthetic") or impl_data.get("blanket_impl") is not None:
                continue
            trait_ref = impl_data.get("trait")
            is_inherent = trait_ref is None
            if trait_ref is not None and isinstance(trait_ref, dict):
                tid = trait_ref.get("id")
                if tid is not None:
                    kind, _ = resolve_ref_id(tid, index, paths, external_crates)
                    if kind != "self":
                        continue
            if is_inherent and impl_key not in items_for_ref_scan:
                items_for_ref_scan.add(impl_key)
                record_type_refs(impl_key, impl_data, f"impl on {owner_id}")
            for member_id in impl_data.get("items", []):
                mkey = str(member_id)
                member = index.get(mkey)
                if member is None or not is_public(member):
                    continue
                inner = member.get("inner", {})
                if "function" in inner:
                    name = member.get("name")
                    if name:
                        public_items[(mkey, name)] = "method"
                    if mkey not in items_for_ref_scan:
                        items_for_ref_scan.add(mkey)
                        record_type_refs(mkey, inner, f"method {name}")

    def visit_item(item_key: str, export_name: str | None = None) -> None:
        item = index.get(item_key)
        if item is None or not is_public(item):
            return
        inner = item.get("inner", {})
        if "module" in inner:
            visit_module(item_key)
            return
        if "use" in inner:
            use_obj = inner["use"]
            target_id = use_obj.get("id")
            if target_id is None:
                unresolved_details.append(f"use {use_obj.get('source')} (item {item_key}) has no id")
                return
            tkey = str(target_id)
            if use_obj.get("is_glob"):
                if tkey in index and "module" in index[tkey].get("inner", {}):
                    visit_module(tkey)
                return
            if tkey in index:
                target = index[tkey]
                if "module" in target.get("inner", {}):
                    visit_module(tkey)
                else:
                    visit_item(tkey, export_name=use_obj.get("name") or target.get("name"))
            elif tkey in paths:
                pinfo = paths[tkey]
                pkind = pinfo.get("kind")
                if pkind in COUNTED_KINDS:
                    ename = use_obj.get("name")
                    if ename:
                        public_items[(f"ext:{tkey}", ename)] = pkind
                ref_ids.append((f"use {use_obj.get('source')} (item {item_key})", target_id))
            else:
                unresolved_details.append(f"use target id {target_id} missing (item {item_key})")
            return

        for kind in COUNTED_KINDS:
            if kind in inner:
                name = export_name or item.get("name")
                if name:
                    public_items[(item_key, name)] = kind
                if item_key not in items_for_ref_scan:
                    items_for_ref_scan.add(item_key)
                    record_type_refs(item_key, inner[kind], f"{kind} {name}")
                    if kind == "struct":
                        struct_kind = inner["struct"].get("kind", {})
                        fields = []
                        if isinstance(struct_kind, dict):
                            if "plain" in struct_kind:
                                fields = struct_kind["plain"].get("fields", [])
                            elif "tuple" in struct_kind:
                                fields = [f for f in struct_kind["tuple"] if f is not None]
                        for fid in fields:
                            fitem = index.get(str(fid))
                            if fitem is not None and is_public(fitem):
                                record_type_refs(str(fid), fitem.get("inner", {}), f"field {fitem.get('name')}")
                    elif kind == "enum":
                        for vid in inner["enum"].get("variants", []):
                            vitem = index.get(str(vid))
                            if vitem is not None:
                                record_type_refs(str(vid), vitem.get("inner", {}), f"variant {vitem.get('name')}")
                    elif kind == "trait":
                        for tid in inner["trait"].get("items", []):
                            titem = index.get(str(tid))
                            if titem is None:
                                continue
                            tinner = titem.get("inner", {})
                            tname = titem.get("name")
                            if "function" in tinner and tname:
                                public_items[(str(tid), tname)] = "method"
                            record_type_refs(str(tid), tinner, f"trait item {tname}")
                if kind in ("struct", "enum", "union"):
                    visit_impls(item_key, inner[kind].get("impls", []))
                return

    def visit_module(mod_key: str) -> None:
        if mod_key in visited_modules:
            return
        visited_modules.add(mod_key)
        mod_item = index.get(mod_key)
        if mod_item is None:
            return
        mod_data = mod_item.get("inner", {}).get("module")
        if not isinstance(mod_data, dict):
            return
        for child_id in mod_data.get("items", []):
            visit_item(str(child_id))

    visit_module(root_id)

    item_counts: Counter[str] = Counter()
    for (_, name) in public_items:
        item_counts[name] += 1

    third_party_refs: Counter[str] = Counter()
    own_refs: Counter[str] = Counter()
    for ctx, rid in ref_ids:
        category, crate_name = resolve_ref_id(rid, index, paths, external_crates)
        if category == "third_party" and crate_name is not None:
            third_party_refs[crate_name] += 1
        elif category == "own" and crate_name is not None:
            own_refs[crate_name] += 1
        elif category == "unresolved":
            unresolved_details.append(f"unresolved ref id {rid} in {ctx}")

    return {
        "item_counts": item_counts,
        "third_party_refs": third_party_refs,
        "own_refs": own_refs,
        "unresolved_details": unresolved_details,
        "total_items": len(public_items),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect public API surface and external type references from rustdoc JSON."
    )
    parser.add_argument("crate", help="Cargo package name to inspect")
    parser.add_argument("--features", default=None, help="Comma-separated feature list")
    parser.add_argument(
        "--check-third-party",
        action="store_true",
        help="Fail if any third-party crate type reference is found",
    )
    parser.add_argument(
        "--zero-name",
        action="append",
        default=[],
        help="Public item name required to have count 0 (repeatable)",
    )
    args = parser.parse_args(argv)

    root = workspace_root()
    json_path = generate_rustdoc_json(root, args.crate, args.features)
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    report = analyze_surface(doc)

    item_counts: Counter[str] = report["item_counts"]
    third_party_refs: Counter[str] = report["third_party_refs"]
    own_refs: Counter[str] = report["own_refs"]
    unresolved_details: list[str] = report["unresolved_details"]

    print(f"crate: {args.crate}")
    print(f"public_items_total: {report['total_items']}")
    print("public_items_by_name:")
    for name in sorted(item_counts):
        print(f"  {name}: {item_counts[name]}")

    print(f"third_party_refs_total: {sum(third_party_refs.values())}")
    for crate_name in sorted(third_party_refs):
        print(f"  {crate_name}: {third_party_refs[crate_name]}")

    print(f"own_refs_total: {sum(own_refs.values())}")
    for crate_name in sorted(own_refs):
        print(f"  {crate_name}: {own_refs[crate_name]}")

    print(f"unresolved: {len(unresolved_details)}")
    for detail in unresolved_details:
        print(f"  {detail}")

    print("zero_names:")
    nonzero_zero_names: list[tuple[str, int]] = []
    for name in args.zero_name:
        count = item_counts.get(name, 0)
        print(f"  {name}: {count}")
        if count != 0:
            nonzero_zero_names.append((name, count))

    passed = (
        len(unresolved_details) == 0
        and len(nonzero_zero_names) == 0
        and (not args.check_third_party or sum(third_party_refs.values()) == 0)
    )
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
