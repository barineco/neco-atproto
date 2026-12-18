from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
sys.dont_write_bytecode = True


from adapter_render import compress_adapter_library, emit_all
from adapter_render.public_operations import descriptors, origins
from sdk_render import emit_sdk
from goal_render import emit_goals

ROOT = Path(__file__).resolve().parent.parent


def necoherence_generator_version() -> str:
    cargo_toml = tomllib.loads((ROOT / "codegen/generator/Cargo.toml").read_text(encoding="utf-8"))
    dep = cargo_toml["dependencies"]["necoherence-generator"]
    return dep["version"] if isinstance(dep, dict) else str(dep)

OUTPUTS = {
    "python": "packages/python/src/neco_atproto/lexicon.py",
    "rust": "packages/rust/src/lexicon.rs",
    "typescript": "packages/typescript/src/lexicon.js",
    "java": "packages/java/src/main/java/neco/atproto/lexicon/Lexicon.java",
    "gleam": "packages/gleam/src/neco_atproto/lexicon.gleam",
}
STUB_OUTPUTS = {
    "python": ("lexicon.pyi", "packages/python/src/neco_atproto/lexicon.pyi"),
    "typescript": ("lexicon.d.ts", "packages/typescript/src/lexicon.d.ts"),
}
GRAPH_ASSET_OUTPUTS = {
    "rust": "packages/rust/src/lexicon.graph.json.gz",
    "python": "packages/python/src/neco_atproto/lexicon.graph.json.gz",
    "typescript": "packages/typescript/src/lexicon.graph.json.gz",
    "java": "packages/java/src/main/resources/neco/atproto/lexicon.graph.json.gz",
    "gleam": "packages/gleam/priv/lexicon.graph.json.gz",
}
ADAPTER_ASSET_OUTPUTS = {
    "rust": "packages/rust/src/adapter_library.json.gz",
    "python": "packages/python/src/neco_atproto/adapter_library.json.gz",
    "typescript": "packages/typescript/src/adapter_library.json.gz",
    "java": "packages/java/src/main/resources/neco/atproto/adapter_library.json.gz",
    "gleam": "packages/gleam/priv/adapter_library.json.gz",
}
ADAPTER_OUTPUTS = {
    "python": "packages/python/src/neco_atproto/adapter.py",
    "rust": "packages/rust/src/adapter.rs",
    "typescript": "packages/typescript/src/adapter.ts",
    "java": "packages/java/src/main/java/neco/atproto/adapter/Adapter.java",
    "gleam": "packages/gleam/src/neco_atproto/adapter.gleam",
}
RENDERED_FILES = {
    "python": "lexicon.py",
    "rust": "lexicon.rs",
    "typescript": "lexicon.js",
    "java": "Lexicon.java",
    "gleam": "lexicon.gleam",
}


class GenerationFailure(Exception):
    def __init__(self, operation: str, evidence: object):
        self.operation, self.evidence = operation, evidence
        super().__init__(operation)


def command(arguments: list[str], cwd: Path = ROOT) -> str:
    try:
        result = subprocess.run(arguments, cwd=cwd, text=True, capture_output=True, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as failure:
        raise GenerationFailure("command", {"arguments": arguments, "failure": str(failure)}) from failure
    if result.returncode:
        raise GenerationFailure("command", {"arguments": arguments, "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
    return result.stdout


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generator_arguments(
    source: Path,
    protocol_source: Path,
    permission_source: Path,
    profile_source: Path,
    output: Path,
    demand: Path | None = None,
) -> list[str]:
    args = [
        "render",
        "--source", str(source.resolve()),
        "--protocol-source", str(protocol_source.resolve()),
        "--permission-source", str(permission_source.resolve()),
        "--profile-source", str(profile_source.resolve()),
        "--output", str(output.resolve()),
    ]
    if demand is not None:
        args.extend(["--demand", str(demand.resolve())])
    return args


def validate_permission_source(root: Path, source: Path, protocol: Path) -> dict:
    default_inputs = (
        root.resolve() == (ROOT / "codegen/inputs/permission").resolve()
        and source.resolve() == (ROOT / "codegen/inputs/lexicon").resolve()
        and protocol.resolve() == (ROOT / "codegen/inputs/protocol").resolve()
    )
    if default_inputs and os.environ.get("NECO_ATPROTO_NO_FETCH") != "1":
        if not (root / "sources").is_dir() or not (source / "sources").is_dir() or not (protocol / "sources").is_dir():
            command([sys.executable, str(ROOT / "codegen/scripts/fetch-sources.py"), "--group", "codegen"])
    manifest_bytes = (root / "source-manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest["schema"] != "atproto-031-source-manifest@1":
        raise GenerationFailure("permission source schema", manifest["schema"])
    rows = [r for r in manifest["files"] if r["id"] == "website:permission"]
    if len(rows) != 1:
        raise GenerationFailure("permission source identity", rows)
    row = rows[0]
    expected_source = {
        "repository": "bluesky-social/atproto-website",
        "revision": "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        "path": "src/app/[locale]/specs/permission/en.mdx",
        "sha256": "eabd3bd6ee5ef5a0bf195fe62e30454ddc46870693753f3df7e3a7c4b80f0056",
    }
    if {key: row[key] for key in expected_source} != expected_source:
        raise GenerationFailure("permission specification basis", row)
    cache = (root / row["cache"]).resolve(strict=True)
    if not cache.is_relative_to(root.resolve()):
        raise GenerationFailure("permission source path", row["cache"])
    payload = cache.read_bytes()
    corpus = manifest["corpus_manifest"]
    corpus_path = (root / corpus["cache"]).resolve(strict=True)
    if not corpus_path.is_relative_to(root.resolve()):
        raise GenerationFailure("corpus manifest path", corpus["cache"])
    corpus_bytes = corpus_path.read_bytes()
    for name, data, expected in (("permission", payload, row), ("corpus manifest", corpus_bytes, corpus)):
        if len(data) != expected["bytes"] or digest(data) != expected["sha256"]:
            raise GenerationFailure("source digest", {"source": name, "sha256": digest(data)})
    inherited = {"030a-source-manifest": source / "source-manifest.json", "030b-source-manifest": protocol / "source-manifest.json", "030a-selection": source / "selection.json"}
    for entry in manifest["inherited_inputs"]:
        if entry["id"] in inherited:
            data = inherited[entry["id"]].read_bytes()
            if len(data) != entry["bytes"] or digest(data) != entry["sha256"]:
                raise GenerationFailure("inherited input digest", entry["id"])
    return {"permission_manifest_sha256": digest(manifest_bytes), "permission_source_sha256": digest(payload), "corpus_manifest_sha256": digest(corpus_bytes), "permission_source": {key: row[key] for key in ("repository", "revision", "path", "sha256")}}


def load_rendered_sources(rendered_dir: Path) -> tuple[dict[str, str], dict[str, str], bytes, dict]:
    sources = {
        language: (rendered_dir / filename).read_text()
        for language, filename in RENDERED_FILES.items()
    }
    stubs = {
        language: (rendered_dir / filename).read_text()
        for language, (filename, _) in STUB_OUTPUTS.items()
    }
    graph_gz = (rendered_dir / "lexicon.graph.json.gz").read_bytes()
    graph_meta = json.loads((rendered_dir / "graph-asset.json").read_bytes())
    if digest(graph_gz) != graph_meta["sha256"]:
        raise GenerationFailure("graph asset digest", graph_meta)
    return sources, stubs, graph_gz, graph_meta


def extract_scope_digest(sources: dict[str, str]) -> str | None:
    match = re.search(r'MATERIALIZED_SCOPE_DIGEST\s*=\s*[\'"]([0-9a-f]+)[\'"]', sources["python"])
    return match.group(1) if match else None


def render_all(
    rendered_dir: Path,
    profile_source: Path,
    output: Path,
    input_digests: dict,
    compositions: Path | None = None,
    demand_path: Path | None = None,
) -> dict:
    files = {
        "exchange": (rendered_dir / "exchange.json").read_bytes(),
        "basis": (rendered_dir / "basis.json").read_bytes(),
        "adapter_library": (rendered_dir / "adapter-library.json").read_bytes(),
        "signature_library": (rendered_dir / "signature-library.json").read_bytes(),
    }
    exchange_value = json.loads(files["exchange"])
    if exchange_value["basis"] != json.loads(files["basis"]) or exchange_value["signatures"] != json.loads(files["signature_library"]):
        raise GenerationFailure("generated input agreement", "exchange differs from basis or signature library")
    sources, stubs, graph_gz, graph_meta = load_rendered_sources(rendered_dir)
    adapter_gz = compress_adapter_library(files["adapter_library"])
    selection_bytes = (ROOT / "codegen/generator/declarations/sdk-selection.json").read_bytes()
    selection = json.loads(selection_bytes)
    adapter_sources, dispatch_counts = emit_all(
        files["adapter_library"],
        files["signature_library"],
        sources,
        files["exchange"],
        files["basis"],
        selection,
    )
    metadata = json.loads((rendered_dir / "report.json").read_bytes())
    for key, payload in files.items():
        if metadata["digests"][key + "_sha256"] != digest(payload):
            raise GenerationFailure("generator digest agreement", key)
    adapter_value = json.loads(files["adapter_library"])
    signature_value = json.loads(files["signature_library"])
    sdk_outputs = []
    goal_outputs = []
    catalog = None
    if demand_path is None:
        sdk_source, policy_source = emit_sdk(adapter_value, signature_value, sources, selection)
        sdk_outputs.extend([
            ("rust", "sdk", "packages/rust/src/sdk.rs", sdk_source),
            ("rust", "sdk", "packages/rust/src/sdk_policy.rs", policy_source),
        ])
        if compositions is not None:
            catalog = json.loads((compositions / "catalog.json").read_bytes())
            if catalog["solver_sha256"] != digest((ROOT / "codegen/generator/declarations/solver.json").read_bytes()) or catalog["selection_sha256"] != digest(selection_bytes):
                raise GenerationFailure("goal declaration agreement", "catalog declaration digest differs")
            for recipe in catalog["recipes"]:
                if recipe["basis"]["graph_sha256"] != exchange_value["basis"]["graph_sha256"] or recipe["composition_sha256"] != digest((compositions / (recipe["module"] + ".composition.json")).read_bytes()):
                    raise GenerationFailure("goal composition agreement", recipe["id"])
            goal_outputs.extend(emit_goals(catalog, compositions, adapter_value, signature_value, sources, selection))
    descriptor_table, origin_table = descriptors(signature_value), origins(signature_value)
    grapheme_rules = signature_value["profile"]["grapheme_rules"]
    grapheme_profile = {key: grapheme_rules[key] for key in ("component", "table_sha256", "sources")} if grapheme_rules is not None else None
    counts = {
        **metadata["counts"], "codec_dispatch": dispatch_counts,
        "type_descriptors": len(descriptor_table),
        "types_with_origins": sum(bool(values) for values in origin_table.values()),
        "origin_bindings": sum(len(values) for values in origin_table.values()),
        "product_field_names": sum(len(item["field_names"]) for item in descriptor_table.values()),
        "grapheme_profile_sources": len(grapheme_profile["sources"]) if grapheme_profile is not None else 0,
        "wire_tags": sum(len(item["wire_tags"]) for item in descriptor_table.values()),
        "annotations": len(signature_value["annotations"]),
        "document_descriptions": sum(item["target"]["tag"] == "Group" and item["key"] == "description" for item in signature_value["annotations"]),
        "permission_sets": len(adapter_value["permission_sets"]),
        "external_catalog_conditions": len(adapter_value["external"]["conditions"]),
        "external_bindings": len(adapter_value["external"]["bindings"]),
        "unsupported_attributes": len(adapter_value["unsupported_attributes"]),
        "semantic_issues": len(adapter_value["semantic_issues"]),
        "constraints": len(adapter_value["constraints"]),
    }
    if catalog is not None:
        counts.update({"goals": len(catalog["goals"]), "recipes": len(catalog["recipes"])})
    provenance = metadata["source_manifest"]["input"]
    rows = []
    for kind, paths, generated in (("lexicon", OUTPUTS, sources), ("adapter", ADAPTER_OUTPUTS, adapter_sources)):
        for language, relative in paths.items():
            payload = generated[language].encode()
            target = output / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            rows.append({"language": language, "kind": kind, "path": relative, "bytes": len(payload), "sha256": digest(payload)})
    for language, (_, relative) in STUB_OUTPUTS.items():
        payload = stubs[language].encode()
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        rows.append({"language": language, "kind": "lexicon_stub", "path": relative, "bytes": len(payload), "sha256": digest(payload)})
    for language, relative in GRAPH_ASSET_OUTPUTS.items():
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(graph_gz)
        rows.append({"language": language, "kind": "graph_asset", "path": relative, "bytes": len(graph_gz), "sha256": digest(graph_gz)})
    for language, relative in ADAPTER_ASSET_OUTPUTS.items():
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(adapter_gz)
        rows.append({"language": language, "kind": "adapter_asset", "path": relative, "bytes": len(adapter_gz), "sha256": digest(adapter_gz)})
    for language, kind, relative, generated in [*sdk_outputs, *goal_outputs]:
        payload = generated.encode() if isinstance(generated, str) else generated
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        rows.append({"language": language, "kind": kind, "path": relative, "bytes": len(payload), "sha256": digest(payload)})
    schema_path = profile_source / "ncoh-checked-generation-v5.schema.json"
    scope_digest = extract_scope_digest(sources)
    manifest = {
        "schema": "lexicon-generated-manifest@4",
        "necoherence_version": necoherence_generator_version(),
        "necoherence_schema_sha256": digest(schema_path.read_bytes()),
        "graph_asset_sha256": graph_meta["sha256"],
        "adapter_asset_sha256": digest(adapter_gz),
        "materialized_scope_digest": scope_digest,
        "demand_sha256": digest(demand_path.read_bytes()) if demand_path is not None else None,
        "inputs": {**input_digests, **{key + "_sha256": digest(value) for key, value in files.items()}, "source_manifest_sha256": provenance["source"]["manifest_sha256"], "protocol_manifest_sha256": provenance["protocol_source"]["manifest_sha256"], "selection_sha256": provenance["selection_sha256"], "source_manifest": metadata["source_manifest"]},
        "digests": metadata["digests"], "counts": counts,
        "public_values": {
            "descriptor_sha256": digest(json.dumps(descriptor_table, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()),
            "origins_sha256": digest(json.dumps(origin_table, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()),
            "grapheme_profile_sha256": digest(json.dumps(grapheme_profile, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()),
            "operations": ["decode", "decode_with_defaults", "encode", "type_descriptor", "origins_for", "format_defined", "recognize_format", "grapheme_count", "grapheme_profile", "validate_record_key", "lookup_type", "lookup_definition", "validate_value"],
        },
        "entrypoints": metadata["entrypoints"], "outputs": rows,
        "commands": {
            "generator": ["cargo", "run", "--quiet", "--manifest-path", "codegen/generator/Cargo.toml", "--", "render", "--source", "<source>", "--protocol-source", "<protocol-source>", "--permission-source", "<permission-source>", "--profile-source", "<profile-source>", "--output", "<generated-input>"],
            "renderer": "necoherence_generator::renderer::render_signature_exchange(&target, &expected, &exchange, &options)",
            "adapter_emitter": "adapter_render.emit_all(adapter_bytes, signature_bytes, generated_sources, exchange_bytes, basis_bytes)",
            "generation": ["python3", "codegen/render.py", "--source", "<source>", "--protocol-source", "<protocol-source>", "--permission-source", "<permission-source>", "--profile-source", "<profile-source>"],
        },
    }
    if catalog is not None:
        manifest["goal_catalog"] = {
            "schema": "atproto-goal-catalog@3",
            "solver_sha256": catalog["solver_sha256"],
            "selection_sha256": catalog["selection_sha256"],
            "recipes": [{"id": recipe["id"], "basis": recipe["basis"], "composition_sha256": recipe["composition_sha256"]} for recipe in catalog["recipes"]],
        }
    target = output / "codegen/generated-manifest.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    for key, default in (
        ("source", "lexicon"),
        ("protocol-source", "protocol"),
        ("permission-source", "permission"),
        ("profile-source", "profile"),
    ):
        parser.add_argument("--" + key, type=Path, default=ROOT / "codegen/inputs" / default)
    parser.add_argument("--demand", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        profile_source = args.profile_source.resolve(strict=True)
        demand_path = args.demand.resolve(strict=True) if args.demand is not None else None
        permission = validate_permission_source(args.permission_source, args.source, args.protocol_source)
        with tempfile.TemporaryDirectory(prefix="signature-input-") as directory:
            temporary = Path(directory)
            generator = ["cargo", "run", "--release", "--quiet", "--manifest-path", str(ROOT / "codegen/generator/Cargo.toml"), "--"]
            arguments = generator_arguments(args.source, args.protocol_source, args.permission_source, profile_source, temporary, demand=demand_path)
            command([*generator, *arguments])
            compositions = None
            if demand_path is None:
                compositions = temporary / "goals"
                goal_arguments = generator_arguments(args.source, args.protocol_source, args.permission_source, profile_source, compositions)
                goal_arguments[0] = "goal-catalog"
                command([*generator, *goal_arguments])
            manifest = render_all(temporary, profile_source, args.output, permission, compositions, demand_path=demand_path)
        print(json.dumps({"status": "generated", "counts": manifest["counts"], "digests": manifest["digests"], "materialized_scope_digest": manifest["materialized_scope_digest"]}, ensure_ascii=False))
        return 0
    except (GenerationFailure, OSError, ValueError, KeyError) as failure:
        print(json.dumps({"status": "failure", "operation": getattr(failure, "operation", "input/output"), "evidence": getattr(failure, "evidence", str(failure))}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
