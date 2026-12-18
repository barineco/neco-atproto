use crate::{
    closure,
    failure::{Condition, Failure, Result},
    input, preset,
    signature_exchange::failed,
};
use neco_atproto_adapter as adapter;
use necoherence::{
    semantic_exchange,
    semantic_types::{Origin, SourceIdentity},
    signature_admission,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path},
    process::Command,
};

#[path = "../../../services/pds/src/routes.rs"]
#[allow(dead_code)]
mod routes;

fn source_value(source: &SourceIdentity) -> Value {
    json!({
        "repository": source.repository,
        "revision": source.revision,
        "path": source.path,
        "content_digest": source.content_digest,
    })
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    let field = value.get(key).unwrap_or(&Value::Null);
    field
        .as_str()
        .ok_or_else(|| Failure::new(key, Condition::Schema, "string", field.clone()))
}
fn safe_path(root: &Path, relative: &str) -> Result<std::path::PathBuf> {
    if Path::new(relative)
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(Failure::new(
            relative,
            Condition::Schema,
            "relative source path",
            relative,
        ));
    }
    Ok(root.join(relative))
}
fn is_release_label(value: &str) -> bool {
    let trimmed = value.strip_prefix('v').unwrap_or(value);
    let mut parts = trimmed.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None) => {
            !a.is_empty()
                && !b.is_empty()
                && !c.is_empty()
                && a.bytes().all(|byte| byte.is_ascii_digit())
                && b.bytes().all(|byte| byte.is_ascii_digit())
                && c.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

fn product_revision(root: &Path, selected: Option<&str>) -> Result<String> {
    let selected = selected.ok_or_else(|| {
        Failure::new(
            "--product-revision",
            Condition::Arguments,
            "explicit product source revision",
            "absent",
        )
    })?;
    if is_release_label(selected) {
        return Ok(selected.to_owned());
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", &format!("{selected}^{{commit}}")])
        .output()
        .map_err(failed)?;
    if !output.status.success() {
        return Err(failed("product revision"));
    }
    let revision = String::from_utf8(output.stdout)
        .map_err(failed)?
        .trim()
        .to_owned();
    let difference = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "diff",
            "--quiet",
            &revision,
            "--",
            "services/pds/src/routes.rs",
            "codegen/inputs/pds-lexicon-manifests",
            "codegen/declarations",
            "codegen/generator/declarations/pds-document-policy.json",
        ])
        .output()
        .map_err(failed)?;
    if !difference.status.success() {
        return Err(Failure::new(
            &revision,
            Condition::Schema,
            "product inputs identical to selected revision",
            String::from_utf8_lossy(&difference.stderr).as_ref(),
        ));
    }
    Ok(revision)
}

pub fn generate(
    root: &Path,
    supplier: &Path,
    output: &Path,
    policy_evidence: &Path,
    revision: Option<&str>,
) -> Result<Value> {
    let revision = product_revision(root, revision)?;
    let route_bytes = input::read(&root.join("services/pds/src/routes.rs"))?;
    let compiled_routes = include_bytes!("../../../services/pds/src/routes.rs");
    if route_bytes != compiled_routes {
        return Err(Failure::new(
            "services/pds/src/routes.rs",
            Condition::Schema,
            "product route module identical to compiled route module",
            json!({
                "product": input::digest(&route_bytes, false),
                "compiled": input::digest(compiled_routes, false),
            }),
        ));
    }
    let manifest_root = root.join("codegen/inputs/pds-lexicon-manifests");
    let json_root = root.join("codegen/inputs/pds-lexicon-cache/json");
    let mut documents = BTreeMap::new();
    let mut values = BTreeMap::new();
    let mut manifests = Vec::new();
    for name in [
        "atproto",
        "bsky",
        "chat-bsky",
        "ozone",
        "community-lexicon",
        "colibri",
    ] {
        let path = manifest_root.join(format!("{name}.json"));
        let bytes = input::read(&path)?;
        let manifest: Value = input::parse(&bytes, name)?;
        let source = manifest.get("source").unwrap_or(&Value::Null);
        manifests.push(json!({"path":format!("codegen/inputs/pds-lexicon-manifests/{name}.json"),"sha256":input::digest(&bytes,false),"source":source}));
        if source.get("type").and_then(Value::as_str) == Some("ts-inline") {
            let ids = manifest
                .get("lexicon-docs")
                .and_then(Value::as_array)
                .ok_or_else(|| failed("inline document identities"))?;
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or_else(|| failed("inline document identity"))?;
                let local = format!("{}.json", id.replace('.', "/"));
                if json_root.join(local).exists() {
                    return Err(Failure::new(
                        id,
                        Condition::Schema,
                        "selected extracted source mapping",
                        "inline extraction requires source locator",
                    ));
                }
            }
            continue;
        }
        for row in manifest
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| failed("manifest files"))?
        {
            let relative = row.as_str().ok_or_else(|| failed("manifest source path"))?;
            let local = relative.strip_prefix("lexicons/").unwrap_or(relative);
            let path = safe_path(&json_root, local)?;
            let bytes = input::read(&path)?;
            let value: Value = input::parse(&bytes, relative)?;
            let identity = text(&value, "id")?.to_owned();
            let document = adapter::SourceDocument {
                repository: text(source, "repo")?.into(),
                revision: text(source, "ref")?.into(),
                path: relative.into(),
                content_digest: input::digest(&bytes, false),
                expected_identity: identity.clone(),
                bytes,
            };
            if documents.insert(identity.clone(), document).is_some() {
                return Err(Failure::new(
                    &identity,
                    Condition::Schema,
                    "unique manifest document",
                    "duplicate",
                ));
            }
            values.insert(identity, value);
        }
    }
    let operations: BTreeSet<_> = routes::xrpc_route_table()
        .iter()
        .map(|r| r.nsid.to_owned())
        .collect();
    let records: BTreeSet<_> = values
        .iter()
        .filter(|(_, v)| {
            v.get("defs")
                .and_then(|defs| defs.get("main"))
                .and_then(|main| main.get("type"))
                .and_then(Value::as_str)
                == Some("record")
        })
        .map(|(id, _)| id.clone())
        .collect();
    let mut pending: Vec<_> = operations.union(&records).cloned().collect();
    let mut closure = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !closure.insert(id.clone()) {
            continue;
        }
        let value = values
            .get(&id)
            .ok_or_else(|| Failure::new(&id, Condition::MissingIdentity, "PDS root", "absent"))?;
        let mut refs = Vec::new();
        closure::references(value, &mut refs);
        for (reference, _) in refs {
            let (document, definition) = reference.split_once('#').unwrap_or((reference, "main"));
            let target = if document.is_empty() { &id } else { document };
            if values
                .get(target)
                .and_then(|v| v.get("defs")?.get(definition))
                .is_none()
            {
                return Err(Failure::new(
                    reference,
                    Condition::MissingIdentity,
                    "resolved PDS reference",
                    json!({"document":id,"target":target,"definition":definition}),
                ));
            }
            pending.push(target.to_owned());
        }
    }
    let mut inputs: Vec<_> = closure
        .iter()
        .map(|id| {
            documents.get(id).cloned().ok_or_else(|| {
                Failure::new(
                    id,
                    Condition::MissingIdentity,
                    "PDS source document",
                    "absent",
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let declaration_path = root.join("codegen/declarations/xrpc.json");
    let declaration_bytes = input::read(&declaration_path)?;
    let declaration_manifest: Value = input::parse(
        &input::read(&root.join("codegen/declarations/manifest.json"))?,
        "declaration manifest",
    )?;
    if declaration_manifest
        .get("files")
        .and_then(Value::as_array)
        .and_then(|files| files.first())
        .and_then(|file| file.get("sha256"))
        .and_then(Value::as_str)
        != Some(input::digest(&declaration_bytes, false).as_str())
    {
        return Err(failed("declaration digest"));
    }
    inputs.push(adapter::SourceDocument {
        repository: "barineco/neco-atproto".into(),
        revision: revision.clone(),
        path: "codegen/declarations/xrpc.json".into(),
        content_digest: input::digest(&declaration_bytes, false),
        expected_identity: "neco.atproto.xrpc".into(),
        bytes: declaration_bytes,
    });
    let admitted = preset::load(supplier).map_err(Failure::preset)?;
    let policy_path = root.join("codegen/generator/declarations/pds-document-policy.json");
    let policy_bytes = input::read(&policy_path)?;
    let policy_json: Value = input::parse(&policy_bytes, "PDS translation policy")?;
    let policy_source: adapter::PolicySource = serde_json::from_value(
        policy_json
            .get("entries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("evidence"))
            .and_then(Value::as_array)
            .and_then(|evidence| evidence.first())
            .and_then(|item| item.get("source"))
            .cloned()
            .unwrap_or(Value::Null),
    )
    .map_err(failed)?;
    let policy = adapter::TranslationPolicy::decode_with_evidence(
        &policy_bytes,
        &[adapter::PolicyEvidenceDocument {
            source: policy_source,
            bytes: input::read(policy_evidence)?,
        }],
    )
    .map_err(failed)?;
    let mut translation = adapter::translate_with_policy(
        "neco-atproto-pds-contracts",
        &revision,
        &inputs,
        admitted.profile(),
        &policy,
    )
    .map_err(failed)?;
    let eligible: BTreeSet<_> = translation
        .entrypoint_candidates
        .iter()
        .filter(|e| e.generate_entrypoint && e.generate_value_codec)
        .map(|e| e.definition.clone())
        .collect();
    for operation in &operations {
        if !translation.entrypoint_candidates.iter().any(|e| {
            e.definition == adapter::identity::definition_id(operation, "main")
                && e.generate_entrypoint
        }) {
            return Err(Failure::new(
                operation,
                Condition::Schema,
                "eligible compiled PDS operation",
                "pending operation",
            ));
        }
    }
    let error_body = translation
        .definition_types
        .iter()
        .find(|d| {
            d.definition == adapter::identity::definition_id("neco.atproto.xrpc", "errorBody")
        })
        .and_then(|d| d.root.clone())
        .ok_or_else(|| failed("error body TypeId"))?;
    let route_source = SourceIdentity {
        repository: "barineco/neco-atproto".into(),
        revision: revision.clone(),
        path: "services/pds/src/routes.rs".into(),
        content_digest: input::digest(&route_bytes, false),
    };
    let auth_basis = routes::xrpc_route_table()
        .iter()
        .map(|route| {
            (
                adapter::identity::definition_id(route.nsid, "main"),
                adapter::AuthBasis {
                    status: if route.auth == routes::XrpcRouteAuth::None {
                        adapter::AuthStatus::None
                    } else {
                        adapter::AuthStatus::Required
                    },
                    owner: "PDS route policy".into(),
                    evidence: format!("compiled xrpc_route_table: {:?}", route.auth),
                    origins: vec![Origin {
                        source: route_source.clone(),
                        locator: vec!["xrpc_route_table".into(), route.nsid.into()],
                    }],
                },
            )
        })
        .collect();
    let specification = declaration_manifest
        .get("external_conditions")
        .and_then(|conditions| conditions.get("source_reference"))
        .unwrap_or(&Value::Null);
    translation.library.sources.push(SourceIdentity {
        repository: text(specification, "repository")?.into(),
        revision: text(specification, "revision")?.into(),
        path: text(specification, "path")?.into(),
        content_digest: text(specification, "content_digest")?.into(),
    });
    let constraints = adapter::load_product_constraints(
        &input::read(&root.join("codegen/declarations/manifest.json"))?,
        &translation.library,
    )
    .map_err(failed)?;
    let roots = translation.definition_types.iter().filter(|d|records.iter().any(|r|d.definition == adapter::identity::definition_id(r,"main"))).map(|d|json!({"definition":d.definition,"type_id":d.root,"active":eligible.contains(&d.definition)})).collect::<Vec<_>>();
    let operation_eligibility = operations
        .iter()
        .map(|operation| {
            let definition = adapter::identity::definition_id(operation, "main");
            let candidate = translation
                .entrypoint_candidates
                .iter()
                .find(|candidate| candidate.definition == definition);
            json!({
                "definition": definition,
                "eligible": candidate.is_some_and(|candidate| candidate.generate_entrypoint),
            })
        })
        .collect::<Vec<_>>();
    let pending_issues = translation
        .issues
        .iter()
        .filter(|issue| issue.status == adapter::SemanticStatus::Pending)
        .map(|issue| {
            json!({
                "definition": issue.target,
                "path": issue.path,
                "condition": format!("{:?}", issue.condition),
                "owner": issue.owner,
                "status": "Pending",
                "evidence": issue.evidence.iter().map(|origin| json!({
                    "source": source_value(&origin.source),
                    "locator": origin.locator,
                })).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let pending_definitions = translation
        .parsed_definitions
        .iter()
        .filter(|definition| definition.semantic_status == adapter::SemanticStatus::Pending)
        .map(|definition| {
            json!({
                "definition": definition.id,
                "source": source_value(&definition.source),
                "pointer": definition.pointer,
            })
        })
        .collect::<Vec<_>>();
    let (library, mut adapter) = adapter::assemble_adapter(
        translation,
        adapter::AdapterInputs {
            error_body: Some(error_body),
            auth_basis,
            external: adapter::ExternalDeclarations::default(),
            constraints,
        },
    )
    .map_err(failed)?;
    adapter
        .operations
        .retain(|o| operations.contains(o.identity.strip_suffix("#main").unwrap_or(&o.identity)));
    if adapter.operations.len() != operations.len() || roots.len() != records.len() {
        return Err(failed("PDS generated root equality"));
    }
    signature_admission::check_type_signatures(&library).map_err(failed)?;
    let signature_bytes = semantic_exchange::encode_type_signatures(&library)
        .map_err(failed)?
        .into_bytes();
    let decoded = semantic_exchange::decode_type_signatures(
        std::str::from_utf8(&signature_bytes).map_err(failed)?,
    )
    .map_err(failed)?;
    signature_admission::check_type_signatures(&decoded).map_err(failed)?;
    let adapter_bytes = serde_json::to_vec(&adapter).map_err(failed)?;
    let profile = &admitted.selection().expected_reference;
    let route_table = routes::xrpc_route_table()
        .iter()
        .map(|route| {
            json!({
                "nsid": route.nsid,
                "method": match route.method {
                    routes::XrpcRouteMethod::Get => "GET",
                    routes::XrpcRouteMethod::Post => "POST",
                },
                "auth": match route.auth {
                    routes::XrpcRouteAuth::None => "None",
                    routes::XrpcRouteAuth::Access => "Access",
                    routes::XrpcRouteAuth::Refresh => "Refresh",
                },
            })
        })
        .collect::<Vec<_>>();
    let mut manifest = json!({
        "identity": "neco-atproto-pds-contracts",
        "revision": revision,
        "manifests": manifests,
        "sources": inputs.iter().map(|d| json!({
            "repository": d.repository,
            "revision": d.revision,
            "path": d.path,
            "sha256": d.content_digest,
        })).collect::<Vec<_>>(),
        "route_source": source_value(&route_source),
        "preset": {
            "identity": profile.identity,
            "revision": profile.revision,
            "content_digest": profile.content_digest,
        },
        "routes": route_table,
        "operation_roots": operations,
        "operation_eligibility": operation_eligibility,
        "record_roots": roots,
        "pending": pending_issues,
        "pending_definitions": pending_definitions,
        "closure_documents": closure.len(),
        "input_documents": inputs.len(),
        "definitions": library.definitions.len(),
        "types": library.nodes.len(),
        "signatures_sha256": input::digest(&signature_bytes, false),
        "adapter_sha256": input::digest(&adapter_bytes, false),
    });
    if let Some(object) = manifest.as_object_mut() {
        object.insert(
            "translation_policy".into(),
            json!({"repository":"barineco/neco-atproto","revision":revision,"path":"codegen/generator/declarations/pds-document-policy.json","sha256":input::digest(&policy_bytes,false),"source_policy":{"path":"codegen/inputs/permission/document-policy.json","sha256":input::digest(&input::read(&root.join("codegen/inputs/permission/document-policy.json"))?,false)}}),
        );
    }
    fs::create_dir_all(output).map_err(failed)?;
    fs::write(output.join("signatures.json"), signature_bytes).map_err(failed)?;
    fs::write(output.join("adapter.json"), adapter_bytes).map_err(failed)?;
    fs::write(
        output.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).map_err(failed)?,
    )
    .map_err(failed)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pds_contracts_requires_explicit_product_revision() {
        let failure = product_revision(Path::new("."), None).unwrap_err();
        assert_eq!(failure.identity, "--product-revision");
        assert!(matches!(failure.condition, Condition::Arguments));
    }

    #[test]
    fn pds_contracts_saved_artifacts_preserve_admission_and_routes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let saved = root.join("services/pds/generated/contracts");
        let manifest: Value =
            serde_json::from_slice(&fs::read(saved.join("manifest.json")).unwrap()).unwrap();
        let operation_roots: BTreeSet<_> = manifest["operation_roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| root.as_str().unwrap())
            .collect();
        let compiled: BTreeSet<_> = routes::xrpc_route_table()
            .iter()
            .map(|route| route.nsid)
            .collect();
        assert_eq!(operation_roots, compiled);
        assert_eq!(operation_roots.len(), 37);
        let records = manifest["record_roots"].as_array().unwrap();
        assert_eq!(records.len(), 25);
        let bytes = fs::read(saved.join("signatures.json")).unwrap();
        assert_eq!(manifest["signatures_sha256"], input::digest(&bytes, false));
        let library =
            semantic_exchange::decode_type_signatures(std::str::from_utf8(&bytes).unwrap())
                .unwrap();
        let graph = signature_admission::check_type_signatures(&library).unwrap();
        assert_eq!(graph.nodes.len(), library.nodes.len());
        for record in records.iter().filter(|root| root["active"] == true) {
            assert!(library
                .nodes
                .iter()
                .any(|node| node.id == record["type_id"].as_str().unwrap()));
        }
        let adapter_bytes = fs::read(saved.join("adapter.json")).unwrap();
        assert_eq!(
            manifest["adapter_sha256"],
            input::digest(&adapter_bytes, false)
        );
        let adapter: adapter::AtAdapterLibrary = serde_json::from_slice(&adapter_bytes).unwrap();
        assert_eq!(adapter.operations.len(), compiled.len());
        for operation in &adapter.operations {
            assert!(compiled.contains(operation.identity.as_str()));
        }
    }

    #[test]
    #[ignore = "requires downloaded upstream sources (run codegen/scripts/fetch-sources.py --group all)"]
    fn pds_contracts_regeneration_preserves_roots_pending_and_admission() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let profile_root = preset::default_root();
        let evidence = root.join("codegen/inputs/lexicon/sources/website/lexicon.mdx");
        let output = std::env::temp_dir().join(format!("pds-contracts-{}", std::process::id()));
        let saved = root.join("services/pds/generated/contracts");
        let saved_manifest: Value =
            serde_json::from_slice(&fs::read(saved.join("manifest.json")).unwrap()).unwrap();
        let revision = saved_manifest["revision"].as_str().unwrap();
        let manifest = generate(&root, &profile_root, &output, &evidence, Some(revision)).unwrap();
        for name in ["signatures.json", "adapter.json", "manifest.json"] {
            assert_eq!(
                fs::read(output.join(name)).unwrap(),
                fs::read(saved.join(name)).unwrap(),
                "{name}"
            );
        }
        let operation_roots: BTreeSet<_> = manifest["operation_roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| root.as_str().unwrap())
            .collect();
        let compiled: BTreeSet<_> = routes::xrpc_route_table()
            .iter()
            .map(|route| route.nsid)
            .collect();
        assert_eq!(operation_roots, compiled);
        assert_eq!(operation_roots.len(), 37);
        let eligibility = manifest["operation_eligibility"].as_array().unwrap();
        assert_eq!(eligibility.len(), operation_roots.len());
        for entry in eligibility {
            assert!(entry["eligible"] == true || entry["blocker"].is_object());
        }
        let records = manifest["record_roots"].as_array().unwrap();
        assert_eq!(records.len(), 25);
        let inactive: Vec<_> = records
            .iter()
            .filter(|root| root["active"] == false)
            .map(|root| root["definition"].as_str().unwrap())
            .collect();
        assert_eq!(inactive, ["community.lexicon.preference.ai"]);
        let pending = manifest["pending"].as_array().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0]["definition"],
            "community.lexicon.preference.ai#globalScope"
        );
        assert_eq!(pending[0]["condition"], "MissingRequiredAttribute");
        assert_eq!(pending[0]["path"], "/defs/globalScope/properties");
        assert_eq!(
            pending[0]["evidence"][1]["source"]["revision"],
            "02044ea36d15267e2e4f14c712dd148d8aca01aa"
        );
        let excluded: BTreeSet<_> = manifest["pending_definitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["definition"].as_str().unwrap())
            .collect();
        assert_eq!(
            excluded,
            BTreeSet::from([
                "community.lexicon.preference.ai",
                "community.lexicon.preference.ai#globalScope",
            ])
        );
        assert_eq!(manifest["closure_documents"], 82);
        assert_eq!(manifest["input_documents"], 83);
        let bytes = fs::read(saved.join("signatures.json")).unwrap();
        assert_eq!(manifest["signatures_sha256"], input::digest(&bytes, false));
        let library =
            semantic_exchange::decode_type_signatures(std::str::from_utf8(&bytes).unwrap())
                .unwrap();
        let graph = signature_admission::check_type_signatures(&library).unwrap();
        assert_eq!(graph.nodes.len(), library.nodes.len());
        for record in records.iter().filter(|root| root["active"] == true) {
            assert!(library
                .nodes
                .iter()
                .any(|node| node.id == record["type_id"].as_str().unwrap()));
        }
        let adapter_bytes = fs::read(saved.join("adapter.json")).unwrap();
        assert_eq!(
            manifest["adapter_sha256"],
            input::digest(&adapter_bytes, false)
        );
        let adapter: adapter::AtAdapterLibrary = serde_json::from_slice(&adapter_bytes).unwrap();
        assert_eq!(adapter.operations.len(), compiled.len());
        for operation in &adapter.operations {
            assert!(compiled.contains(operation.identity.as_str()));
        }
        fs::remove_dir_all(output).unwrap();
    }
}
