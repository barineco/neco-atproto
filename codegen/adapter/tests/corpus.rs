mod support;

use neco_atproto_adapter::*;
use std::{path::PathBuf, process::Command};

#[test]
#[ignore = "requires CORPUS_MANIFEST, DOCUMENT_POLICY and the historical Git object database"]
fn document_corpus_translates_all_versioned_sources() {
    let manifest_path =
        PathBuf::from(std::env::var_os("CORPUS_MANIFEST").expect("CORPUS_MANIFEST"));
    let repository = std::env::var_os("CORPUS_REPOSITORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let commit = manifest["source_commit"].as_str().unwrap();
    let mut sources = Vec::new();
    for row in manifest["files"].as_array().unwrap() {
        let path = row["vendored_path"].as_str().unwrap();
        let output = Command::new("git")
            .arg("-C")
            .arg(&repository)
            .args(["show", &format!("{commit}:{path}")])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout.len(), row["bytes"].as_u64().unwrap() as usize);
        sources.push(SourceDocument {
            repository: row["repository"].as_str().unwrap().to_owned(),
            revision: row["revision"].as_str().unwrap().to_owned(),
            path: row["path"].as_str().unwrap().to_owned(),
            content_digest: row["sha256"].as_str().unwrap().to_owned(),
            expected_identity: row["id"].as_str().unwrap().to_owned(),
            bytes: output.stdout,
        });
    }
    let policy_bytes =
        std::fs::read(std::env::var_os("DOCUMENT_POLICY").expect("DOCUMENT_POLICY")).unwrap();
    let evidence_bytes =
        std::fs::read(std::env::var_os("LEXICON_SOURCE").expect("LEXICON_SOURCE")).unwrap();
    let external_source = TranslationPolicy::decode(&policy_bytes).unwrap().entries()[0]
        .evidence
        .iter()
        .find(|e| e.locator.first().map(String::as_str) == Some("section"))
        .unwrap()
        .source
        .clone();
    let policy = TranslationPolicy::decode_with_evidence(
        &policy_bytes,
        &[PolicyEvidenceDocument {
            source: external_source,
            bytes: evidence_bytes,
        }],
    )
    .unwrap();
    assert_eq!(
        translate(
            manifest["library_identity"].as_str().unwrap(),
            commit,
            &sources,
            &support::profile(),
        )
        .unwrap_err()
        .condition,
        Condition::MissingRequiredAttribute
    );
    let translated = translate_with_policy(
        manifest["library_identity"].as_str().unwrap(),
        commit,
        &sources,
        &support::profile(),
        &policy,
    )
    .unwrap();
    assert_eq!(translated.library.groups.len(), 359);
    assert_eq!(translated.library.definitions.len(), 773);
    check_source_origins(&translated, &sources, "corpus");
    let markers = translated
        .entrypoint_candidates
        .iter()
        .filter(|d| d.kind == DefinitionKind::PermissionSet)
        .count();
    assert_eq!(markers, 10);
    for candidate in translated
        .entrypoint_candidates
        .iter()
        .filter(|d| d.kind == DefinitionKind::PermissionSet)
    {
        assert!(!candidate.generate_entrypoint && !candidate.generate_value_codec);
    }
    let pending_documents = translated
        .documents
        .iter()
        .filter(|d| d.semantic_status == SemanticStatus::Pending)
        .count();
    let pending_definitions = translated
        .parsed_definitions
        .iter()
        .filter(|d| d.semantic_status == SemanticStatus::Pending)
        .count();
    println!("groups={} primary_definitions={} permission_markers={} nodes={} pending_attributes={} pending_issues={} pending_documents={} pending_definitions={}", translated.library.groups.len(), translated.library.definitions.len(), markers, translated.library.nodes.len(), translated.pending.len(), translated.issues.len(), pending_documents, pending_definitions);
    assert_eq!(translated.issues.len(), 1);
    assert_eq!(
        translated.issues[0].target,
        "community.lexicon.preference.ai#globalScope"
    );
    assert_eq!(
        translated.issues[0].condition,
        Condition::MissingRequiredAttribute
    );
    assert_eq!(translated.issues[0].owner, "lexicon-community/lexicon");
    assert_eq!(translated.issues[0].path, "/defs/globalScope/properties");
    assert!(translated
        .entrypoint_candidates
        .iter()
        .filter(|c| c.definition.starts_with("community.lexicon.preference.ai"))
        .filter(|c| c.definition == "community.lexicon.preference.ai"
            || c.definition.ends_with("#globalScope"))
        .all(|c| !c.generate_entrypoint));
    let mut annotation_keys = std::collections::BTreeSet::new();
    for annotation in &translated.library.annotations {
        assert!(
            annotation_keys.insert((format!("{:?}", annotation.target), &annotation.key)),
            "duplicate annotation: {:?}",
            annotation
        );
        if let necoherence::type_signatures::AnnotationTarget::Outcome {
            definition,
            outcome,
        } = &annotation.target
        {
            assert!(translated.library.definitions.iter().any(|d| d.id == *definition && matches!(&d.shape, necoherence::type_signatures::SignatureDefinitionShape::Operation(op) if op.outcomes.iter().any(|o| o.id == *outcome))), "unresolved outcome: {:?}", annotation.target);
        }
    }
    necoherence::signature_admission::check_type_signatures(&translated.library).unwrap();
    let entrypoints = translated
        .entrypoint_candidates
        .iter()
        .filter(|c| c.generate_entrypoint)
        .map(|c| necoherence::type_signatures::SignatureEntrypoint {
            identity: c.identity.clone(),
            definition: c.definition.clone(),
        })
        .collect();
    let generation = necoherence::signature_admission::assemble_signature_generation(
        translated.library.clone(),
        None,
        entrypoints,
    )
    .unwrap();
    let basis = necoherence::type_signatures::ExpectedSignatureBasis::of_input(&generation);
    necoherence::signature_admission::admit_signature_generation(&basis, generation).unwrap();
    assert!(translated
        .library
        .definitions
        .iter()
        .any(|d| d.id == "app.bsky.feed.defs#threadViewPost"));
    sources.reverse();
    let reversed = translate_with_policy(
        manifest["library_identity"].as_str().unwrap(),
        commit,
        &sources,
        &support::profile(),
        &policy,
    )
    .unwrap();
    assert_eq!(translated.library, reversed.library);
    assert_eq!(translated.type_ids, reversed.type_ids);
    assert_eq!(translated.pending, reversed.pending);
    assert_eq!(translated.issues, reversed.issues);
}

fn check_source_origins(translated: &Translation, sources: &[SourceDocument], label: &str) {
    use necoherence::{
        semantic_types::Origin,
        type_signatures::{AnnotationTarget, OutcomeCause, Shape, SignatureDefinitionShape},
    };
    let source_json: Vec<_> = sources
        .iter()
        .map(|s| {
            (
                s.source_identity(),
                serde_json::from_slice::<serde_json::Value>(&s.bytes).unwrap(),
            )
        })
        .collect();
    let check = |origin: &Origin| {
        let (_, document) = source_json
            .iter()
            .find(|(source, _)| *source == origin.source)
            .unwrap();
        assert_eq!(origin.locator.len(), 1, "{label}: {:?}", origin);
        assert!(
            document.pointer(&origin.locator[0]).is_some(),
            "{label}: unresolved {:?}",
            origin
        );
    };
    let mut origin_count = 0;
    for binding in &translated.library.provenance {
        for origin in &binding.origins {
            check(origin);
            origin_count += 1;
        }
    }
    let mut cause_count = 0;
    for definition in &translated.library.definitions {
        if let SignatureDefinitionShape::Operation(operation) = &definition.shape {
            for outcome in &operation.outcomes {
                match &outcome.cause {
                    OutcomeCause::ValueContract { origin } => check(origin),
                    OutcomeCause::ExternalCondition { specification } => check(specification),
                }
                cause_count += 1;
            }
        }
    }
    let mut synthetic_units = 0;
    let unit_nodes: Vec<_> = translated
        .library
        .nodes
        .iter()
        .filter(|n| n.shape == Shape::Unit)
        .collect();
    for node in &unit_nodes {
        let (location, _) = translated
            .type_ids
            .iter()
            .find(|(_, id)| **id == node.id)
            .unwrap();
        let definition = translated
            .parsed_definitions
            .iter()
            .find(|d| d.id == location.definition)
            .unwrap();
        let (_, document) = source_json
            .iter()
            .find(|(source, _)| *source == definition.source)
            .unwrap();
        let binding = translated
            .library
            .provenance
            .iter()
            .find(|p| p.target == AnnotationTarget::Type(node.id.clone()))
            .unwrap();
        let expected_origin = if document.pointer(&location.pointer).is_some() {
            location.pointer.as_str()
        } else {
            synthetic_units += 1;
            definition.pointer.as_str()
        };
        assert!(
            binding
                .origins
                .iter()
                .all(|o| o.locator == [expected_origin]),
            "{label}: Unit {:?}",
            node.id
        );
    }
    println!("{label}: provenance_origins={origin_count} outcome_causes={cause_count} unresolved_origins=0 synthetic_units={synthetic_units} unit_nodes={}", unit_nodes.len());
}

#[test]
#[ignore = "requires PRODUCT_SOURCE_ROOT with versioned source manifest and selection"]
fn document_product_origins_resolve_to_versioned_source_pointers() {
    use std::collections::{BTreeMap, BTreeSet};
    let root = PathBuf::from(std::env::var_os("PRODUCT_SOURCE_ROOT").expect("PRODUCT_SOURCE_ROOT"));
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("source-manifest.json")).unwrap()).unwrap();
    let selection: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("selection.json")).unwrap()).unwrap();
    let mut available = BTreeMap::new();
    for row in manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "lexicon")
    {
        let id = row["identity"].as_str().unwrap().to_owned();
        let bytes = std::fs::read(root.join(row["cache"].as_str().unwrap())).unwrap();
        assert_eq!(bytes.len(), row["bytes"].as_u64().unwrap() as usize);
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        available.insert(
            id.clone(),
            (
                SourceDocument {
                    repository: row["repository"].as_str().unwrap().to_owned(),
                    revision: row["revision"].as_str().unwrap().to_owned(),
                    path: row["path"].as_str().unwrap().to_owned(),
                    content_digest: row["sha256"].as_str().unwrap().to_owned(),
                    expected_identity: id,
                    bytes,
                },
                value,
            ),
        );
    }
    let mut pending: Vec<_> = selection["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op["sdk_selected"] == true)
        .map(|op| op["source_identity"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(pending.len(), 35);
    pending.extend(
        [
            "app.bsky.feed.post",
            "app.bsky.graph.follow",
            "app.bsky.graph.block",
        ]
        .map(str::to_owned),
    );
    let mut selected = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !selected.insert(id.clone()) {
            continue;
        }
        let (_, document) = available.get(&id).unwrap();
        collect_references(document, &id, &mut pending);
    }
    assert_eq!(selected.len(), 57);
    let sources: Vec<_> = selected
        .into_iter()
        .map(|id| available.get(&id).unwrap().0.clone())
        .collect();
    let translated = translate("product", "1", &sources, &support::profile()).unwrap();
    assert_eq!(translated.library.groups.len(), 57);
    check_source_origins(&translated, &sources, "product");
    necoherence::signature_admission::check_type_signatures(&translated.library).unwrap();
    let mut reversed_sources = sources.clone();
    reversed_sources.reverse();
    let reversed = translate("product", "1", &reversed_sources, &support::profile()).unwrap();
    assert_eq!(translated.library, reversed.library);
    assert_eq!(translated.type_ids, reversed.type_ids);
}

fn collect_references(value: &serde_json::Value, document: &str, pending: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(members) => {
            let mut references = Vec::new();
            if members.get("type").and_then(serde_json::Value::as_str) == Some("ref") {
                references.push(
                    members
                        .get("ref")
                        .and_then(serde_json::Value::as_str)
                        .unwrap(),
                );
            }
            if members.get("type").and_then(serde_json::Value::as_str) == Some("union") {
                references.extend(
                    members
                        .get("refs")
                        .and_then(serde_json::Value::as_array)
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap()),
                );
            }
            for reference in references {
                let nsid = reference.split('#').next().unwrap();
                pending.push(if nsid.is_empty() {
                    document.to_owned()
                } else {
                    nsid.to_owned()
                });
            }
            for child in members.values() {
                collect_references(child, document, pending);
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                collect_references(child, document, pending);
            }
        }
        _ => {}
    }
}
