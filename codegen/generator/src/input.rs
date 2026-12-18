use crate::failure::{Condition, Failure, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path},
};

#[derive(Debug, Deserialize)]
pub struct FileIdentity {
    #[serde(alias = "id")]
    pub identity: String,
    pub kind: String,
    pub repository: String,
    pub revision: String,
    pub path: String,
    pub cache: String,
    pub bytes: usize,
    pub sha256: String,
    pub git_blob_sha1: String,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    schema: String,
    files: Vec<FileIdentity>,
}

#[derive(Debug, Deserialize, PartialEq)]
pub struct Operation {
    pub operation_identity: String,
    pub source_identity: String,
    pub sdk_selected: bool,
    pub disposition: String,
}

#[derive(Debug, Deserialize)]
struct Selection {
    schema: String,
    operations: Vec<Operation>,
    product_operations: Value,
}

#[derive(Debug, Deserialize)]
struct Pins {
    source_manifest_sha256: String,
    protocol_manifest_sha256: String,
    selection_sha256: String,
    sdk_selection: String,
}

pub struct Document {
    pub source: FileIdentity,
    pub value: Value,
    pub utf8: String,
}

pub struct VerifiedInput {
    pub documents: BTreeMap<String, Document>,
    pub operations: Vec<Operation>,
    pub index_candidates: Value,
    pub sdk_selection_bytes: Vec<u8>,
    pub product_manifest: Value,
    pub report: Value,
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|error| {
        Failure::new(
            path.display().to_string(),
            Condition::Read,
            "readable file",
            "read error",
        )
        .with_source(error)
    })
}

pub fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8], identity: &str) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|error| {
        Failure::new(identity, Condition::Json, "valid JSON", "invalid JSON").with_source(error)
    })
}

pub fn digest(bytes: &[u8], blob: bool) -> String {
    if blob {
        let mut hasher = Sha1::new();
        hasher.update(format!("blob {}\0", bytes.len()).as_bytes());
        hasher.update(bytes);
        format!("{:x}", hasher.finalize())
    } else {
        format!("{:x}", Sha256::digest(bytes))
    }
}

pub fn safe_path(root: &Path, relative: &str, identity: &str) -> Result<std::path::PathBuf> {
    let path = Path::new(relative);
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
        || relative.contains('\\')
    {
        return Err(Failure::new(
            identity,
            Condition::PathEscape,
            "relative path within input root",
            relative,
        ));
    }
    let root = fs::canonicalize(root).map_err(|error| {
        Failure::new(identity, Condition::Read, "input root", "read error").with_source(error)
    })?;
    let candidate = root.join(path);
    let resolved = fs::canonicalize(&candidate).map_err(|error| {
        Failure::new(identity, Condition::Read, "cached file", "read error").with_source(error)
    })?;
    if !resolved.starts_with(&root) {
        return Err(Failure::new(
            identity,
            Condition::PathEscape,
            root.display().to_string(),
            resolved.display().to_string(),
        ));
    }
    Ok(candidate)
}

fn require(identity: &str, condition: Condition, expected: &str, observed: &str) -> Result<()> {
    if expected == observed {
        Ok(())
    } else {
        Err(Failure::new(identity, condition, expected, observed))
    }
}

fn read_manifest(root: &Path, schema: &str, expected_digest: &str) -> Result<(Manifest, String)> {
    let manifest_path = root.join("source-manifest.json");
    let bytes = read(&manifest_path)?;
    let observed_digest = digest(&bytes, false);
    require(
        &manifest_path.display().to_string(),
        Condition::ManifestDigestMismatch,
        expected_digest,
        &observed_digest,
    )?;
    let manifest: Manifest = parse(&bytes, "source-manifest")?;
    require(
        "source-manifest",
        Condition::Schema,
        schema,
        &manifest.schema,
    )?;
    Ok((manifest, observed_digest))
}

fn validate_manifest(
    root: &Path,
    manifest: Manifest,
    observed_digest: &str,
    documents: &mut BTreeMap<String, Document>,
) -> Result<Value> {
    let mut rows = BTreeMap::new();
    for row in manifest.files {
        if rows.contains_key(&row.identity) {
            return Err(Failure::new(
                &row.identity,
                Condition::DuplicateIdentity,
                "one source identity",
                "duplicate",
            ));
        }
        rows.insert(row.identity.clone(), row);
    }
    let mut checked = Vec::with_capacity(rows.len());
    for row in rows.into_values() {
        for value in [&row.path, &row.cache] {
            if Path::new(value)
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
                || value.contains('\\')
            {
                return Err(Failure::new(
                    &row.identity,
                    Condition::PathEscape,
                    "safe relative path",
                    value.as_str(),
                ));
            }
        }
        let payload = read(&safe_path(root, &row.cache, &row.identity)?)?;
        if payload.len() != row.bytes {
            return Err(Failure::new(
                &row.identity,
                Condition::BytesMismatch,
                json!(row.bytes),
                json!(payload.len()),
            ));
        }
        require(
            &row.identity,
            Condition::Sha256Mismatch,
            &row.sha256,
            &digest(&payload, false),
        )?;
        require(
            &row.identity,
            Condition::GitBlobMismatch,
            &row.git_blob_sha1,
            &digest(&payload, true),
        )?;
        checked.push(json!({"identity":row.identity,"kind":row.kind,"repository":row.repository,"revision":row.revision,"path":row.path,"cache":row.cache,"bytes":row.bytes,"sha256":row.sha256,"git_blob_sha1":row.git_blob_sha1}));
        if row.kind == "lexicon" {
            let value: Value = parse(&payload, &row.identity)?;
            if value.get("id").and_then(Value::as_str) != Some(&row.identity)
                || value.get("lexicon").is_none_or(|v| *v != 1)
                || !value
                    .get("defs")
                    .and_then(Value::as_object)
                    .is_some_and(|defs| !defs.is_empty())
            {
                return Err(Failure::new(
                    &row.identity,
                    Condition::DocumentIdentity,
                    "matching Lexicon v1 document",
                    value,
                ));
            }
            let utf8 = String::from_utf8(payload).map_err(|error| {
                Failure::new(
                    &row.identity,
                    Condition::Json,
                    "UTF-8 declaration",
                    "invalid UTF-8",
                )
                .with_source(error)
            })?;
            documents.insert(
                row.identity.clone(),
                Document {
                    source: row,
                    value,
                    utf8,
                },
            );
        }
    }
    Ok(json!({"manifest_sha256":observed_digest,"files":checked}))
}

pub fn verify(
    source: &Path,
    protocol_source: &Path,
    permission_source: &Path,
) -> Result<VerifiedInput> {
    let pins: Pins = parse(
        include_bytes!("../declarations/inputs.json"),
        "pinned inputs",
    )?;
    let mut documents = BTreeMap::new();
    let selection_bytes = read(&source.join("selection.json"))?;
    require(
        "selection",
        Condition::SelectionMismatch,
        &pins.selection_sha256,
        &digest(&selection_bytes, false),
    )?;
    let (source_manifest, source_digest) = read_manifest(
        source,
        "atproto-030a-sources@1",
        &pins.source_manifest_sha256,
    )?;
    let (protocol_manifest, protocol_digest) = read_manifest(
        protocol_source,
        "atproto-protocol-source-manifest@1",
        &pins.protocol_manifest_sha256,
    )?;
    let product_manifest = verify_product_manifest(permission_source)?;
    for (identity, path) in [
        ("030a-source-manifest", source.join("source-manifest.json")),
        (
            "030b-source-manifest",
            protocol_source.join("source-manifest.json"),
        ),
        ("030a-selection", source.join("selection.json")),
    ] {
        validate_inherited(&product_manifest, identity, &read(&path)?)?;
    }
    let selection: Selection = parse(&selection_bytes, "selection")?;
    require(
        "selection",
        Condition::Schema,
        "atproto-030a-selection@1",
        &selection.schema,
    )?;
    let mut operations = BTreeMap::new();
    for operation in selection.operations {
        if operations.contains_key(&operation.operation_identity) {
            return Err(Failure::new(
                &operation.operation_identity,
                Condition::DuplicateIdentity,
                "one operation identity",
                "duplicate",
            ));
        }
        operations.insert(operation.operation_identity.clone(), operation);
    }
    let source_report = validate_manifest(source, source_manifest, &source_digest, &mut documents)?;
    let protocol_report = validate_manifest(
        protocol_source,
        protocol_manifest,
        &protocol_digest,
        &mut documents,
    )?;
    let sdk_bytes = read(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("declarations")
            .join(&pins.sdk_selection),
    )?;
    let sdk: Value = parse(&sdk_bytes, "SDK selection")?;
    require(
        "SDK selection",
        Condition::Schema,
        "atproto-sdk-selection@1",
        sdk.get("schema").and_then(Value::as_str).unwrap_or(""),
    )?;
    let selected = sdk
        .get("operations")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Failure::new(
                "SDK selection",
                Condition::Schema,
                "operations array",
                "absent",
            )
        })?;
    let selected_identities: std::collections::BTreeSet<_> = selected
        .iter()
        .filter_map(|row| row.get("identity").and_then(Value::as_str))
        .collect();
    if selected_identities.len() != selected.len() {
        return Err(Failure::new(
            "SDK selection",
            Condition::DuplicateIdentity,
            "unique operation identities",
            "duplicate",
        ));
    }
    for operation in operations.values_mut() {
        operation.sdk_selected = selected_identities
            .contains(operation.operation_identity.as_str())
            || sdk
                .get("subscription")
                .and_then(|sub| sub.get("identity"))
                .and_then(Value::as_str)
                == Some(operation.operation_identity.as_str());
        if operation.sdk_selected {
            operation.disposition = "selected".into();
        }
    }
    for row in selected {
        let identity = row.get("identity").and_then(Value::as_str).ok_or_else(|| {
            Failure::new("SDK selection", Condition::Schema, "identity", "absent")
        })?;
        let document = documents.get(identity).ok_or_else(|| {
            Failure::new(
                identity,
                Condition::MissingIdentity,
                "Lexicon source",
                "absent",
            )
        })?;
        for (key, expected) in [
            ("repository", document.source.repository.as_str()),
            ("revision", document.source.revision.as_str()),
            ("path", document.source.path.as_str()),
            ("sha256", document.source.sha256.as_str()),
        ] {
            require(
                identity,
                Condition::DocumentIdentity,
                expected,
                row.get("source")
                    .and_then(|src| src.get(key))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )?;
        }
        if !operations.contains_key(identity) {
            return Err(Failure::new(
                identity,
                Condition::MissingIdentity,
                "source operation",
                "absent",
            ));
        }
    }
    for extension in sdk
        .get("extensions")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Failure::new(
                "SDK selection",
                Condition::Schema,
                "extensions array",
                "absent",
            )
        })?
    {
        let identity = extension
            .get("identity")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Failure::new("SDK extension", Condition::Schema, "identity", "absent")
            })?;
        let source = extension.get("source").unwrap_or(&Value::Null);
        let file: FileIdentity = parse(
            &serde_json::to_vec(&json!({
                "identity": identity, "kind": "lexicon", "repository": source.get("repository"),
                "revision": source.get("revision"), "path": source.get("path"), "cache": source.get("path"),
                "bytes": source.get("bytes"), "sha256": source.get("sha256"), "git_blob_sha1": source.get("git_blob_sha1")
            }))
            .map_err(|error| {
                Failure::new(identity, Condition::Json, "source identity", "invalid JSON")
                    .with_source(error)
            })?,
            identity,
        )?;
        let utf8 = extension
            .get("utf8")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Failure::new(identity, Condition::Schema, "exact source bytes", "absent")
            })?
            .to_owned();
        validate_payload(identity, source, utf8.as_bytes(), true)?;
        let value: Value = parse(utf8.as_bytes(), identity)?;
        if value.get("id").and_then(Value::as_str) != Some(identity)
            || value.get("lexicon").is_none_or(|v| *v != 1)
        {
            return Err(Failure::new(
                identity,
                Condition::DocumentIdentity,
                "matching Lexicon v1 document",
                value,
            ));
        }
        if documents
            .insert(
                identity.into(),
                Document {
                    source: file,
                    value,
                    utf8,
                },
            )
            .is_some()
        {
            return Err(Failure::new(
                identity,
                Condition::DuplicateIdentity,
                "one extension source",
                "duplicate",
            ));
        }
    }
    let report = json!({
        "status":"verified","selection_sha256":pins.selection_sha256,
        "sdk_selection_sha256":digest(&sdk_bytes,false),"source_extensions":sdk.get("extensions").and_then(Value::as_array).map(|rows| rows.iter().map(|row| json!({"identity":row.get("identity"),"source":row.get("source")})).collect::<Vec<_>>()),
        "source":source_report,"protocol_source":protocol_report,"lexicon_documents":documents.len(),
        "signature_source_manifest_sha256":digest(&read(&permission_source.join("source-manifest.json"))?,false),
        "permission_source":product_manifest.get("files").and_then(Value::as_array).and_then(|rows|rows.iter().find(|row|row.get("id").and_then(Value::as_str)==Some("website:permission"))),
        "corpus_manifest":product_manifest.get("corpus_manifest"),
        "document_policy":product_manifest.get("document_policy"),
        "external_condition_policy":product_manifest.get("external_condition_policy")
    });
    Ok(VerifiedInput {
        documents,
        operations: operations.into_values().collect(),
        index_candidates: selection.product_operations,
        sdk_selection_bytes: sdk_bytes,
        product_manifest,
        report,
    })
}

pub fn verify_product_manifest(root: &Path) -> Result<Value> {
    let bytes = read(&root.join("source-manifest.json"))?;
    require(
        "signature source manifest",
        Condition::ManifestDigestMismatch,
        "ec91d57a8fcd51d19cedc540921a92520cf37909e8bd62a7e0e0040e570c434e",
        &digest(&bytes, false),
    )?;
    let manifest: Value = parse(&bytes, "signature source manifest")?;
    require(
        "signature source manifest",
        Condition::Schema,
        "atproto-031-source-manifest@1",
        manifest.get("schema").and_then(Value::as_str).unwrap_or(""),
    )?;
    let files_value = manifest.get("files").unwrap_or(&Value::Null);
    let rows = files_value.as_array().ok_or_else(|| {
        Failure::new(
            "files",
            Condition::Schema,
            "source rows",
            files_value.clone(),
        )
    })?;
    let permissions: Vec<_> = rows
        .iter()
        .filter(|row| row.get("id").and_then(Value::as_str) == Some("website:permission"))
        .collect();
    let [permission] = permissions.as_slice() else {
        return Err(Failure::new(
            "permission",
            Condition::MissingIdentity,
            "one source row",
            json!(permissions.len()),
        ));
    };
    validate_cached(root, permission, true)?;
    validate_cached(
        root,
        manifest.get("corpus_manifest").unwrap_or(&Value::Null),
        false,
    )?;
    for policy in ["document_policy", "external_condition_policy"] {
        validate_cached(root, manifest.get(policy).unwrap_or(&Value::Null), false)?;
    }
    Ok(manifest)
}

fn validate_cached(root: &Path, row: &Value, blob: bool) -> Result<()> {
    let cache = row.get("cache").and_then(Value::as_str).ok_or_else(|| {
        Failure::new(
            "cache",
            Condition::Schema,
            "relative cache path",
            row.clone(),
        )
    })?;
    let payload = read(&safe_path(root, cache, cache)?)?;
    validate_payload(cache, row, &payload, blob)
}

fn validate_payload(identity: &str, row: &Value, bytes: &[u8], blob: bool) -> Result<()> {
    let expected_bytes = row.get("bytes").unwrap_or(&Value::Null);
    if expected_bytes.as_u64() != Some(bytes.len() as u64) {
        return Err(Failure::new(
            identity,
            Condition::BytesMismatch,
            expected_bytes.clone(),
            json!(bytes.len()),
        ));
    }
    require(
        identity,
        Condition::Sha256Mismatch,
        row.get("sha256").and_then(Value::as_str).unwrap_or(""),
        &digest(bytes, false),
    )?;
    if blob {
        require(
            identity,
            Condition::GitBlobMismatch,
            row.get("git_blob_sha1")
                .and_then(Value::as_str)
                .unwrap_or(""),
            &digest(bytes, true),
        )?;
    }
    Ok(())
}

pub fn inherited_source(
    manifest: &Value,
    identity: &str,
) -> Result<necoherence::semantic_types::SourceIdentity> {
    let row = inherited_row(manifest, identity)?;
    let string = |key: &str| {
        let field = row.get(key).unwrap_or(&Value::Null);
        field.as_str().map(str::to_owned).ok_or_else(|| {
            Failure::new(
                identity,
                Condition::Schema,
                format!("string {key}"),
                field.clone(),
            )
        })
    };
    Ok(necoherence::semantic_types::SourceIdentity {
        repository: string("repository")?,
        revision: string("revision")?,
        path: string("path")?,
        content_digest: string("sha256")?,
    })
}

pub fn inherited_path(manifest: &Value, identity: &str) -> Result<Value> {
    let row = inherited_row(manifest, identity)?;
    let string = |key: &str| {
        let field = row.get(key).unwrap_or(&Value::Null);
        field.as_str().ok_or_else(|| {
            Failure::new(
                identity,
                Condition::Schema,
                format!("string {key}"),
                field.clone(),
            )
        })
    };
    Ok(json!({"path": format!("codegen/inputs/{}", string("path")?), "sha256": string("sha256")?}))
}

fn inherited_row<'a>(manifest: &'a Value, identity: &str) -> Result<&'a Value> {
    let rows = manifest
        .get("inherited_inputs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Failure::new(
                identity,
                Condition::Schema,
                "inherited inputs",
                manifest.clone(),
            )
        })?;
    let found: Vec<_> = rows
        .iter()
        .filter(|row| row.get("id").and_then(Value::as_str) == Some(identity))
        .collect();
    let [row] = found.as_slice() else {
        return Err(Failure::new(
            identity,
            Condition::MissingIdentity,
            "one inherited row",
            json!(found.len()),
        ));
    };
    Ok(row)
}

pub fn validate_inherited(manifest: &Value, identity: &str, bytes: &[u8]) -> Result<()> {
    let row = inherited_row(manifest, identity)?;
    validate_payload(
        identity,
        row,
        bytes,
        row.get("repository").is_some_and(Value::is_string),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn generator_json_failure_keeps_serde_source() {
        let failure = parse::<Value>(b"{not valid json", "test input").unwrap_err();
        assert!(matches!(failure.condition, Condition::Json));
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }
}
