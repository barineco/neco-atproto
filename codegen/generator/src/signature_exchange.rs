use crate::{
    closure::Closure,
    failure::{Condition, Failure, Result},
    input::{self, VerifiedInput},
    preset::AdmittedPreset,
};
use neco_atproto_adapter as adapter;
use necoherence::{
    semantic_exchange as wire, semantic_types::SourceIdentity, signature_admission as admission,
    type_signatures::*,
};
use necoherence_generator::{
    materialization::MaterializationDemand,
    renderer::{self, JavaTarget, RenderOptions, Target},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) fn failed(error: impl std::fmt::Debug) -> Failure {
    Failure::new(
        "type signatures",
        Condition::Exchange,
        "checked signature exchange",
        format!("{error:?}"),
    )
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    let field = value.get(key).unwrap_or(&Value::Null);
    field
        .as_str()
        .ok_or_else(|| Failure::new(key, Condition::Schema, "string", field.clone()))
}
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}
fn canonical_wire(text: &str) -> Result<Vec<u8>> {
    Ok(canonical_bytes(&input::parse(
        text.as_bytes(),
        "signature wire",
    )?))
}

pub struct ProductSignature {
    pub basis: SignatureGenerationBasis,
    pub exchange: SignatureGenerationInput,
    pub signature_library: TypeSignatureLibrary,
    pub adapter_library: adapter::AtAdapterLibrary,
    pub source_manifest: Value,
    pub counts: Value,
}
impl ProductSignature {
    pub fn signature_bytes(&self) -> Result<Vec<u8>> {
        canonical_wire(&wire::encode_type_signatures(&self.signature_library).map_err(failed)?)
    }
    pub fn adapter_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_bytes(
            &serde_json::to_value(&self.adapter_library).map_err(failed)?,
        ))
    }
    pub fn expected_basis(&self) -> ExpectedSignatureBasis {
        ExpectedSignatureBasis::of_input(&self.exchange)
    }
    pub fn basis_bytes(&self) -> Result<Vec<u8>> {
        canonical_wire(&wire::encode_signature_basis(&self.basis).map_err(failed)?)
    }
    pub fn expected_basis_bytes(&self) -> Result<Vec<u8>> {
        canonical_wire(
            &wire::encode_expected_signature_basis(&self.expected_basis()).map_err(failed)?,
        )
    }
    pub fn exchange_bytes(&self) -> Result<Vec<u8>> {
        canonical_wire(&wire::encode_signature_generation(&self.exchange).map_err(failed)?)
    }
    pub fn report(&self) -> Result<Value> {
        Ok(
            json!({"status":"translated","counts":self.counts,"entrypoints":self.exchange.entrypoints.iter().map(|e|json!({"identity":e.identity,"definition":e.definition})).collect::<Vec<_>>(),"digests":{
            "signature_library_sha256":input::digest(&self.signature_bytes()?,false),
            "adapter_library_sha256":input::digest(&self.adapter_bytes()?,false),
            "basis_sha256":input::digest(&self.basis_bytes()?,false),
            "expected_basis_sha256":input::digest(&self.expected_basis_bytes()?,false),
            "exchange_sha256":input::digest(&self.exchange_bytes()?,false),
            "graph_sha256":self.basis.graph_sha256,"provenance_sha256":self.basis.provenance_sha256,"metadata_sha256":self.basis.metadata_sha256,"entrypoints_sha256":self.basis.entrypoints_sha256,"problem_sha256":self.basis.problem_sha256,"observations_sha256":self.basis.observations_sha256
        },"source_manifest":self.source_manifest}),
        )
    }
    pub fn json(&self) -> Result<Value> {
        Ok(
            json!({"schema":"atproto-product-signature@1","signature_library":input::parse::<Value>(&self.signature_bytes()?,"signatures")?,"adapter_library":input::parse::<Value>(&self.adapter_bytes()?,"adapter")?,"basis":input::parse::<Value>(&self.basis_bytes()?,"basis")?,"expected_basis":input::parse::<Value>(&self.expected_basis_bytes()?,"expected_basis")?,"exchange":input::parse::<Value>(&self.exchange_bytes()?,"exchange")?,"report":self.report()?}),
        )
    }
    pub fn write(&self, output: &Path) -> Result<()> {
        self.write_with_demand(output, None)
    }
    pub fn write_with_demand(
        &self,
        output: &Path,
        demand: Option<&MaterializationDemand>,
    ) -> Result<()> {
        fs::create_dir_all(output).map_err(failed)?;
        let exchange_bytes = self.exchange_bytes()?;
        let exchange_text = std::str::from_utf8(&exchange_bytes).map_err(failed)?;
        let expected = self.expected_basis();
        let indices: Vec<(usize, &str)> = self
            .signature_library
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (index, node.id.as_str()))
            .collect();
        let options = RenderOptions {
            demand: demand.cloned(),
            graph_asset_name: "lexicon.graph.json.gz".into(),
        };
        let mut files: Vec<(&str, Vec<u8>)> = vec![
            ("signature-library.json", self.signature_bytes()?),
            ("adapter-library.json", self.adapter_bytes()?),
            ("basis.json", self.basis_bytes()?),
            ("expected-basis.json", self.expected_basis_bytes()?),
            ("exchange.json", exchange_bytes.clone()),
            ("report.json", canonical_bytes(&self.report()?)),
            (
                "rust-indices.json",
                serde_json::to_vec(&indices).map_err(failed)?,
            ),
        ];
        let mut shared_graph: Option<(Vec<u8>, String)> = None;
        for (filename, stub_filename, target) in [
            ("lexicon.rs", None, Target::Rust),
            ("lexicon.py", Some("lexicon.pyi"), Target::Python),
            (
                "lexicon.js",
                Some("lexicon.d.ts"),
                Target::TypeScript {
                    runtime_module: "necoherence".into(),
                },
            ),
            ("lexicon.gleam", None, Target::Gleam),
            (
                "Lexicon.java",
                None,
                Target::Java(JavaTarget {
                    package_name: "neco.atproto.lexicon".into(),
                    class_name: "Lexicon".into(),
                }),
            ),
        ] {
            let rendered =
                renderer::render_signature_exchange(&target, &expected, exchange_text, &options)
                    .map_err(|err| failed(format!("{filename}: {err:?}")))?;
            if let Some((ref existing, ref existing_sha)) = shared_graph {
                if existing_sha != &rendered.compressed_graph_sha256
                    || existing != &rendered.compressed_graph
                {
                    return Err(failed(format!(
                        "{filename}: compressed graph asset differs across targets"
                    )));
                }
            } else {
                shared_graph = Some((
                    rendered.compressed_graph.clone(),
                    rendered.compressed_graph_sha256.clone(),
                ));
            }
            files.push((filename, rendered.primary_source.into_bytes()));
            if let (Some(stub_name), Some(stub_text)) = (stub_filename, rendered.type_stub) {
                files.push((stub_name, stub_text.into_bytes()));
            }
        }
        if let Some((graph_bytes, graph_sha256)) = shared_graph {
            files.push(("lexicon.graph.json.gz", graph_bytes));
            files.push((
                "graph-asset.json",
                canonical_bytes(&json!({
                    "name": options.graph_asset_name,
                    "sha256": graph_sha256,
                })),
            ));
        }
        for (name, bytes) in files {
            fs::write(output.join(name), bytes).map_err(|e| {
                Failure::new(name, Condition::Write, "writable output", "write error")
                    .with_source(e)
            })?;
        }
        Ok(())
    }
}

pub fn build_product(
    verified: &VerifiedInput,
    closure: &Closure,
    declaration_path: &Path,
    preset: &AdmittedPreset,
) -> Result<ProductSignature> {
    let identity_rules = verified
        .product_manifest
        .get("identity_rules")
        .unwrap_or(&Value::Null);
    let library_identity = text(identity_rules, "product_library_identity")?;
    let library_revision = text(identity_rules, "product_revision")?;
    if !closure.unresolved.is_empty() {
        return Err(Failure::new(
            "closure",
            Condition::MissingIdentity,
            "resolved closure",
            json!(closure.unresolved),
        ));
    }
    let mut documents = Vec::with_capacity(closure.documents.len() + 1);
    let mut source_manifest = Vec::new();
    for identity in &closure.documents {
        let document = verified.documents.get(identity).ok_or_else(|| {
            Failure::new(
                identity,
                Condition::MissingIdentity,
                "verified document",
                "absent",
            )
        })?;
        let source = &document.source;
        documents.push(adapter::SourceDocument {
            repository: source.repository.clone(),
            revision: source.revision.clone(),
            path: source.path.clone(),
            content_digest: source.sha256.clone(),
            expected_identity: identity.clone(),
            bytes: document.utf8.as_bytes().to_vec(),
        });
        source_manifest.push(json!({"document_id":identity,"source_kind":"lexicon","repository":source.repository,"revision":source.revision,"path":source.path,"content_digest":source.sha256}));
    }
    let manifest_bytes = input::read(&declaration_path.with_file_name("manifest.json"))?;
    let manifest: Value = input::parse(&manifest_bytes, "product declaration manifest")?;
    let schema = manifest.get("schema").unwrap_or(&Value::Null);
    if schema != "lexicon-product-declarations@1" {
        return Err(Failure::new(
            "declaration manifest",
            Condition::Schema,
            "lexicon-product-declarations@1",
            schema.clone(),
        ));
    }
    let bytes = input::read(declaration_path)?;
    let declaration: Value = input::parse(&bytes, "product declaration")?;
    let identity = text(&declaration, "id")?;
    let filename = declaration_path
        .file_name()
        .and_then(|f| f.to_str())
        .ok_or_else(|| failed("UTF-8 declaration filename"))?;
    let rows = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("declaration rows"))?;
    let matches: Vec<_> = rows
        .iter()
        .filter(|r| r.get("path").and_then(Value::as_str) == Some(filename))
        .collect();
    let [metadata] = matches.as_slice() else {
        return Err(Failure::new(
            filename,
            Condition::MissingIdentity,
            "one declaration row",
            json!(matches.len()),
        ));
    };
    if metadata.get("document_id").and_then(Value::as_str) != Some(identity)
        || metadata.get("source_kind").and_then(Value::as_str) != Some("product-declaration")
    {
        return Err(Failure::new(
            identity,
            Condition::DocumentIdentity,
            "matching product identity and kind",
            (*metadata).clone(),
        ));
    }
    let digest = input::digest(&bytes, false);
    let expected_sha = metadata.get("sha256").unwrap_or(&Value::Null);
    if expected_sha != &digest {
        return Err(Failure::new(
            identity,
            Condition::Sha256Mismatch,
            expected_sha.clone(),
            digest,
        ));
    }
    input::validate_inherited(&verified.product_manifest, "product-xrpc", &bytes)?;
    let declaration_source = input::inherited_source(&verified.product_manifest, "product-xrpc")?;
    documents.push(adapter::SourceDocument {
        repository: declaration_source.repository.clone(),
        revision: declaration_source.revision.clone(),
        path: declaration_source.path.clone(),
        content_digest: declaration_source.content_digest.clone(),
        expected_identity: identity.into(),
        bytes,
    });
    source_manifest.push(json!({"document_id":identity,"source_kind":"product-declaration","source":sources_json(&declaration_source),"metadata":metadata}));
    let external_conditions = manifest.get("external_conditions").unwrap_or(&Value::Null);
    let external_path = input::safe_path(
        declaration_path
            .parent()
            .ok_or_else(|| failed("declaration directory"))?,
        text(external_conditions, "path")?,
        "external conditions",
    )?;
    let external_bytes = input::read(&external_path)?;
    let external = adapter::decode_external_declarations(&external_bytes).map_err(failed)?;
    let catalog_source = external_conditions
        .get("source_reference")
        .unwrap_or(&Value::Null);
    if !external
        .sources
        .iter()
        .any(|s| sources_json(s) == *catalog_source)
    {
        return Err(Failure::new(
            "external conditions",
            Condition::DocumentIdentity,
            "manifest source reference",
            catalog_source.clone(),
        ));
    }
    for source in &external.sources {
        let bound = [
            verified.report.get("source").and_then(|s| s.get("files")),
            verified
                .report
                .get("protocol_source")
                .and_then(|s| s.get("files")),
        ]
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .any(|r| {
            r.get("repository").and_then(Value::as_str) == Some(source.repository.as_str())
                && r.get("revision").and_then(Value::as_str) == Some(source.revision.as_str())
                && r.get("path").and_then(Value::as_str) == Some(source.path.as_str())
                && r.get("sha256").and_then(Value::as_str) == Some(source.content_digest.as_str())
        });
        if !bound {
            return Err(Failure::new(
                &source.path,
                Condition::MissingIdentity,
                "verified external specification source",
                sources_json(source),
            ));
        }
    }
    let auth_source = SourceIdentity {
        repository: "barineco/neco-atproto".into(),
        revision: library_revision.into(),
        path: "codegen/generator/declarations/sdk-selection.json".into(),
        content_digest: input::digest(&verified.sdk_selection_bytes, false),
    };
    let auth_basis = adapter::sdk_selection_auth_basis(&verified.sdk_selection_bytes, &auth_source)
        .map_err(failed)?;
    let mut translation = adapter::translate(
        library_identity,
        library_revision,
        &documents,
        preset.profile(),
    )
    .map_err(failed)?;
    let error_definition = adapter::identity::definition_id(identity, "errorBody");
    let error_body = translation
        .definition_types
        .iter()
        .find(|d| d.definition == error_definition)
        .and_then(|d| d.root.clone())
        .ok_or_else(|| {
            Failure::new(
                &error_definition,
                Condition::MissingIdentity,
                "error body value definition",
                "absent",
            )
        })?;
    for source in external.sources.iter().chain([&auth_source]) {
        if !translation.library.sources.contains(source) {
            translation.library.sources.push(source.clone());
        }
    }
    let constraints =
        adapter::load_product_constraints(&manifest_bytes, &translation.library).map_err(failed)?;
    let entrypoints: Vec<_> = translation
        .entrypoint_candidates
        .iter()
        .filter(|e| e.generate_entrypoint)
        .map(|e| SignatureEntrypoint {
            identity: e.identity.clone(),
            definition: e.definition.clone(),
        })
        .collect();
    let (signature_library, adapter_library) = adapter::assemble_adapter(
        translation,
        adapter::AdapterInputs {
            error_body: Some(error_body),
            auth_basis,
            external,
            constraints,
        },
    )
    .map_err(failed)?;
    let counts = json!({
        "closure_documents": closure.documents.len(),
        "product_documents": documents.len(),
        "primary_definitions": signature_library.definitions.len(),
        "group_members": signature_library.groups.iter().map(|g|g.members.len()).sum::<usize>(),
        "groups": signature_library.groups.len(),
        "types": signature_library.nodes.len(),
        "sources": signature_library.sources.len(),
        "entrypoints": entrypoints.len(),
        "operations": adapter_library.operations.len(),
        "subscriptions": adapter_library.subscriptions.len(),
        "selected_operations": adapter_library.operations.len() + adapter_library.subscriptions.len(),
        "external_outcomes": adapter_library.operations.iter().map(|o|o.external_outcomes.len()).sum::<usize>()
    });
    let selected_finite: std::collections::BTreeSet<_> = verified
        .operations
        .iter()
        .filter(|operation| {
            operation.sdk_selected
                && operation.operation_identity != "com.atproto.sync.subscribeRepos"
        })
        .map(|operation| operation.operation_identity.as_str())
        .collect();
    let generated_finite: std::collections::BTreeSet<_> = adapter_library
        .operations
        .iter()
        .map(|operation| operation.identity.as_str())
        .collect();
    if generated_finite != selected_finite {
        return Err(Failure::new(
            "product denominator",
            Condition::Schema,
            json!({"finite_operations":selected_finite}),
            counts,
        ));
    }
    check_library(&signature_library).map_err(failed)?;
    admission::check_type_signatures(&signature_library).map_err(failed)?;
    let basis =
        admission::signature_basis(&signature_library, None, &entrypoints).map_err(failed)?;
    let exchange =
        admission::assemble_signature_generation(signature_library.clone(), None, entrypoints)
            .map_err(failed)?;
    let encoded = wire::encode_signature_generation(&exchange).map_err(failed)?;
    let decoded = wire::decode_signature_generation(&encoded).map_err(failed)?;
    let expected_basis = ExpectedSignatureBasis::of_input(&exchange);
    admission::admit_signature_generation(&expected_basis, decoded).map_err(failed)?;
    let resolved_sources: Vec<_> = signature_library.sources.iter().map(sources_json).collect();
    Ok(ProductSignature {
        basis,
        exchange,
        signature_library,
        adapter_library,
        source_manifest: json!({"documents":source_manifest,"resolved_sources":resolved_sources,"input":verified.report,"identity_rules":identity_rules,"closure":closure.report(),"selection":input::inherited_path(&verified.product_manifest, "030a-selection")?,"sdk_selection":sources_json(&auth_source),"declaration_manifest_sha256":input::digest(&manifest_bytes,false),"external_sha256":input::digest(&external_bytes,false),"preset":{"path":"codegen/inputs/profile/atproto-data-model/profile.json","trusted_bytes_sha256":input::digest(&preset.selection().trusted_bytes,false),"profile_ref":{"identity":preset.profile().reference.identity,"revision":preset.profile().reference.revision,"content_digest":preset.profile().reference.content_digest},"source_refs":preset.profile().source_refs.iter().map(sources_json).collect::<Vec<_>>()}}),
        counts,
    })
}
fn sources_json(source: &SourceIdentity) -> Value {
    json!({"repository":source.repository,"revision":source.revision,"path":source.path,"content_digest":source.content_digest})
}

pub fn declaration_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../declarations/xrpc.json")
}
