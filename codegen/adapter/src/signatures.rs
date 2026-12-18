use crate::{
    document::{
        self, DefinitionKind, ParsedDefinition, ParsedDocument, SemanticIssue, SemanticStatus,
        SourceDocument, UnsupportedAttribute,
    },
    failure::{AdapterFailure, Condition, Phase, Result},
    identity::{child_pointer, definition_id, type_id, valid_nsid},
    json::ExactJson,
    policy::TranslationPolicy,
};
use necoherence::{
    semantic_types::{
        BooleanSpec, BranchSelector, EffectPoint, FormatRule, FormatUse, IntegerSpec, LengthBound,
        LengthSpec, Origin, SealedLeaf, SealedRefinement, SourceIdentity, StringLengthUnit,
        StringSpec, UnknownKind,
    },
    type_signatures::*,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypeLocation {
    pub definition: DefinitionId,
    pub pointer: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionTypes {
    pub definition: DefinitionId,
    pub root: Option<TypeId>,
    pub parameters: Option<TypeId>,
    pub input: Option<TypeId>,
    pub output: Option<TypeId>,
    pub message: Option<TypeId>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrypointCandidate {
    pub identity: String,
    pub definition: DefinitionId,
    pub kind: DefinitionKind,
    pub generate_entrypoint: bool,
    pub generate_value_codec: bool,
}
#[derive(Debug, Clone, PartialEq)]
pub struct Translation {
    pub library: TypeSignatureLibrary,
    pub documents: Vec<ParsedDocument>,
    pub parsed_definitions: Vec<ParsedDefinition>,
    pub entrypoint_candidates: Vec<EntrypointCandidate>,
    pub type_ids: BTreeMap<TypeLocation, TypeId>,
    pub definition_types: Vec<DefinitionTypes>,
    pub pending: Vec<UnsupportedAttribute>,
    pub issues: Vec<SemanticIssue>,
}

pub fn translate(
    identity: &str,
    revision: &str,
    inputs: &[SourceDocument],
    profile: &ValueSemanticProfile,
) -> Result<Translation> {
    translate_with_policy(
        identity,
        revision,
        inputs,
        profile,
        &TranslationPolicy::strict(),
    )
}

pub fn translate_with_policy(
    identity: &str,
    revision: &str,
    inputs: &[SourceDocument],
    profile: &ValueSemanticProfile,
    policy: &TranslationPolicy,
) -> Result<Translation> {
    policy.validate(identity, inputs)?;
    let mut documents = document::parse_documents_with_policy(inputs, profile, policy)?;
    let mut parsed_definitions: Vec<_> = documents
        .iter()
        .flat_map(|d| d.definitions.iter().cloned())
        .collect();
    let definition_index = parsed_definitions
        .iter()
        .map(|d| (d.id.clone(), d))
        .collect();
    let mut builder = Builder {
        definition_index,
        nodes: BTreeMap::new(),
        type_ids: BTreeMap::new(),
        provenance: Vec::new(),
        annotations: Vec::new(),
    };
    let mut definitions = Vec::new();
    let mut definition_types = Vec::new();
    let mut candidates = Vec::new();
    let mut pending = Vec::new();
    let mut groups = Vec::new();
    let mut sources = Vec::new();
    for doc in &documents {
        sources.push(doc.source.clone());
        let target = AnnotationTarget::Group(doc.id.clone());
        builder.origin(target.clone(), &doc.source, "");
        for meta in &doc.metadata {
            builder.annotation(target.clone(), &meta.key, &meta.value);
        }
        for attr in &doc.unknown_attributes {
            builder.annotation(target.clone(), &attr.key, &attr.value);
        }
        pending.extend(doc.unknown_attributes.iter().cloned());
        groups.push(DefinitionGroup {
            id: doc.id.clone(),
            members: doc.definitions.iter().map(|d| d.id.clone()).collect(),
        });
        for def in &doc.definitions {
            let mut bindings = DefinitionTypes {
                definition: def.id.clone(),
                root: None,
                parameters: None,
                input: None,
                output: None,
                message: None,
            };
            let target = AnnotationTarget::Definition(def.id.clone());
            builder.origin(target.clone(), &def.source, &def.pointer);
            let shape = match def.kind {
                DefinitionKind::Token => SignatureDefinitionShape::Symbol(def.id.clone()),
                DefinitionKind::PermissionSet => {
                    let marker = builder.synthetic(def, &def.pointer, &def.pointer, Shape::Unit);
                    bindings.root = Some(marker.clone());
                    SignatureDefinitionShape::Value(marker)
                }
                DefinitionKind::Query
                | DefinitionKind::Procedure
                | DefinitionKind::Subscription => {
                    let parameters = builder.optional_schema(def, "parameters")?;
                    bindings.parameters = Some(parameters.clone());
                    if def.kind == DefinitionKind::Subscription {
                        let message = builder.body(def, "message")?;
                        bindings.message = Some(message.clone());
                        SignatureDefinitionShape::Message(message)
                    } else {
                        let input = builder.body(def, "input")?;
                        let output = builder.body(def, "output")?;
                        bindings.input = Some(input.clone());
                        bindings.output = Some(output.clone());
                        let output_origin = declared_pointer(def, "output");
                        let mut outcomes = vec![SignatureOutcome {
                            id: "success".to_owned(),
                            form: OutcomeForm::Success,
                            cause: OutcomeCause::ValueContract {
                                origin: origin(&def.source, &output_origin),
                            },
                            value_ports: vec![port("output", &output)],
                            produced_resources: Vec::new(),
                        }];
                        builder.origin(
                            AnnotationTarget::Outcome {
                                definition: def.id.clone(),
                                outcome: "success".to_owned(),
                            },
                            &def.source,
                            &output_origin,
                        );
                        if let Some(errors) = def.schema.get("errors").and_then(ExactJson::array) {
                            for (i, error) in errors.iter().enumerate() {
                                let pointer = child_pointer(
                                    &child_pointer(&def.pointer, "errors"),
                                    &i.to_string(),
                                );
                                let name = document::text(error, "name", &pointer)?;
                                let id = format!("error:{name}");
                                outcomes.push(SignatureOutcome {
                                    id: id.clone(),
                                    form: OutcomeForm::DeclaredFailure,
                                    cause: OutcomeCause::ValueContract {
                                        origin: origin(&def.source, &pointer),
                                    },
                                    value_ports: Vec::new(),
                                    produced_resources: Vec::new(),
                                });
                                builder.origin(
                                    AnnotationTarget::Outcome {
                                        definition: def.id.clone(),
                                        outcome: id,
                                    },
                                    &def.source,
                                    &pointer,
                                );
                            }
                        }
                        outcomes.sort_by(|a, b| a.id.cmp(&b.id));
                        SignatureDefinitionShape::Operation(OperationContract {
                            effect: EffectPoint::HttpRequestResponse,
                            inputs: vec![port("params", &parameters), port("input", &input)],
                            outcomes,
                        })
                    }
                }
                _ => {
                    let root = builder.schema(def, &def.schema, &def.pointer)?;
                    bindings.root = Some(root.clone());
                    SignatureDefinitionShape::Value(root)
                }
            };
            for meta in &def.metadata {
                builder.material_annotation(def, &meta.pointer, &meta.key, &meta.value)?;
            }
            for attr in &def.unknown_attributes {
                builder.material_annotation(def, &attr.pointer, &attr.key, &attr.value)?;
            }
            pending.extend(def.unknown_attributes.iter().cloned());
            let generate_entrypoint = def.kind != DefinitionKind::PermissionSet
                && def.semantic_status == SemanticStatus::Accepted;
            candidates.push(EntrypointCandidate {
                identity: def.id.clone(),
                definition: def.id.clone(),
                kind: def.kind,
                generate_entrypoint,
                generate_value_codec: matches!(
                    shape,
                    SignatureDefinitionShape::Value(_) | SignatureDefinitionShape::Message(_)
                ) && generate_entrypoint,
            });
            definitions.push(DefinitionInput {
                id: def.id.clone(),
                wire_identity: def.id.clone(),
                shape,
            });
            definition_types.push(bindings);
        }
    }
    builder.complete_unions()?;
    sources.sort_by(|a, b| {
        (&a.repository, &a.revision, &a.path, &a.content_digest).cmp(&(
            &b.repository,
            &b.revision,
            &b.path,
            &b.content_digest,
        ))
    });
    groups.sort_by(|a, b| a.id.cmp(&b.id));
    definitions.sort_by(|a, b| a.id.cmp(&b.id));
    definition_types.sort_by(|a, b| a.definition.cmp(&b.definition));
    candidates.sort_by(|a, b| a.definition.cmp(&b.definition));
    pending.sort_by(|a, b| (&a.target, &a.pointer).cmp(&(&b.target, &b.pointer)));
    builder.provenance.sort_by_key(|p| target_key(&p.target));
    builder
        .annotations
        .sort_by_key(|a| (target_key(&a.target), a.key.clone()));
    let library = TypeSignatureLibrary {
        schema: "ncoh-type-signatures@1".to_owned(),
        identity: identity.to_owned(),
        revision: revision.to_owned(),
        profile: profile.clone(),
        sources,
        provenance: builder.provenance,
        groups,
        annotations: builder.annotations,
        nodes: builder.nodes.into_values().collect(),
        definitions,
    };
    let type_ids = builder.type_ids;
    drop(builder.definition_index);
    let issues = parsed_definitions
        .iter()
        .flat_map(|d| d.issues.iter().cloned())
        .collect();
    propagate_pending(
        &library,
        &type_ids,
        &definition_types,
        &mut parsed_definitions,
        &mut documents,
        &mut candidates,
    );
    Ok(Translation {
        library,
        documents,
        parsed_definitions,
        entrypoint_candidates: candidates,
        type_ids,
        definition_types,
        pending,
        issues,
    })
}

fn propagate_pending(
    library: &TypeSignatureLibrary,
    type_ids: &BTreeMap<TypeLocation, TypeId>,
    bindings: &[DefinitionTypes],
    definitions: &mut [ParsedDefinition],
    documents: &mut [ParsedDocument],
    candidates: &mut [EntrypointCandidate],
) {
    let pending_definitions: BTreeSet<_> = definitions
        .iter()
        .filter(|d| d.semantic_status == SemanticStatus::Pending)
        .map(|d| d.id.clone())
        .collect();
    let pending_nodes: BTreeSet<_> = type_ids
        .iter()
        .filter(|(location, _)| pending_definitions.contains(&location.definition))
        .map(|(_, id)| id.clone())
        .collect();
    let nodes: BTreeMap<_, _> = library
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), &node.shape))
        .collect();
    let mut excluded = pending_definitions;
    for binding in bindings {
        let mut stack: Vec<&str> = [
            &binding.root,
            &binding.parameters,
            &binding.input,
            &binding.output,
            &binding.message,
        ]
        .into_iter()
        .filter_map(|v| v.as_deref())
        .collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if pending_nodes.contains(id) {
                excluded.insert(binding.definition.clone());
                break;
            }
            if let Some(shape) = nodes.get(id) {
                stack.extend(shape.references());
            }
        }
    }
    for definition in definitions.iter_mut().filter(|d| excluded.contains(&d.id)) {
        definition.semantic_status = SemanticStatus::Pending;
    }
    for document in documents {
        for definition in &mut document.definitions {
            if excluded.contains(&definition.id) {
                definition.semantic_status = SemanticStatus::Pending;
            }
        }
        if document
            .definitions
            .iter()
            .any(|d| d.semantic_status == SemanticStatus::Pending)
        {
            document.semantic_status = SemanticStatus::Pending;
        }
    }
    for candidate in candidates
        .iter_mut()
        .filter(|c| excluded.contains(&c.definition))
    {
        candidate.generate_entrypoint = false;
        candidate.generate_value_codec = false;
    }
}

fn origin(source: &SourceIdentity, pointer: &str) -> Origin {
    Origin {
        source: source.clone(),
        locator: vec![pointer.to_owned()],
    }
}
fn port(id: &str, type_id: &str) -> SignaturePort {
    SignaturePort {
        id: id.to_owned(),
        contract: SignatureSlot {
            type_id: type_id.to_owned(),
            required: true,
            nullable: false,
        },
    }
}
fn target_key(target: &AnnotationTarget) -> (u8, String, String) {
    match target {
        AnnotationTarget::Library => (0, String::new(), String::new()),
        AnnotationTarget::Group(id) => (1, id.clone(), String::new()),
        AnnotationTarget::Definition(id) => (2, id.clone(), String::new()),
        AnnotationTarget::Type(id) => (3, id.clone(), String::new()),
        AnnotationTarget::Outcome {
            definition,
            outcome,
        } => (4, definition.clone(), outcome.clone()),
    }
}
struct Builder<'a> {
    definition_index: BTreeMap<String, &'a ParsedDefinition>,
    nodes: BTreeMap<TypeId, TypeNodeInput>,
    type_ids: BTreeMap<TypeLocation, TypeId>,
    provenance: Vec<ProvenanceBinding>,
    annotations: Vec<Annotation>,
}
impl Builder<'_> {
    fn complete_unions(&mut self) -> Result<()> {
        let unions: Vec<_> = self
            .nodes
            .values()
            .filter_map(|node| match &node.shape {
                Shape::TaggedUnion(union) => Some((node.id.clone(), union.clone())),
                _ => None,
            })
            .collect();
        for (id, mut union) in unions {
            for branch in &mut union.branches {
                if branch.selector != BranchSelector::InternalTag {
                    continue;
                }
                let original = branch.target.clone();
                let Some(TypeNodeInput {
                    shape: Shape::Product(mut product),
                    ..
                }) = self.nodes.get(&original).cloned()
                else {
                    return Err(document::fail(
                        &id,
                        Condition::TypeContext,
                        "union target requires product",
                    ));
                };
                let variant = format!("{id}/$variant/{}", branch.wire_tag);
                let tag = format!("{variant}/$tag");
                product.fields.retain(|field| field.wire_name != "$type");
                product.fields.push(SignatureField {
                    wire_name: "$type".into(),
                    slot: SignatureSlot {
                        type_id: tag.clone(),
                        required: true,
                        nullable: false,
                    },
                });
                product.fields.sort_by(|a, b| a.wire_name.cmp(&b.wire_name));
                let origins = self.provenance.iter().find(|binding| matches!(&binding.target, AnnotationTarget::Type(target) if target == &original)).map(|binding| binding.origins.clone()).unwrap_or_default();
                for (node_id, shape) in [
                    (tag, tag_shape(&branch.wire_tag)),
                    (variant.clone(), Shape::Product(product)),
                ] {
                    self.nodes.insert(
                        node_id.clone(),
                        TypeNodeInput {
                            id: node_id.clone(),
                            shape,
                        },
                    );
                    self.provenance.push(ProvenanceBinding {
                        target: AnnotationTarget::Type(node_id),
                        origins: origins.clone(),
                    });
                }
                branch.target = variant;
            }
            self.nodes
                .get_mut(&id)
                .ok_or_else(|| document::fail(&id, Condition::UnresolvedReference, "union"))?
                .shape = Shape::TaggedUnion(union);
        }
        Ok(())
    }
    fn origin(&mut self, target: AnnotationTarget, source: &SourceIdentity, pointer: &str) {
        self.provenance.push(ProvenanceBinding {
            target,
            origins: vec![origin(source, pointer)],
        });
    }
    fn annotation(&mut self, target: AnnotationTarget, key: &str, value: &ExactJson) {
        self.annotations.push(Annotation {
            target,
            key: key.to_owned(),
            value: value.signature_value(),
        });
    }
    fn synthetic(
        &mut self,
        def: &ParsedDefinition,
        pointer: &str,
        origin_pointer: &str,
        shape: Shape,
    ) -> TypeId {
        let id = type_id(&def.id, pointer);
        self.nodes.insert(
            id.clone(),
            TypeNodeInput {
                id: id.clone(),
                shape,
            },
        );
        self.type_ids.insert(
            TypeLocation {
                definition: def.id.clone(),
                pointer: pointer.to_owned(),
            },
            id.clone(),
        );
        self.origin(
            AnnotationTarget::Type(id.clone()),
            &def.source,
            origin_pointer,
        );
        id
    }
    fn resolve(
        &self,
        def: &ParsedDefinition,
        reference: &str,
        pointer: &str,
        union: bool,
    ) -> Result<(TypeId, String)> {
        let mut pieces = reference.split('#');
        let document = pieces.next().unwrap_or("");
        let name = pieces.next().unwrap_or("main");
        if pieces.next().is_some()
            || name.is_empty()
            || (document.is_empty() && !reference.starts_with('#'))
            || (!document.is_empty() && !valid_nsid(document))
        {
            return Err(AdapterFailure::new(
                Phase::Translation,
                pointer,
                Condition::UnresolvedReference,
                reference,
            ));
        }
        let document = if document.is_empty() {
            def.id.split('#').next().unwrap_or(&def.id)
        } else {
            document
        };
        let id = definition_id(document, name);
        let target = self.definition_index.get(&id).ok_or_else(|| {
            AdapterFailure::new(
                Phase::Translation,
                pointer,
                Condition::UnresolvedReference,
                reference,
            )
        })?;
        let allowed = if union {
            matches!(target.kind, DefinitionKind::Object | DefinitionKind::Record)
        } else {
            !matches!(
                target.kind,
                DefinitionKind::Token
                    | DefinitionKind::Query
                    | DefinitionKind::Procedure
                    | DefinitionKind::Subscription
                    | DefinitionKind::PermissionSet
                    | DefinitionKind::Params
            )
        };
        if !allowed {
            return Err(AdapterFailure::new(
                Phase::Translation,
                pointer,
                Condition::InvalidReferenceTarget,
                format!("{reference}: {:?}", target.kind),
            ));
        }
        Ok((type_id(&id, &target.pointer), id))
    }
    fn schema(
        &mut self,
        def: &ParsedDefinition,
        value: &ExactJson,
        pointer: &str,
    ) -> Result<TypeId> {
        use document::{
            opt_bool, opt_int, opt_ints, opt_nat, opt_strings, opt_text, required, text,
        };
        let kind = text(value, "type", pointer)?;
        let shape = match kind {
            "boolean" => Shape::Boolean(BooleanSpec {
                const_value: opt_bool(value, "const", pointer)?,
                default_value: opt_bool(value, "default", pointer)?,
            }),
            "integer" => Shape::Integer(IntegerSpec {
                domain: None,
                minimum: opt_int(value, "minimum", pointer)?,
                maximum: opt_int(value, "maximum", pointer)?,
                const_value: opt_int(value, "const", pointer)?,
                enum_values: opt_ints(value, "enum", pointer)?,
                default_value: opt_int(value, "default", pointer)?,
            }),
            "string" => Shape::String(StringSpec {
                format: opt_text(value, "format", pointer)?.map(FormatUse::Named),
                lengths: vec![
                    LengthBound {
                        unit: StringLengthUnit::Utf8Bytes,
                        minimum: opt_nat(value, "minLength", pointer)?,
                        maximum: opt_nat(value, "maxLength", pointer)?,
                    },
                    LengthBound {
                        unit: StringLengthUnit::Graphemes,
                        minimum: opt_nat(value, "minGraphemes", pointer)?,
                        maximum: opt_nat(value, "maxGraphemes", pointer)?,
                    },
                ],
                wrapper: None,
                const_value: opt_text(value, "const", pointer)?,
                default_value: opt_text(value, "default", pointer)?,
                enum_values: opt_strings(value, "enum", pointer)?,
                examples: opt_strings(value, "knownValues", pointer)?.unwrap_or_default(),
            }),
            "bytes" => Shape::Bytes(LengthSpec {
                minimum: opt_nat(value, "minLength", pointer)?,
                maximum: opt_nat(value, "maxLength", pointer)?,
            }),
            "cid-link" => Shape::String(StringSpec {
                format: Some(FormatUse::Named("cid".into())),
                lengths: vec![],
                wrapper: Some("reference".into()),
                const_value: None,
                default_value: None,
                enum_values: None,
                examples: vec![],
            }),
            "blob" => {
                let mut refinements = Vec::new();
                if let Some(maximum) = opt_nat(value, "maxSize", pointer)? {
                    refinements.push(SealedRefinement {
                        key: "size".into(),
                        leaf: SealedLeaf::Integer(IntegerSpec {
                            domain: None,
                            minimum: None,
                            maximum: Some(necoherence::Integer::from(maximum)),
                            const_value: None,
                            enum_values: None,
                            default_value: None,
                        }),
                    });
                }
                if let Some(accept) = opt_strings(value, "accept", pointer)? {
                    refinements.push(SealedRefinement {
                        key: "mimeType".into(),
                        leaf: SealedLeaf::String(StringSpec {
                            format: Some(FormatUse::Inline(FormatRule::Choice(
                                accept.iter().map(|p| mime_rule(p)).collect(),
                            ))),
                            lengths: vec![],
                            wrapper: None,
                            const_value: None,
                            enum_values: None,
                            examples: vec![],
                            default_value: None,
                        }),
                    });
                }
                Shape::Sealed {
                    tag: "blob".into(),
                    refinements,
                }
            }
            "object" | "params" => {
                let required_names = opt_strings(value, "required", pointer)?.unwrap_or_default();
                let nullable = opt_strings(value, "nullable", pointer)?.unwrap_or_default();
                let properties = match value.get("properties") {
                    Some(properties) => {
                        document::object(properties, &child_pointer(pointer, "properties"))?
                    }
                    None => &[],
                };
                let mut fields = Vec::new();
                for (name, schema) in properties {
                    let id = self.schema(
                        def,
                        schema,
                        &child_pointer(&child_pointer(pointer, "properties"), name),
                    )?;
                    fields.push(SignatureField {
                        wire_name: name.clone(),
                        slot: SignatureSlot {
                            type_id: id,
                            required: required_names.contains(name),
                            nullable: nullable.contains(name),
                        },
                    });
                }
                fields.sort_by(|a, b| a.wire_name.cmp(&b.wire_name));
                let extras = self.synthetic(
                    def,
                    &child_pointer(pointer, "$extras"),
                    pointer,
                    Shape::Unknown(UnknownKind::Any),
                );
                Shape::Product(SignatureProduct {
                    fields,
                    extras: SignatureExtraMembers::Allow {
                        key_format: None,
                        value: SignatureElementContract {
                            type_id: extras,
                            nullable: true,
                        },
                    },
                })
            }
            "array" => {
                let item = self.schema(
                    def,
                    required(value, "items", pointer)?,
                    &child_pointer(pointer, "items"),
                )?;
                Shape::Array(SignatureArray {
                    item: SignatureElementContract {
                        type_id: item,
                        nullable: false,
                    },
                    minimum: opt_nat(value, "minLength", pointer)?,
                    maximum: opt_nat(value, "maxLength", pointer)?,
                })
            }
            "ref" => Shape::Alias {
                target: self
                    .resolve(
                        def,
                        text(value, "ref", pointer)?,
                        &child_pointer(pointer, "ref"),
                        false,
                    )?
                    .0,
            },
            "union" => {
                let refs = opt_strings(value, "refs", pointer)?
                    .ok_or_else(|| document::fail(pointer, Condition::MissingAttribute, "refs"))?;
                let mut branches = Vec::new();
                for (i, reference) in refs.iter().enumerate() {
                    let (target, wire_tag) = self.resolve(
                        def,
                        reference,
                        &child_pointer(&child_pointer(pointer, "refs"), &i.to_string()),
                        true,
                    )?;
                    let wire_tag = wire_tag.trim_end_matches("#main").to_owned();
                    if branches
                        .iter()
                        .any(|branch: &SignatureUnionBranch| branch.wire_tag == wire_tag)
                    {
                        return Err(document::fail(pointer, Condition::DuplicateName, wire_tag));
                    }
                    branches.push(SignatureUnionBranch {
                        target,
                        wire_tag,
                        selector: BranchSelector::InternalTag,
                    });
                }
                branches.sort_by(|a, b| a.wire_tag.cmp(&b.wire_tag));
                if !opt_bool(value, "closed", pointer)?.unwrap_or(false) {
                    let extra = self.synthetic(
                        def,
                        &child_pointer(pointer, "$otherwise-extras"),
                        pointer,
                        Shape::Unknown(UnknownKind::Any),
                    );
                    let tag = self.synthetic(
                        def,
                        &child_pointer(pointer, "$otherwise-tag"),
                        pointer,
                        Shape::String(StringSpec {
                            format: Some(FormatUse::Named("union-tag".into())),
                            lengths: vec![],
                            wrapper: None,
                            const_value: None,
                            enum_values: None,
                            examples: vec![],
                            default_value: None,
                        }),
                    );
                    let target = self.synthetic(
                        def,
                        &child_pointer(pointer, "$open-union-value"),
                        pointer,
                        Shape::Product(SignatureProduct {
                            fields: vec![SignatureField {
                                wire_name: "$type".into(),
                                slot: SignatureSlot {
                                    type_id: tag,
                                    required: true,
                                    nullable: false,
                                },
                            }],
                            extras: SignatureExtraMembers::Allow {
                                key_format: None,
                                value: SignatureElementContract {
                                    type_id: extra,
                                    nullable: true,
                                },
                            },
                        }),
                    );
                    branches.push(SignatureUnionBranch {
                        target,
                        wire_tag: "otherwise".into(),
                        selector: BranchSelector::Otherwise,
                    });
                }
                Shape::TaggedUnion(SignatureUnion { branches })
            }
            "record" => {
                let payload = self.schema(
                    def,
                    required(value, "record", pointer)?,
                    &child_pointer(pointer, "record"),
                )?;
                let Shape::Product(mut product) = self
                    .nodes
                    .get(&payload)
                    .map(|n| n.shape.clone())
                    .ok_or_else(|| {
                        document::fail(pointer, Condition::TypeContext, "record payload")
                    })?
                else {
                    return Err(document::fail(
                        pointer,
                        Condition::TypeContext,
                        "record product",
                    ));
                };
                let tag = self.synthetic(
                    def,
                    &child_pointer(pointer, "$tag"),
                    pointer,
                    tag_shape(def.id.trim_end_matches("#main")),
                );
                product.fields.push(SignatureField {
                    wire_name: "$type".into(),
                    slot: SignatureSlot {
                        type_id: tag,
                        required: true,
                        nullable: false,
                    },
                });
                product.fields.sort_by(|a, b| a.wire_name.cmp(&b.wire_name));
                Shape::Product(product)
            }
            "unknown" => Shape::Unknown(UnknownKind::OrdinaryObject),
            _ => return Err(document::fail(pointer, Condition::UnknownType, kind)),
        };
        Ok(self.synthetic(def, pointer, pointer, shape))
    }
    fn optional_schema(&mut self, def: &ParsedDefinition, key: &str) -> Result<TypeId> {
        let pointer = child_pointer(&def.pointer, key);
        if let Some(value) = def.schema.get(key) {
            self.schema(def, value, &pointer)
        } else {
            Ok(self.synthetic(def, &pointer, &def.pointer, Shape::Unit))
        }
    }
    fn body(&mut self, def: &ParsedDefinition, key: &str) -> Result<TypeId> {
        let pointer = child_pointer(&def.pointer, key);
        match def.schema.get(key) {
            None => Ok(self.synthetic(def, &pointer, &def.pointer, Shape::Unit)),
            Some(value) => match value.get("schema") {
                Some(schema) => self.schema(def, schema, &child_pointer(&pointer, "schema")),
                None => Ok(self.synthetic(
                    def,
                    &pointer,
                    &pointer,
                    Shape::RawBody {
                        encoding: document::text(value, "encoding", &pointer)?.to_owned(),
                    },
                )),
            },
        }
    }
    fn material_annotation(
        &mut self,
        def: &ParsedDefinition,
        pointer: &str,
        key: &str,
        value: &ExactJson,
    ) -> Result<()> {
        let parent = pointer.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if parent == def.pointer {
            self.annotation(AnnotationTarget::Definition(def.id.clone()), key, value);
        }
        let location = TypeLocation {
            definition: def.id.clone(),
            pointer: parent.to_owned(),
        };
        let schema_location = TypeLocation {
            definition: def.id.clone(),
            pointer: child_pointer(parent, "schema"),
        };
        if let Some(id) = self.type_ids.get(&location).cloned() {
            self.annotation(AnnotationTarget::Type(id), key, value);
        } else if let Some(id) = self.type_ids.get(&schema_location).cloned() {
            self.annotation(AnnotationTarget::Type(id), pointer, value);
        }
        if parent.starts_with(&child_pointer(&def.pointer, "errors"))
            && matches!(def.kind, DefinitionKind::Query | DefinitionKind::Procedure)
        {
            let index = parent
                .rsplit('/')
                .next()
                .and_then(|s| s.parse::<usize>().ok());
            if let Some(error) = index.and_then(|i| def.schema.get("errors")?.array()?.get(i)) {
                let name = document::text(error, "name", parent)?;
                self.annotation(
                    AnnotationTarget::Outcome {
                        definition: def.id.clone(),
                        outcome: format!("error:{name}"),
                    },
                    key,
                    value,
                );
            }
        } else if parent != def.pointer
            && !self.type_ids.contains_key(&location)
            && !self.type_ids.contains_key(&schema_location)
        {
            self.annotation(AnnotationTarget::Definition(def.id.clone()), pointer, value);
        }
        Ok(())
    }
}

fn tag_shape(tag: &str) -> Shape {
    Shape::String(StringSpec {
        format: None,
        lengths: vec![],
        wrapper: None,
        const_value: Some(tag.into()),
        enum_values: None,
        examples: vec![],
        default_value: None,
    })
}
fn mime_rule(pattern: &str) -> FormatRule {
    if pattern == "*/*" || pattern == "*" {
        return FormatRule::Text;
    }
    if let Some(top) = pattern.strip_suffix("/*") {
        let alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'+-.^_`|~";
        return FormatRule::Sequence(vec![
            FormatRule::Literal(format!("{top}/")),
            FormatRule::Identifier {
                first_alphabet: alphabet.into(),
                rest_alphabet: alphabet.into(),
                exact_length: None,
                min_length: 1u32.into(),
                max_length: None,
                forbidden: vec![],
            },
        ]);
    }
    FormatRule::Literal(pattern.into())
}

fn declared_pointer(definition: &ParsedDefinition, key: &str) -> String {
    if definition.schema.get(key).is_some() {
        child_pointer(&definition.pointer, key)
    } else {
        definition.pointer.clone()
    }
}
