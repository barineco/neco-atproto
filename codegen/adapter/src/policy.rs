use crate::{
    document::{content_digest, ParsedDocument, SemanticIssue, SemanticStatus, SourceDocument},
    failure::{AdapterFailure, Condition, Phase, Result},
    identity::{child_pointer, definition_id},
    json::{parse, ExactJson},
};
use necoherence::semantic_types::{Origin, SourceIdentity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySource {
    pub repository: String,
    pub revision: String,
    pub path: String,
    pub content_digest: String,
}
impl From<&SourceIdentity> for PolicySource {
    fn from(source: &SourceIdentity) -> Self {
        Self {
            repository: source.repository.clone(),
            revision: source.revision.clone(),
            path: source.path.clone(),
            content_digest: source.content_digest.clone(),
        }
    }
}
impl PolicySource {
    pub fn source_identity(&self) -> SourceIdentity {
        SourceIdentity {
            repository: self.repository.clone(),
            revision: self.revision.clone(),
            path: self.path.clone(),
            content_digest: self.content_digest.clone(),
        }
    }
    fn valid(&self) -> bool {
        !self.repository.is_empty()
            && !self.revision.is_empty()
            && !self.path.is_empty()
            && self.content_digest.len() == 64
            && self
                .content_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvidence {
    pub source: PolicySource,
    pub locator: Vec<String>,
}
impl PolicyEvidence {
    fn valid(&self) -> bool {
        if !self.source.valid() {
            return false;
        }
        match self.locator.as_slice() {
            [tag, pointer] => tag == "pointer" && (pointer.is_empty() || pointer.starts_with('/')),
            [tag, heading, lines, start, end] => {
                tag == "section"
                    && !heading.is_empty()
                    && lines == "lines"
                    && start
                        .parse::<usize>()
                        .ok()
                        .zip(end.parse::<usize>().ok())
                        .is_some_and(|(start, end)| start > 0 && end >= start)
            }
            _ => false,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyTreatment {
    EmptyProductPending,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEntry {
    pub library_identity: String,
    pub source: PolicySource,
    pub document: String,
    pub definition: String,
    pub pointer: String,
    pub condition: Condition,
    pub treatment: PolicyTreatment,
    pub owner: String,
    pub evidence: Vec<PolicyEvidence>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvidenceDocument {
    pub source: PolicySource,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationPolicy {
    entries: Vec<PolicyEntry>,
    evidence_documents: Vec<PolicyEvidenceDocument>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire {
    schema: String,
    entries: Vec<PolicyEntry>,
}
fn failure(path: &str, condition: Condition, detail: impl Into<String>) -> AdapterFailure {
    AdapterFailure::new(Phase::Document, path, condition, detail)
}
impl TranslationPolicy {
    pub fn strict() -> Self {
        Self {
            entries: Vec::new(),
            evidence_documents: Vec::new(),
        }
    }
    pub fn new(mut entries: Vec<PolicyEntry>) -> Result<Self> {
        let mut seen = BTreeSet::new();
        for entry in &entries {
            if entry.library_identity.is_empty()
                || !entry.source.valid()
                || entry.document.is_empty()
                || entry.definition.is_empty()
                || entry.owner.is_empty()
                || entry.condition != Condition::MissingRequiredAttribute
                || !entry.pointer.ends_with("/properties")
                || entry.evidence.is_empty()
                || entry.evidence.iter().any(|e| !e.valid())
            {
                return Err(failure(
                    &entry.pointer,
                    Condition::InvalidPolicy,
                    "invalid versioned policy entry",
                ));
            }
            if !seen.insert((
                &entry.library_identity,
                &entry.source,
                &entry.document,
                &entry.definition,
                &entry.pointer,
            )) {
                return Err(failure(
                    &entry.pointer,
                    Condition::DuplicatePolicy,
                    "duplicate policy selection",
                ));
            }
        }
        entries.sort_by(|a, b| {
            (
                &a.library_identity,
                &a.source,
                &a.document,
                &a.definition,
                &a.pointer,
            )
                .cmp(&(
                    &b.library_identity,
                    &b.source,
                    &b.document,
                    &b.definition,
                    &b.pointer,
                ))
        });
        Ok(Self {
            entries,
            evidence_documents: Vec::new(),
        })
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        parse(bytes)?;
        let wire: PolicyWire = serde_json::from_slice(bytes)
            .map_err(|e| failure("", Condition::InvalidPolicy, e.to_string()).with_source(e))?;
        if wire.schema != "atproto-document-policy@1" {
            return Err(failure(
                "/schema",
                Condition::InvalidPolicy,
                "expected atproto-document-policy@1",
            ));
        }
        Self::new(wire.entries)
    }
    pub fn decode_with_evidence(bytes: &[u8], evidence: &[PolicyEvidenceDocument]) -> Result<Self> {
        let mut policy = Self::decode(bytes)?;
        let mut seen = BTreeSet::new();
        for document in evidence {
            if !document.source.valid() || !seen.insert(&document.source) {
                return Err(failure(
                    "",
                    Condition::InvalidPolicy,
                    "invalid or duplicate evidence source",
                ));
            }
            if content_digest(&document.bytes) != document.source.content_digest {
                return Err(failure(
                    "",
                    Condition::DigestMismatch,
                    "policy evidence bytes differ",
                ));
            }
            if !policy
                .entries
                .iter()
                .flat_map(|e| &e.evidence)
                .any(|e| e.source == document.source)
            {
                return Err(failure(
                    "",
                    Condition::UnusedPolicy,
                    "unused policy evidence source",
                ));
            }
        }
        policy.evidence_documents = evidence.to_vec();
        Ok(policy)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&PolicyWire {
            schema: "atproto-document-policy@1".to_owned(),
            entries: self.entries.clone(),
        })
        .map_err(|e| failure("", Condition::InvalidPolicy, e.to_string()).with_source(e))
    }
    pub fn entries(&self) -> &[PolicyEntry] {
        &self.entries
    }
    pub fn validate(&self, identity: &str, inputs: &[SourceDocument]) -> Result<()> {
        for entry in &self.entries {
            if entry.library_identity != identity {
                return Err(failure(
                    &entry.pointer,
                    Condition::PolicyLibraryMismatch,
                    &entry.library_identity,
                ));
            }
            let input = inputs
                .iter()
                .find(|input| {
                    PolicySource::from(&input.source_identity()) == entry.source
                        && input.expected_identity == entry.document
                })
                .ok_or_else(|| {
                    failure(
                        &entry.pointer,
                        Condition::PolicySourceMismatch,
                        "policy requires exact source identity and document",
                    )
                })?;
            if content_digest(&input.bytes) != entry.source.content_digest {
                return Err(failure(
                    &entry.pointer,
                    Condition::DigestMismatch,
                    "policy source bytes differ",
                ));
            }
            let json = parse(&input.bytes)?;
            if json.get("id").and_then(ExactJson::text) != Some(entry.document.as_str()) {
                return Err(failure(
                    &entry.pointer,
                    Condition::PolicySourceMismatch,
                    "document identity differs",
                ));
            }
            let defs = json
                .get("defs")
                .and_then(ExactJson::object)
                .ok_or_else(|| {
                    failure(
                        &entry.pointer,
                        Condition::PolicyTargetMismatch,
                        "defs is required",
                    )
                })?;
            let (name, _) = defs
                .iter()
                .find(|(name, _)| definition_id(&entry.document, name) == entry.definition)
                .ok_or_else(|| {
                    failure(
                        &entry.pointer,
                        Condition::PolicyTargetMismatch,
                        "definition is unresolved",
                    )
                })?;
            let definition_pointer = child_pointer("/defs", name);
            let parent = entry.pointer.strip_suffix("/properties").ok_or_else(|| {
                failure(
                    &entry.pointer,
                    Condition::InvalidPolicy,
                    "expected properties pointer",
                )
            })?;
            if parent != definition_pointer
                && !parent.starts_with(&format!("{definition_pointer}/"))
            {
                return Err(failure(
                    &entry.pointer,
                    Condition::PolicyTargetMismatch,
                    "pointer belongs to a different definition",
                ));
            }
            let schema = resolve_pointer(&json, parent).ok_or_else(|| {
                failure(
                    &entry.pointer,
                    Condition::PolicyTargetMismatch,
                    "schema pointer is unresolved",
                )
            })?;
            if !matches!(
                schema.get("type").and_then(ExactJson::text),
                Some("object" | "params")
            ) || schema.get("properties").is_some()
            {
                return Err(failure(
                    &entry.pointer,
                    Condition::PolicyTargetMismatch,
                    "expected product with absent properties",
                ));
            }
            for key in ["required", "nullable"] {
                if schema
                    .get(key)
                    .is_some_and(|v| !v.array().is_some_and(|a| a.is_empty()))
                {
                    return Err(failure(
                        &entry.pointer,
                        Condition::PolicyTargetMismatch,
                        "empty product must have empty presence declarations",
                    ));
                }
            }
            for evidence in &entry.evidence {
                if evidence.source == entry.source {
                    if evidence.locator.as_slice() != ["pointer", parent]
                        || resolve_pointer(&json, parent).is_none()
                    {
                        return Err(failure(
                            &entry.pointer,
                            Condition::InvalidPolicy,
                            "historical evidence must point to the existing schema parent",
                        ));
                    }
                } else {
                    let material = self
                        .evidence_documents
                        .iter()
                        .find(|d| d.source == evidence.source)
                        .ok_or_else(|| {
                            failure(
                                &entry.pointer,
                                Condition::InvalidPolicy,
                                "versioned policy evidence bytes are required",
                            )
                        })?;
                    validate_evidence(evidence, &material.bytes)?;
                }
            }
        }
        Ok(())
    }
    pub(crate) fn issue(
        &self,
        source: &SourceIdentity,
        definition: &str,
        pointer: &str,
    ) -> Option<SemanticIssue> {
        let entry = self.entries.iter().find(|e| {
            e.source == PolicySource::from(source)
                && e.definition == definition
                && e.pointer == pointer
        })?;
        Some(SemanticIssue {
            target: definition.to_owned(),
            path: pointer.to_owned(),
            condition: entry.condition,
            owner: entry.owner.clone(),
            evidence: entry
                .evidence
                .iter()
                .map(|e| Origin {
                    source: e.source.source_identity(),
                    locator: e.locator.clone(),
                })
                .collect(),
            status: SemanticStatus::Pending,
        })
    }
    pub(crate) fn check_used(&self, documents: &[ParsedDocument]) -> Result<()> {
        for entry in &self.entries {
            if !documents
                .iter()
                .filter(|d| PolicySource::from(&d.source) == entry.source && d.id == entry.document)
                .flat_map(|d| &d.definitions)
                .filter(|d| d.id == entry.definition)
                .flat_map(|d| &d.issues)
                .any(|i| i.path == entry.pointer && i.condition == entry.condition)
            {
                return Err(failure(
                    &entry.pointer,
                    Condition::UnusedPolicy,
                    "policy entry was not consumed by schema validation",
                ));
            }
        }
        Ok(())
    }
}

fn validate_evidence(evidence: &PolicyEvidence, bytes: &[u8]) -> Result<()> {
    let invalid = || {
        failure(
            "",
            Condition::InvalidPolicy,
            "evidence locator is unresolved",
        )
    };
    match evidence.locator.as_slice() {
        [tag, pointer] if tag == "pointer" => {
            if resolve_pointer(&parse(bytes)?, pointer).is_none() {
                return Err(invalid());
            }
        }
        [tag, heading, lines, start, end] if tag == "section" && lines == "lines" => {
            let text = std::str::from_utf8(bytes).map_err(|err| invalid().with_source(err))?;
            let source_lines: Vec<_> = text.lines().collect();
            let start = start
                .parse::<usize>()
                .map_err(|err| invalid().with_source(err))?;
            let end = end
                .parse::<usize>()
                .map_err(|err| invalid().with_source(err))?;
            if start == 0 || end < start || end > source_lines.len() {
                return Err(invalid());
            }
            let Some(prefix_lines) = source_lines.get(..start) else {
                return Err(invalid());
            };
            if !prefix_lines.iter().any(|line| {
                line.starts_with('#')
                    && line.trim_start_matches('#').trim().trim_matches('`') == heading
            }) {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    Ok(())
}
pub(crate) fn resolve_pointer<'a>(json: &'a ExactJson, pointer: &str) -> Option<&'a ExactJson> {
    if pointer.is_empty() {
        return Some(json);
    }
    let mut current = json;
    let mut normalized = String::new();
    for segment in pointer.strip_prefix('/')?.split('/') {
        let mut decoded = String::new();
        let mut characters = segment.chars();
        while let Some(character) = characters.next() {
            if character == '~' {
                decoded.push(match characters.next()? {
                    '0' => '~',
                    '1' => '/',
                    _ => return None,
                });
            } else {
                decoded.push(character);
            }
        }
        normalized = child_pointer(&normalized, &decoded);
        current = match current {
            ExactJson::Object(_) => current.get(&decoded)?,
            ExactJson::Array(items) => items.get(decoded.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    if normalized != pointer {
        return None;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::{validate_evidence, PolicyEvidence, PolicySource};
    use crate::failure::Condition;
    use std::error::Error;

    #[test]
    fn policy_evidence_failure_names_condition() {
        let evidence = PolicyEvidence {
            source: PolicySource {
                repository: "example/repo".to_owned(),
                revision: "rev1".to_owned(),
                path: "doc.json".to_owned(),
                content_digest: "0".repeat(64),
            },
            locator: vec!["pointer".to_owned(), "/missing".to_owned()],
        };
        let error = validate_evidence(&evidence, b"{}").unwrap_err();
        assert!(error.source().is_none());
        assert_eq!(error.condition, Condition::InvalidPolicy);
    }
}
