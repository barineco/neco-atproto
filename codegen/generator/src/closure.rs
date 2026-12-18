use crate::{
    failure::{Condition, Failure, Result},
    input::VerifiedInput,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct Dependency {
    pub source: String,
    pub reference: String,
    pub target: String,
    pub definition: String,
    pub category: String,
}

#[derive(Debug, Serialize)]
pub struct Closure {
    pub documents: BTreeSet<String>,
    pub operations: BTreeSet<String>,
    pub record_dependencies: BTreeSet<String>,
    pub dependencies: Vec<Dependency>,
    pub unresolved: Vec<Dependency>,
    pub pending_candidates: Vec<String>,
    pub index_candidates: Value,
    pub containing_closure: BTreeSet<String>,
    pub included_in_containing_closure: bool,
}

pub(crate) fn references<'a>(value: &'a Value, found: &mut Vec<(&'a str, &'static str)>) {
    match value {
        Value::Object(members) => {
            if members.get("type").and_then(Value::as_str) == Some("ref") {
                if let Some(reference) = members.get("ref").and_then(Value::as_str) {
                    found.push((reference, "ref"));
                }
            }
            if members.get("type").and_then(Value::as_str) == Some("union") {
                if let Some(values) = members.get("refs").and_then(Value::as_array) {
                    for value in values {
                        if let Some(reference) = value.as_str() {
                            found.push((reference, "union"));
                        }
                    }
                }
            }
            for value in members.values() {
                references(value, found);
            }
        }
        Value::Array(values) => {
            for value in values {
                references(value, found);
            }
        }
        _ => {}
    }
}

fn traverse(
    input: &VerifiedInput,
    seeds: BTreeSet<String>,
) -> Result<(BTreeSet<String>, Vec<Dependency>, Vec<Dependency>)> {
    let mut pending: Vec<_> = seeds.into_iter().collect();
    let mut visited = BTreeSet::new();
    let mut dependencies = Vec::new();
    let mut unresolved = Vec::new();
    while let Some(identity) = pending.pop() {
        if visited.contains(&identity) {
            continue;
        }
        let document = input.documents.get(&identity).ok_or_else(|| {
            Failure::new(
                &identity,
                Condition::MissingIdentity,
                "closure seed document",
                "absent",
            )
        })?;
        visited.insert(identity.clone());
        let mut found = Vec::new();
        references(&document.value, &mut found);
        for (reference, category) in found {
            let (nsid, definition) = reference.split_once('#').unwrap_or((reference, "main"));
            let target = if nsid.is_empty() { &identity } else { nsid };
            let dependency = Dependency {
                source: identity.clone(),
                reference: reference.to_owned(),
                target: target.to_owned(),
                definition: definition.to_owned(),
                category: category.to_owned(),
            };
            let resolved = input
                .documents
                .get(target)
                .and_then(|doc| doc.value.get("defs")?.get(definition))
                .is_some();
            if !resolved {
                unresolved.push(dependency);
                continue;
            }
            pending.push(target.to_owned());
            dependencies.push(dependency);
        }
    }
    Ok((visited, dependencies, unresolved))
}

pub fn closure(input: &VerifiedInput) -> Result<Closure> {
    let operations: BTreeSet<_> = input
        .operations
        .iter()
        .filter(|operation| operation.sdk_selected)
        .map(|operation| operation.source_identity.clone())
        .collect();
    let record_dependencies: BTreeSet<_> = [
        "app.bsky.feed.post",
        "app.bsky.graph.follow",
        "app.bsky.graph.block",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for identity in operations.iter().chain(&record_dependencies) {
        if input
            .documents
            .get(identity)
            .and_then(|doc| doc.value.get("defs")?.get("main"))
            .is_none()
        {
            return Err(Failure::new(
                identity,
                Condition::MissingIdentity,
                "seed main definition",
                "absent",
            ));
        }
    }
    let (documents, dependencies, unresolved) = traverse(
        input,
        operations.union(&record_dependencies).cloned().collect(),
    )?;
    let containing_seeds = input
        .operations
        .iter()
        .filter(|operation| operation.disposition == "selected")
        .map(|operation| operation.source_identity.clone())
        .chain(record_dependencies.iter().cloned())
        .collect();
    let (containing_closure, _, _) = traverse(input, containing_seeds)?;
    let included_in_containing_closure = documents.is_subset(&containing_closure);
    let pending_candidates = input
        .operations
        .iter()
        .filter(|operation| operation.disposition == "pending-product-need")
        .map(|operation| operation.operation_identity.clone())
        .collect();
    Ok(Closure {
        documents,
        operations,
        record_dependencies,
        dependencies,
        unresolved,
        pending_candidates,
        index_candidates: input.index_candidates.clone(),
        containing_closure,
        included_in_containing_closure,
    })
}

impl Closure {
    pub fn report(&self) -> Value {
        json!({"status":"closed","document_count":self.documents.len(),"operation_count":self.operations.len(),"record_dependency_count":self.record_dependencies.len(),"containing_closure_count":self.containing_closure.len(),"closure":self})
    }
}
