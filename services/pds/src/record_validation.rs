use neco_atproto_repo::commit_manager::{
    RecordSchemaFailure, RecordSchemaIdentity, RecordSchemaValidator,
};
use neco_atproto_server_core::dag_cbor::decode_record;
use necoherence::semantic_types::{
    PathStep, StringLengthUnit, TypeShape, ValueCondition, ValueDecision, ValueFailure,
};
use necoherence::semantic_validation::{FormatWorkspace, PreparedValidator};
use std::sync::Arc;

use crate::contracts::PdsContracts;

pub(crate) struct GraphRecordValidator {
    contracts: Arc<PdsContracts>,
}

impl GraphRecordValidator {
    pub(crate) fn new(contracts: Arc<PdsContracts>) -> Self {
        Self { contracts }
    }
}

#[derive(Debug)]
struct RecordValueFailure {
    #[cfg_attr(not(test), allow(dead_code))]
    decision: ValueDecision,
    message: String,
}

impl std::fmt::Display for RecordValueFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RecordValueFailure {}

fn value_condition(contracts: &PdsContracts, failure: &ValueFailure) -> String {
    match &failure.condition {
        ValueCondition::MissingRequired => "required field is absent",
        ValueCondition::NullNotAllowed => "null is not permitted",
        ValueCondition::WrongValueKind(expected) => return format!("expected {expected}"),
        ValueCondition::ConstMismatch => "value differs from the required constant",
        ValueCondition::EnumMismatch => "value is outside the permitted enumeration",
        ValueCondition::BelowMinimum => "value is below the minimum",
        ValueCondition::AboveMaximum => "value exceeds the maximum",
        ValueCondition::IntegerDomain => "value is outside the integer domain",
        ValueCondition::StringLength => {
            if let Some(node) = contracts.graph().find_type(&failure.type_ref) {
                if let TypeShape::String(spec) = &node.shape {
                    let mut bounds = Vec::new();
                    for bound in &spec.lengths {
                        let unit = match bound.unit {
                            StringLengthUnit::Utf8Bytes => "UTF-8 bytes",
                            StringLengthUnit::UnicodeScalars => "Unicode scalars",
                            StringLengthUnit::Graphemes => "graphemes",
                        };
                        if let Some(minimum) = &bound.minimum {
                            bounds.push(format!("minimum {minimum} {unit}"));
                        }
                        if let Some(maximum) = &bound.maximum {
                            bounds.push(format!("maximum {maximum} {unit}"));
                        }
                    }
                    if !bounds.is_empty() {
                        return format!(
                            "string length is outside permitted bounds ({})",
                            bounds.join(", ")
                        );
                    }
                }
            }
            "string length is outside permitted bounds"
        }
        ValueCondition::ArrayLength => "array length is outside permitted bounds",
        ValueCondition::BytesLength => "byte length is outside permitted bounds",
        ValueCondition::Format(format) => return format!("value does not satisfy {format} format"),
        ValueCondition::InvalidBytes => "byte representation is invalid",
        ValueCondition::InvalidWrapper(wrapper) => return format!("{wrapper} wrapper is invalid"),
        ValueCondition::InvalidTag => "type discriminator is invalid",
        ValueCondition::ReservedForm => "value uses a reserved representation",
        ValueCondition::NoBranchSelected => "value does not select a permitted variant",
        ValueCondition::KeyFormat(format) => {
            return format!("key does not satisfy {format} format")
        }
        ValueCondition::Uninhabited => "schema admits no value",
        ValueCondition::DuplicateField(field) => return format!("duplicate field {field}"),
        ValueCondition::UnexpectedField(field) => return format!("unexpected field {field}"),
        ValueCondition::InvalidDataModel => "value is outside the data model",
        ValueCondition::ReferenceCycle => "schema reference cycle prevents validation",
    }
    .to_owned()
}

fn value_failure(
    contracts: &PdsContracts,
    collection: &str,
    decision: ValueDecision,
) -> RecordSchemaFailure {
    let message = match &decision {
        ValueDecision::Rejected(failure) => {
            let mut path = collection.to_owned();
            for step in &failure.value_path {
                match step {
                    PathStep::Field(field) => path.push_str(&format!(".{field}")),
                    PathStep::Index(index) => path.push_str(&format!("[{index}]")),
                    PathStep::Variant(variant) => path.push_str(&format!(" variant {variant}")),
                }
            }
            format!("{path}: {}", value_condition(contracts, failure))
        }
        ValueDecision::Unresolved(_) => {
            format!("{collection}: schema has unresolved semantic conditions")
        }
        ValueDecision::Accepted => format!("{collection}: value was accepted"),
    };
    RecordSchemaFailure::new(message.clone()).with_source(RecordValueFailure { decision, message })
}

impl RecordSchemaValidator for GraphRecordValidator {
    fn identity(&self) -> &str {
        crate::contracts::BUNDLED_SOURCE_REVISION
    }

    fn schema_for(&self, collection: &str) -> Option<RecordSchemaIdentity> {
        self.contracts
            .record_roots()
            .get(collection)
            .map(|type_id| RecordSchemaIdentity::new(type_id, self.identity()))
    }

    fn validate(
        &self,
        schema: &RecordSchemaIdentity,
        record: &[u8],
    ) -> Result<(), RecordSchemaFailure> {
        if schema.version() != self.identity() {
            return Err(RecordSchemaFailure::new(
                "record schema revision differs from the vendored revision",
            ));
        }
        let collection = self
            .contracts
            .record_roots()
            .iter()
            .find(|(_, id)| id.as_str() == schema.id())
            .map(|(collection, _)| collection.as_str())
            .ok_or_else(|| {
                RecordSchemaFailure::new(format!("unknown eligible record root: {}", schema.id()))
            })?;
        let reference = self.contracts.type_ref(schema.id()).ok_or_else(|| {
            RecordSchemaFailure::new(format!("unresolved record TypeId: {}", schema.id()))
        })?;
        let value = decode_record(record).map_err(|cause| {
            RecordSchemaFailure::new("record decoding failed").with_source(cause)
        })?;
        let mut validator =
            PreparedValidator::new(self.contracts.graph(), FormatWorkspace::empty());
        match validator.accepts_value(reference, &value) {
            ValueDecision::Accepted => Ok(()),
            failure => Err(value_failure(&self.contracts, collection, failure)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use necoherence::exact_json::JsonValue;

    fn record(fields: Vec<(&str, JsonValue)>) -> Vec<u8> {
        let value = JsonValue::Obj(
            fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        );
        neco_atproto_server_core::dag_cbor::encode_record(&value)
            .expect("record")
            .0
    }

    #[test]
    fn graph_record_validation_rejects_missing_required_and_accepts_valid_post() {
        let validator = GraphRecordValidator::new(PdsContracts::embedded().expect("contracts"));
        let schema = validator
            .schema_for("app.bsky.feed.post")
            .expect("post schema");
        let invalid = record(vec![
            ("$type", JsonValue::Str("app.bsky.feed.post".to_owned())),
            ("text", JsonValue::Str("missing date".to_owned())),
        ]);
        let failure = validator
            .validate(&schema, &invalid)
            .expect_err("missing date");
        let source = std::error::Error::source(&failure).expect("supplier failure");
        let source = source
            .downcast_ref::<RecordValueFailure>()
            .expect("typed supplier failure");
        assert!(matches!(source.decision, ValueDecision::Rejected(_)));
        assert!(failure.to_string().contains("required field"));
        let valid = record(vec![
            ("$type", JsonValue::Str("app.bsky.feed.post".to_owned())),
            ("text", JsonValue::Str("valid".to_owned())),
            (
                "createdAt",
                JsonValue::Str("2026-07-17T00:00:00Z".to_owned()),
            ),
        ]);
        validator.validate(&schema, &valid).expect("valid post");
        assert!(validator.schema_for("example.unknown.record").is_none());
        assert!(validator
            .schema_for("community.lexicon.preference.ai")
            .is_none());
    }
}
