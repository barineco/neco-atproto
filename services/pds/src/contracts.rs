use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use necoherence::semantic_exchange::{decode_type_signatures, GenerationFailure};
use necoherence::semantic_types::{SemanticGraph, TypeRef, TypeShape, VersionedSemanticProfile};
use necoherence::signature_admission::{check_type_signatures, AdmissionFailure};
use necoherence::type_signatures::{OutcomeForm, SignatureDefinitionShape};
use serde::Deserialize;

use crate::routes::{xrpc_route_table, XrpcRouteMethod, XrpcRouteSpec};

const SIGNATURES: &[u8] = include_bytes!("../generated/contracts/signatures.json");
const ADAPTER: &[u8] = include_bytes!("../generated/contracts/adapter.json");
const MANIFEST: &[u8] = include_bytes!("../generated/contracts/manifest.json");

#[derive(Debug, Clone)]
pub enum PdsContractFailure {
    Utf8 {
        artifact: &'static str,
        cause: std::str::Utf8Error,
    },
    Decode {
        artifact: &'static str,
        cause: Arc<serde_json::Error>,
    },
    Signatures(Arc<GenerationFailure>),
    Admission(AdmissionFailure),
    Declaration {
        declaration: String,
        condition: String,
    },
}

impl std::fmt::Display for PdsContractFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Utf8 { artifact, cause } => write!(f, "{artifact} UTF-8: {cause}"),
            Self::Decode { artifact, cause } => write!(f, "{artifact} decode: {cause}"),
            Self::Signatures(cause) => write!(f, "signatures decode: {cause}"),
            Self::Admission(cause) => write!(f, "signatures admission: {cause}"),
            Self::Declaration {
                declaration,
                condition,
            } => write!(f, "{declaration}: {condition}"),
        }
    }
}

impl std::error::Error for PdsContractFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Utf8 { cause, .. } => Some(cause),
            Self::Decode { cause, .. } => Some(cause.as_ref()),
            Self::Signatures(cause) => Some(cause.as_ref()),
            Self::Admission(cause) => Some(cause),
            Self::Declaration { .. } => None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PdsContractPort {
    pub type_id: String,
    pub encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PdsContractOperation {
    pub identity: String,
    pub method: String,
    pub path: String,
    pub params: String,
    pub input: PdsContractPort,
    pub output: PdsContractPort,
}

#[derive(Deserialize)]
struct Adapter {
    schema: String,
    identity: String,
    revision: String,
    operations: Vec<PdsContractOperation>,
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    identity: String,
    type_id: String,
}

#[derive(Deserialize)]
struct Manifest {
    identity: String,
    revision: String,
    operation_roots: Vec<String>,
    operation_eligibility: Vec<Eligibility>,
    record_roots: Vec<RecordRoot>,
}

#[derive(Deserialize)]
struct Eligibility {
    definition: String,
    eligible: bool,
}

#[derive(Deserialize)]
struct RecordRoot {
    definition: String,
    type_id: String,
    active: bool,
}

#[derive(Debug)]
pub struct PdsContracts {
    graph: SemanticGraph,
    operations: BTreeMap<String, PdsContractOperation>,
    record_roots: BTreeMap<String, String>,
    type_refs: BTreeMap<String, TypeRef>,
}

fn declaration(declaration: impl Into<String>, condition: impl Into<String>) -> PdsContractFailure {
    PdsContractFailure::Declaration {
        declaration: declaration.into(),
        condition: condition.into(),
    }
}

fn decode<T: serde::de::DeserializeOwned>(
    artifact: &'static str,
    bytes: &[u8],
) -> Result<T, PdsContractFailure> {
    serde_json::from_slice(bytes).map_err(|cause| PdsContractFailure::Decode {
        artifact,
        cause: Arc::new(cause),
    })
}

impl PdsContracts {
    pub fn embedded() -> Result<Arc<Self>, PdsContractFailure> {
        static CONTRACTS: OnceLock<Result<Arc<PdsContracts>, PdsContractFailure>> = OnceLock::new();
        CONTRACTS
            .get_or_init(|| {
                Self::admit(SIGNATURES, ADAPTER, MANIFEST, xrpc_route_table()).map(Arc::new)
            })
            .clone()
    }

    fn admit(
        signatures: &[u8],
        adapter: &[u8],
        manifest: &[u8],
        routes: &[XrpcRouteSpec],
    ) -> Result<Self, PdsContractFailure> {
        let text = std::str::from_utf8(signatures).map_err(|cause| PdsContractFailure::Utf8 {
            artifact: "signatures",
            cause,
        })?;
        let signatures = decode_type_signatures(text)
            .map_err(|cause| PdsContractFailure::Signatures(Arc::new(cause)))?;
        let graph = check_type_signatures(&signatures).map_err(PdsContractFailure::Admission)?;
        let adapter: Adapter = decode("adapter", adapter)?;
        let manifest: Manifest = decode("manifest", manifest)?;
        if adapter.schema != "atproto-adapter-library@1"
            || adapter.identity != manifest.identity
            || adapter.revision != manifest.revision
            || adapter.identity != signatures.identity
            || adapter.revision != signatures.revision
        {
            return Err(declaration(
                "artifact identity",
                "schema, identity or revision differs",
            ));
        }
        let type_refs = graph
            .nodes
            .iter()
            .map(|node| {
                (
                    node.reference.definition_name.to_string(),
                    node.reference.clone(),
                )
            })
            .collect();
        let mut context = Self {
            graph,
            operations: BTreeMap::new(),
            record_roots: BTreeMap::new(),
            type_refs,
        };
        for operation in adapter.operations {
            let signature = signatures
                .definitions
                .iter()
                .find(|definition| definition.id == operation.identity)
                .and_then(|definition| match &definition.shape {
                    SignatureDefinitionShape::Operation(contract) => Some(contract),
                    _ => None,
                })
                .ok_or_else(|| {
                    declaration(&operation.identity, "operation signature is unresolved")
                })?;
            let params = signature
                .inputs
                .iter()
                .find(|port| port.id == "params")
                .map(|port| &port.contract.type_id);
            let input = signature
                .inputs
                .iter()
                .find(|port| port.id == "input")
                .map(|port| &port.contract.type_id);
            let output = signature
                .outcomes
                .iter()
                .find(|outcome| outcome.form == OutcomeForm::Success)
                .and_then(|outcome| outcome.value_ports.iter().find(|port| port.id == "output"))
                .map(|port| &port.contract.type_id);
            if params != Some(&operation.params)
                || input != Some(&operation.input.type_id)
                || output != Some(&operation.output.type_id)
            {
                return Err(declaration(
                    &operation.identity,
                    "adapter ports differ from admitted operation signature",
                ));
            }
            for id in [
                &operation.params,
                &operation.input.type_id,
                &operation.output.type_id,
            ] {
                if context.type_ref(id).is_none() {
                    return Err(declaration(id, "operation port TypeId is unresolved"));
                }
            }
            for port in [&operation.input, &operation.output] {
                let node = context
                    .type_ref(&port.type_id)
                    .and_then(|reference| context.graph.find_type(reference))
                    .ok_or_else(|| {
                        declaration(&port.type_id, "operation port TypeId is unresolved")
                    })?;
                let encoding = match &node.shape {
                    TypeShape::Unit => None,
                    TypeShape::RawBody { encoding } => Some(encoding.as_str()),
                    _ => Some("application/json"),
                };
                if port.encoding.as_deref() != encoding {
                    return Err(declaration(
                        &port.type_id,
                        "adapter encoding differs from admitted port shape",
                    ));
                }
            }
            let identity = operation.identity.clone();
            if context
                .operations
                .insert(identity.clone(), operation)
                .is_some()
            {
                return Err(declaration(identity, "duplicate operation"));
            }
        }
        let route_roots: BTreeSet<_> = routes.iter().map(|route| route.nsid.to_owned()).collect();
        let operation_roots: BTreeSet<_> = context.operations.keys().cloned().collect();
        let manifest_roots: BTreeSet<_> = manifest.operation_roots.into_iter().collect();
        let eligible: BTreeSet<_> = manifest
            .operation_eligibility
            .into_iter()
            .filter(|entry| entry.eligible)
            .map(|entry| entry.definition)
            .collect();
        if route_roots.len() != routes.len()
            || route_roots != operation_roots
            || route_roots != manifest_roots
            || route_roots != eligible
        {
            return Err(declaration("operation roots", format!("compiled routes {route_roots:?}, adapter {operation_roots:?}, manifest {manifest_roots:?}, eligible {eligible:?}")));
        }
        for route in routes {
            let Some(operation) = context.operations.get(route.nsid) else {
                return Err(declaration(
                    route.nsid,
                    format!("operation {} missing from adapter", route.nsid),
                ));
            };
            let method = match route.method {
                XrpcRouteMethod::Get => "GET",
                XrpcRouteMethod::Post => "POST",
            };
            if operation.method != method || operation.path != format!("/xrpc/{}", route.nsid) {
                return Err(declaration(
                    route.nsid,
                    format!(
                        "expected {method} /xrpc/{}, observed {} {}",
                        route.nsid, operation.method, operation.path
                    ),
                ));
            }
        }
        let declared_records: BTreeSet<_> = adapter
            .records
            .iter()
            .map(|record| record.identity.clone())
            .collect();
        let manifest_records: BTreeSet<_> = manifest
            .record_roots
            .iter()
            .map(|root| root.definition.clone())
            .collect();
        if declared_records.len() != adapter.records.len()
            || manifest_records.len() != manifest.record_roots.len()
            || declared_records != manifest_records
        {
            return Err(declaration(
                "record roots",
                "adapter and manifest record declarations differ",
            ));
        }
        let records: BTreeMap<_, _> = adapter
            .records
            .into_iter()
            .map(|record| (record.identity, record.type_id))
            .collect();
        for root in manifest.record_roots {
            if records.get(&root.definition) != Some(&root.type_id) {
                return Err(declaration(
                    root.definition,
                    "record root differs from adapter declaration",
                ));
            }
            if root.active {
                if context.type_ref(&root.type_id).is_none() {
                    return Err(declaration(
                        root.type_id,
                        "record root TypeId is unresolved",
                    ));
                }
                context.record_roots.insert(root.definition, root.type_id);
            }
        }
        Ok(context)
    }

    pub fn graph(&self) -> &SemanticGraph {
        &self.graph
    }
    pub fn profile(&self) -> &VersionedSemanticProfile {
        self.graph.profile()
    }
    pub fn operation(&self, nsid: &str) -> Option<&PdsContractOperation> {
        self.operations.get(nsid)
    }
    pub fn record_roots(&self) -> &BTreeMap<String, String> {
        &self.record_roots
    }
    pub fn type_ref(&self, type_id: &str) -> Option<&TypeRef> {
        self.type_refs.get(type_id)
    }
    pub fn output_is_absent(&self, nsid: &str) -> bool {
        self.operation(nsid)
            .and_then(|operation| self.type_ref(&operation.output.type_id))
            .and_then(|reference| self.graph.find_type(reference))
            .is_some_and(|node| matches!(node.shape, TypeShape::Unit))
    }
}

#[derive(Debug)]
pub(crate) enum ContractValueFailure {
    Declaration(String),
    Defaults(necoherence::semantic_validation::DefaultFailure),
    Value(necoherence::semantic_types::ValueDecision),
    Runtime(necoherence::semantic_codegen_runtime::RuntimeFailure),
    Number(necoherence::exact_json::NumberFailure),
}

#[derive(Debug)]
pub(crate) enum ExactJsonBytesFailure {
    Utf8(std::str::Utf8Error),
    Runtime(necoherence::semantic_codegen_runtime::RuntimeFailure),
}

impl std::fmt::Display for ExactJsonBytesFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Utf8(cause) => write!(f, "{cause}"),
            Self::Runtime(cause) => write!(f, "{cause}"),
        }
    }
}

impl std::error::Error for ExactJsonBytesFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Utf8(cause) => Some(cause),
            Self::Runtime(cause) => Some(cause),
        }
    }
}

fn value_message(failure: &necoherence::semantic_types::ValueFailure) -> String {
    use necoherence::semantic_types::{PathStep, ValueCondition};
    let mut path = "$".to_owned();
    for step in &failure.value_path {
        match step {
            PathStep::Field(name) => path.push_str(&format!(".{name}")),
            PathStep::Index(index) => path.push_str(&format!("[{index}]")),
            PathStep::Variant(name) => path.push_str(&format!(".{name}")),
        }
    }
    let condition = match &failure.condition {
        ValueCondition::MissingRequired => "required value is absent",
        ValueCondition::NullNotAllowed => "null is not allowed",
        ValueCondition::WrongValueKind(_) => "value has the wrong type",
        ValueCondition::ConstMismatch => "value differs from the required constant",
        ValueCondition::EnumMismatch => "value is outside the declared choices",
        ValueCondition::BelowMinimum => "value is below the minimum",
        ValueCondition::AboveMaximum => "value exceeds the maximum",
        ValueCondition::IntegerDomain => "value must be an admitted integer",
        ValueCondition::StringLength => "string length is outside the allowed range",
        ValueCondition::ArrayLength => "array length is outside the allowed range",
        ValueCondition::BytesLength => "byte length is outside the allowed range",
        ValueCondition::Format(_) | ValueCondition::KeyFormat(_) => "value has an invalid format",
        ValueCondition::InvalidBytes => "bytes are invalid",
        ValueCondition::InvalidWrapper(_) => "wrapper is invalid",
        ValueCondition::InvalidTag => "tag is invalid",
        ValueCondition::ReservedForm => "value uses a reserved form",
        ValueCondition::NoBranchSelected => "value does not select a union branch",
        ValueCondition::Uninhabited => "type has no values",
        ValueCondition::DuplicateField(_) => "field occurs more than once",
        ValueCondition::UnexpectedField(_) => "field is not declared",
        ValueCondition::InvalidDataModel => "value violates the data model",
        ValueCondition::ReferenceCycle => "type reference contains a cycle",
    };
    format!("{path}: {condition}")
}

pub(crate) fn parse_exact_json_str(
    text: &str,
) -> Result<necoherence::exact_json::JsonValue, necoherence::semantic_codegen_runtime::RuntimeFailure>
{
    necoherence::semantic_codegen_runtime::decode_json(text)
}

pub(crate) fn encode_exact_json_bytes(
    value: &necoherence::exact_json::JsonValue,
) -> Result<Vec<u8>, necoherence::exact_json::NumberFailure> {
    necoherence::semantic_codegen_runtime::encode_json(value).map(String::into_bytes)
}

#[derive(Debug)]
pub(crate) enum ExactJsonSerdeFailure {
    Number(necoherence::exact_json::NumberFailure),
    Serde(serde_json::Error),
}

impl std::fmt::Display for ExactJsonSerdeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(cause) => write!(f, "{cause}"),
            Self::Serde(cause) => write!(f, "{cause}"),
        }
    }
}

impl std::error::Error for ExactJsonSerdeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Number(cause) => Some(cause),
            Self::Serde(cause) => Some(cause),
        }
    }
}

pub(crate) fn encode_exact_to_serde_value(
    value: &necoherence::exact_json::JsonValue,
) -> Result<serde_json::Value, ExactJsonSerdeFailure> {
    let text = necoherence::semantic_codegen_runtime::encode_json(value)
        .map_err(ExactJsonSerdeFailure::Number)?;
    serde_json::from_str(&text).map_err(ExactJsonSerdeFailure::Serde)
}

pub(crate) fn parse_exact_json_bytes(
    bytes: &[u8],
) -> Result<necoherence::exact_json::JsonValue, ExactJsonBytesFailure> {
    let text = std::str::from_utf8(bytes).map_err(ExactJsonBytesFailure::Utf8)?;
    parse_exact_json_str(text).map_err(ExactJsonBytesFailure::Runtime)
}

impl std::fmt::Display for ContractValueFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use necoherence::semantic_types::ValueDecision;
        use necoherence::semantic_validation::{DefaultFailure, ValidationFailure};
        match self {
            Self::Declaration(message) => write!(f, "$: {message}"),
            Self::Defaults(DefaultFailure::Evaluation(ValidationFailure::Value(value)))
            | Self::Value(ValueDecision::Rejected(value)) => f.write_str(&value_message(value)),
            Self::Defaults(_) => f.write_str("$: parameters cannot be decoded with defaults"),
            Self::Value(_) => f.write_str("$: value contract is unresolved"),
            Self::Runtime(_) | Self::Number(_) => {
                f.write_str("$: value cannot be encoded or interpreted as an integer")
            }
        }
    }
}

impl std::error::Error for ContractValueFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(cause) => Some(cause),
            Self::Number(cause) => Some(cause),
            _ => None,
        }
    }
}

impl PdsContracts {
    fn port_reference(&self, nsid: &str, port: &str) -> Result<&TypeRef, ContractValueFailure> {
        let operation = self.operation(nsid).ok_or_else(|| {
            ContractValueFailure::Declaration("operation is unresolved".to_owned())
        })?;
        let id = match port {
            "params" => &operation.params,
            "input" => &operation.input.type_id,
            _ => &operation.output.type_id,
        };
        self.type_ref(id)
            .ok_or_else(|| ContractValueFailure::Declaration("port type is unresolved".to_owned()))
    }

    pub(crate) fn port_is_unit(&self, nsid: &str, port: &str) -> bool {
        self.port_reference(nsid, port)
            .ok()
            .and_then(|reference| self.graph.find_type(reference))
            .is_some_and(|node| matches!(node.shape, TypeShape::Unit))
    }

    pub(crate) fn validate_raw(
        &self,
        nsid: &str,
        port: &str,
        mime: &str,
    ) -> Result<(), ContractValueFailure> {
        let reference = self.port_reference(nsid, port)?;
        match self.graph.find_type(reference).map(|node| &node.shape) {
            Some(TypeShape::RawBody { encoding }) if encoding == "*/*" || encoding == mime => {
                Ok(())
            }
            _ => Err(ContractValueFailure::Declaration(format!(
                "{port} requires its declared raw MIME type"
            ))),
        }
    }

    pub(crate) fn validate_port(
        &self,
        nsid: &str,
        port: &str,
        value: &necoherence::exact_json::JsonValue,
    ) -> Result<(), ContractValueFailure> {
        let reference = self.port_reference(nsid, port)?;
        let mut validator = necoherence::semantic_validation::PreparedValidator::new(
            &self.graph,
            necoherence::semantic_validation::FormatWorkspace::empty(),
        );
        match validator.accepts_value(reference, value) {
            necoherence::semantic_types::ValueDecision::Accepted => Ok(()),
            decision => Err(ContractValueFailure::Value(decision)),
        }
    }

    pub(crate) fn decode_params(
        &self,
        nsid: &str,
        value: necoherence::exact_json::JsonValue,
    ) -> Result<necoherence::exact_json::JsonValue, ContractValueFailure> {
        use necoherence::exact_json::JsonValue;
        let value = if self.port_is_unit(nsid, "params")
            && matches!(&value, JsonValue::Obj(fields) if fields.is_empty())
        {
            JsonValue::Null
        } else {
            value
        };
        let text = necoherence::semantic_codegen_runtime::encode_json(&value)
            .map_err(ContractValueFailure::Number)?;
        let validator = necoherence::semantic_validation::PreparedValidator::new(
            &self.graph,
            necoherence::semantic_validation::FormatWorkspace::empty(),
        );
        let defaulted = necoherence::semantic_validation::decode_with_defaults(
            &validator,
            self.port_reference(nsid, "params")?,
            &text,
        )
        .map_err(ContractValueFailure::Defaults)?;
        self.normalize_numbers(defaulted.value().clone())
    }

    pub(crate) fn normalize_numbers(
        &self,
        value: necoherence::exact_json::JsonValue,
    ) -> Result<necoherence::exact_json::JsonValue, ContractValueFailure> {
        use necoherence::exact_json::JsonValue;
        match &value {
            JsonValue::Dec(_) => {
                necoherence::semantic_codegen_runtime::integer_decode(self.profile(), None, value)
                    .map(JsonValue::Int)
                    .map_err(ContractValueFailure::Runtime)
            }
            JsonValue::Arr(items) => items
                .iter()
                .cloned()
                .map(|value| self.normalize_numbers(value))
                .collect::<Result<Vec<_>, _>>()
                .map(JsonValue::Arr),
            JsonValue::Obj(fields) => fields
                .iter()
                .cloned()
                .map(|(name, value)| self.normalize_numbers(value).map(|value| (name, value)))
                .collect::<Result<Vec<_>, _>>()
                .map(JsonValue::Obj),
            _ => Ok(value),
        }
    }
}

pub(crate) const BUNDLED_SOURCE_REVISION: &str = "877e6293b93b2c32342b2023ab4f0c0e1cce643a";

impl XrpcRouteSpec {
    pub fn output_is_absent(&self) -> bool {
        PdsContracts::embedded().is_ok_and(|contracts| contracts.output_is_absent(self.nsid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_apply_parameter_defaults_and_normalize_exact_integers() {
        use necoherence::exact_json::JsonValue;
        let contracts = PdsContracts::embedded().unwrap();
        let nsid = "app.bsky.feed.getTimeline";
        let empty = contracts
            .decode_params(nsid, JsonValue::Obj(vec![]))
            .unwrap();
        let number = contracts
            .decode_params(
                nsid,
                JsonValue::Obj(vec![("limit".into(), JsonValue::Int(50.into()))]),
            )
            .unwrap();
        let decimal = contracts
            .decode_params(
                nsid,
                JsonValue::Obj(vec![("limit".into(), JsonValue::Dec("50.0".into()))]),
            )
            .unwrap();
        assert_eq!(empty, number);
        assert_eq!(decimal, number);
        let value = parse_exact_json_str(
            r#"{"known":9007199254740993.0,"unknown":[9.007199254740993e15]}"#,
        )
        .unwrap();
        assert_eq!(
            contracts.normalize_numbers(value).unwrap(),
            parse_exact_json_str(r#"{"known":9007199254740993,"unknown":[9007199254740993]}"#)
                .unwrap(),
        );
    }

    #[test]
    fn ports_distinguish_unit_raw_and_json_values() {
        use necoherence::exact_json::JsonValue;
        let contracts = PdsContracts::embedded().unwrap();
        let nsid = "com.atproto.server.activateAccount";
        assert!(contracts
            .validate_port(nsid, "input", &JsonValue::Null)
            .is_ok());
        for value in [JsonValue::Obj(vec![]), JsonValue::Arr(vec![])] {
            assert!(contracts.validate_port(nsid, "input", &value).is_err());
            assert!(contracts.validate_port(nsid, "output", &value).is_err());
        }
        for (nsid, port, mime) in [
            ("com.atproto.repo.uploadBlob", "input", "image/png"),
            (
                "com.atproto.repo.importRepo",
                "input",
                "application/vnd.ipld.car",
            ),
            (
                "com.atproto.sync.getBlob",
                "output",
                "application/octet-stream",
            ),
            (
                "com.atproto.sync.getRepo",
                "output",
                "application/vnd.ipld.car",
            ),
            (
                "com.atproto.sync.getRecord",
                "output",
                "application/vnd.ipld.car",
            ),
        ] {
            assert!(contracts.validate_raw(nsid, port, mime).is_ok());
        }
        assert!(contracts
            .validate_raw("com.atproto.repo.importRepo", "input", "application/json",)
            .is_err());
        let failure = contracts
            .validate_port(
                "app.bsky.feed.getTimeline",
                "output",
                &JsonValue::Arr(vec![]),
            )
            .unwrap_err();
        assert_eq!(failure.to_string(), "$: value has the wrong type");
    }

    #[test]
    fn contracts_admit_all_routes_records_and_profile() {
        let contracts = PdsContracts::embedded().expect("embedded contracts");
        assert_eq!(contracts.operations.len(), 37);
        assert_eq!(contracts.record_roots.len(), 24);
        assert!(!contracts
            .record_roots
            .contains_key("community.lexicon.preference.ai"));
        assert_eq!(contracts.profile(), contracts.graph().profile());
        assert_eq!(contracts.profile().reference.identity, "atproto-data-model");
        assert!(contracts.output_is_absent("com.atproto.server.activateAccount"));
        for route in xrpc_route_table() {
            let operation = contracts.operation(route.nsid).expect("route operation");
            for id in [
                &operation.params,
                &operation.input.type_id,
                &operation.output.type_id,
            ] {
                assert!(contracts.type_ref(id).is_some());
            }
        }
    }

    #[test]
    fn contracts_reject_missing_or_changed_route() {
        let routes = xrpc_route_table();
        assert!(matches!(
            PdsContracts::admit(SIGNATURES, ADAPTER, MANIFEST, &routes[1..]),
            Err(PdsContractFailure::Declaration { .. })
        ));
        let mut changed = routes.to_vec();
        changed[0].method = XrpcRouteMethod::Post;
        assert!(matches!(
            PdsContracts::admit(SIGNATURES, ADAPTER, MANIFEST, &changed),
            Err(PdsContractFailure::Declaration { .. })
        ));
    }

    #[test]
    fn contracts_reject_broken_artifacts_with_typed_failures() {
        let routes = xrpc_route_table();
        assert!(matches!(
            PdsContracts::admit(b"{", ADAPTER, MANIFEST, routes),
            Err(PdsContractFailure::Signatures(_))
        ));
        assert!(matches!(
            PdsContracts::admit(SIGNATURES, b"{", MANIFEST, routes),
            Err(PdsContractFailure::Decode {
                artifact: "adapter",
                ..
            })
        ));
        assert!(matches!(
            PdsContracts::admit(SIGNATURES, ADAPTER, b"{", routes),
            Err(PdsContractFailure::Decode {
                artifact: "manifest",
                ..
            })
        ));
    }
}
