use crate::did_key::{parse_did_key, KeyAlgorithm};
use crate::encoding::{base58btc_decode, base64url_decode_strict, base64url_encode};
use crate::failure::{IdentityFailure, IdentityFailureKind, IdentityHashFailure};
use crate::types::{DidDocument, SourceKind};
use neco_atproto_core::{Cid, Datetime, Did};
use neco_cbor::CborValue;
use neco_sha2::Sha256;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

fn failure(operation: &str, origin: &str, locator: &str, condition: &str) -> IdentityFailure {
    IdentityFailure::new(
        IdentityFailureKind::Plc,
        operation,
        origin,
        locator,
        condition,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlcService {
    service_type: String,
    endpoint: String,
}
impl PlcService {
    pub fn new(service_type: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            service_type: service_type.into(),
            endpoint: endpoint.into(),
        }
    }
    pub fn service_type(&self) -> &str {
        &self.service_type
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// Signs a SHA-256 prehash and returns a raw 64-byte ECDSA signature.
pub trait PlcSigner {
    fn sign(&self, prehash: &[u8; 32]) -> Result<[u8; 64], IdentityFailure>;
    fn did_key(&self) -> &str;
}

#[derive(Debug, Clone, Default)]
pub struct PlcOperationBuilder {
    rotation_keys: Vec<String>,
    verification_methods: BTreeMap<String, String>,
    also_known_as: Vec<String>,
    services: BTreeMap<String, PlcService>,
}
impl PlcOperationBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn rotation_key(mut self, key: impl Into<String>) -> Self {
        self.rotation_keys.push(key.into());
        self
    }
    pub fn verification_method(mut self, name: impl Into<String>, key: impl Into<String>) -> Self {
        self.verification_methods.insert(name.into(), key.into());
        self
    }
    pub fn also_known_as(mut self, uri: impl Into<String>) -> Self {
        self.also_known_as.push(uri.into());
        self
    }
    pub fn handle(self, handle: &neco_atproto_core::Handle) -> Self {
        self.also_known_as(format!("at://{}", handle.as_str()))
    }
    pub fn service(mut self, name: impl Into<String>, service: PlcService) -> Self {
        self.services.insert(name.into(), service);
        self
    }
    pub fn pds_endpoint(self, endpoint: impl Into<String>) -> Self {
        self.service(
            "atproto_pds",
            PlcService::new("AtprotoPersonalDataServer", endpoint),
        )
    }
    pub fn build_genesis(self) -> Result<UnsignedPlcOperation, IdentityFailure> {
        self.build(None)
    }
    pub fn build_update(
        self,
        previous: &VerifiedPlcState,
    ) -> Result<UnsignedPlcOperation, IdentityFailure> {
        if previous.deactivated() {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DidDeactivated,
                "build_plc_update",
                "verified previous state",
                "prev",
                "previous operation is a tombstone",
            ));
        }
        self.build(Some(previous.cid().as_str()))
    }
    fn build(self, prev: Option<&str>) -> Result<UnsignedPlcOperation, IdentityFailure> {
        let services: serde_json::Map<String, Value> = self
            .services
            .into_iter()
            .map(|(name, s)| (name, json!({"type":s.service_type,"endpoint":s.endpoint})))
            .collect();
        UnsignedPlcOperation::new(
            json!({"type":"plc_operation","rotationKeys":self.rotation_keys,"verificationMethods":self.verification_methods,"alsoKnownAs":self.also_known_as,"services":services,"prev":prev}),
            "supplied operation builder",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedPlcOperation {
    raw: Value,
    bytes: Vec<u8>,
    origin: String,
}
impl UnsignedPlcOperation {
    pub fn new(raw: Value, origin: impl Into<String>) -> Result<Self, IdentityFailure> {
        let origin = origin.into();
        validate_schema(&raw, false, false, &origin, "operation")?;
        let bytes = canonical_bytes(&raw, &origin, "operation")?;
        Ok(Self { raw, bytes, origin })
    }
    pub fn tombstone(previous: &VerifiedPlcState) -> Result<Self, IdentityFailure> {
        if previous.deactivated() {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DidDeactivated,
                "build_plc_tombstone",
                "verified previous state",
                "prev",
                "previous operation is a tombstone",
            ));
        }
        Self::new(
            json!({"type":"plc_tombstone","prev":previous.cid().as_str()}),
            "verified previous state",
        )
    }
    pub fn raw(&self) -> &Value {
        &self.raw
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn sign_genesis(
        self,
        signer: &dyn PlcSigner,
    ) -> Result<SignedPlcOperation, IdentityFailure> {
        if self.raw["type"] != "plc_operation" || !self.raw["prev"].is_null() {
            return Err(failure(
                "sign_plc_genesis",
                &self.origin,
                "prev",
                "current genesis operation required",
            ));
        }
        let authority = rotation_keys(&self.raw);
        self.sign(signer, authority)
    }
    pub fn sign_update(
        self,
        signer: &dyn PlcSigner,
        previous: &VerifiedPlcState,
    ) -> Result<SignedPlcOperation, IdentityFailure> {
        if previous.deactivated() {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DidDeactivated,
                "sign_plc_update",
                &self.origin,
                "prev",
                "previous operation is a tombstone",
            ));
        }
        if self.raw["prev"].as_str() != Some(previous.cid().as_str()) {
            return Err(failure(
                "sign_plc_update",
                &self.origin,
                "prev",
                "operation must reference supplied previous state",
            ));
        }
        self.sign(signer, previous.rotation_keys())
    }
    fn sign(
        self,
        signer: &dyn PlcSigner,
        authority: Vec<String>,
    ) -> Result<SignedPlcOperation, IdentityFailure> {
        if !authority.iter().any(|key| key == signer.did_key()) {
            return Err(IdentityFailure::new(
                IdentityFailureKind::Signature,
                "sign_plc_operation",
                &self.origin,
                "signer",
                "signer is outside previous rotation authority",
            ));
        }
        let digest = Sha256::digest(&self.bytes).map_err(|cause| {
            failure(
                "sign_plc_operation",
                &self.origin,
                "sig",
                "operation digest failed",
            )
            .with_hash(IdentityHashFailure::Digest(cause))
        })?;
        let signature = signer.sign(&digest).map_err(|cause| {
            failure("sign_plc_operation", &self.origin, "sig", "signer failed").with_cause(cause)
        })?;
        let mut raw = self.raw;
        raw["sig"] = Value::String(base64url_encode(&signature));
        SignedPlcOperation::validate(raw, &authority, &self.origin, "operation")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPlcOperation {
    raw: Value,
    bytes: Vec<u8>,
    cid: Cid,
    genesis_did: Option<Did>,
    signer_index: usize,
}
impl SignedPlcOperation {
    pub fn decode_genesis(raw: Value, origin: &str) -> Result<Self, IdentityFailure> {
        validate_schema(&raw, true, true, origin, "operation")?;
        if !raw["prev"].is_null() {
            return Err(failure(
                "decode_plc_genesis",
                origin,
                "prev",
                "genesis operation required",
            ));
        }
        let authority = rotation_keys(&raw);
        Self::validate(raw, &authority, origin, "operation")
    }

    pub fn decode_update(
        raw: Value,
        previous: &VerifiedPlcState,
        origin: &str,
    ) -> Result<Self, IdentityFailure> {
        if previous.deactivated() {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DidDeactivated,
                "decode_plc_update",
                origin,
                "prev",
                "previous operation is a tombstone",
            ));
        }
        validate_schema(&raw, true, true, origin, "operation")?;
        if raw["prev"].as_str() != Some(previous.cid().as_str()) {
            return Err(failure(
                "decode_plc_update",
                origin,
                "prev",
                "operation must reference supplied previous state",
            ));
        }
        Self::validate(raw, &previous.rotation_keys(), origin, "operation")
    }

    fn validate(
        raw: Value,
        authority: &[String],
        origin: &str,
        locator: &str,
    ) -> Result<Self, IdentityFailure> {
        validate_schema(&raw, true, true, origin, locator)?;
        let bytes = canonical_bytes(&raw, origin, locator)?;
        if bytes.len() > 7500 {
            return Err(failure(
                "validate_plc_operation",
                origin,
                locator,
                "signed DAG-CBOR exceeds 7500 bytes",
            ));
        }
        let mut unsigned = raw.clone();
        unsigned.as_object_mut().unwrap().remove("sig");
        let unsigned_bytes = canonical_bytes(&unsigned, origin, locator)?;
        let digest = Sha256::digest(&unsigned_bytes).map_err(|cause| {
            failure(
                "validate_plc_operation",
                origin,
                locator,
                "operation digest failed",
            )
            .with_hash(IdentityHashFailure::Digest(cause))
        })?;
        let signer_index = verify_signature(
            &digest,
            raw["sig"].as_str().unwrap(),
            authority,
            origin,
            locator,
        )?;
        let cid = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &bytes)
                .map_err(|cause| {
                    failure("compute_plc_cid", origin, locator, "CID computation failed")
                        .with_hash(IdentityHashFailure::Cid(cause))
                })?
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .map_err(|e| {
            failure(
                "compute_plc_cid",
                origin,
                locator,
                "computed CID construction failed",
            )
            .with_witness(format!("{:?}", e.condition()))
        })?;
        let genesis_did = if raw["prev"].is_null() {
            let hash = Sha256::digest(&bytes).map_err(|cause| {
                failure("compute_plc_did", origin, locator, "DID digest failed")
                    .with_hash(IdentityHashFailure::Digest(cause))
            })?;
            let spelling = format!("did:plc:{}", &neco_cid::base32lower_encode(&hash)[..24]);
            Some(Did::new(spelling).map_err(|e| {
                failure(
                    "compute_plc_did",
                    origin,
                    locator,
                    "computed DID construction failed",
                )
                .with_witness(format!("{:?}", e.condition()))
            })?)
        } else {
            None
        };
        Ok(Self {
            raw,
            bytes,
            cid,
            genesis_did,
            signer_index,
        })
    }
    pub fn raw(&self) -> &Value {
        &self.raw
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn genesis_did(&self) -> Option<&Did> {
        self.genesis_did.as_ref()
    }
    pub fn signer_index(&self) -> usize {
        self.signer_index
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogEntry {
    did: Did,
    cid: Cid,
    raw: Value,
    nullified: bool,
    created_at: Datetime,
}
impl AuditLogEntry {
    pub fn did(&self) -> &Did {
        &self.did
    }
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn operation(&self) -> &Value {
        &self.raw
    }
    pub fn nullified(&self) -> bool {
        self.nullified
    }
    pub fn created_at(&self) -> &Datetime {
        &self.created_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLog {
    expected: Did,
    entries: Vec<AuditLogEntry>,
    origin: String,
    raw: Vec<u8>,
}
impl AuditLog {
    pub fn decode(
        expected: Did,
        raw: &[u8],
        origin: impl Into<String>,
    ) -> Result<Self, IdentityFailure> {
        let origin = origin.into();
        let fail = |locator: &str, condition: &str| {
            failure("decode_plc_audit", &origin, locator, condition).with_raw(raw.to_vec())
        };
        let value: Value =
            serde_json::from_slice(raw).map_err(|_| fail("log", "malformed JSON"))?;
        let values = value
            .as_array()
            .ok_or_else(|| fail("log", "audit log must be an array"))?;
        let mut entries = Vec::new();
        for (index, value) in values.iter().enumerate() {
            let locator = format!("entry[{index}]");
            let string = |field: &str| {
                value
                    .get(field)
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail(&format!("{locator}.{field}"), "string field required"))
            };
            let did = Did::new(string("did")?).map_err(|e| {
                fail(&format!("{locator}.did"), "invalid DID syntax")
                    .with_witness(format!("{:?}", e.condition()))
            })?;
            let cid = Cid::new(string("cid")?).map_err(|e| {
                fail(&format!("{locator}.cid"), "invalid CID syntax")
                    .with_witness(format!("{:?}", e.condition()))
            })?;
            let created_at = Datetime::new(string("createdAt")?).map_err(|e| {
                fail(
                    &format!("{locator}.createdAt"),
                    "invalid directory timestamp",
                )
                .with_witness(format!("{:?}", e.condition()))
            })?;
            let nullified = value
                .get("nullified")
                .and_then(Value::as_bool)
                .ok_or_else(|| fail(&format!("{locator}.nullified"), "boolean field required"))?;
            let operation = value
                .get("operation")
                .ok_or_else(|| fail(&locator, "operation field required"))?
                .clone();
            validate_schema(&operation, true, true, &origin, &locator)
                .map_err(|cause| fail(&locator, "invalid operation schema").with_cause(cause))?;
            entries.push(AuditLogEntry {
                did,
                cid,
                raw: operation,
                nullified,
                created_at,
            });
        }
        Ok(Self {
            expected,
            entries,
            origin,
            raw: raw.to_vec(),
        })
    }
    pub fn entries(&self) -> &[AuditLogEntry] {
        &self.entries
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn raw_observation(&self) -> &[u8] {
        &self.raw
    }
    pub fn verify(&self) -> Result<VerifiedPlcState, IdentityFailure> {
        let fail = |index: usize, condition: &str| {
            failure(
                "verify_plc_audit",
                &self.origin,
                &format!("entry[{index}]"),
                condition,
            )
            .with_raw(self.raw.clone())
        };
        if self.entries.is_empty() {
            return Err(fail(0, "audit log is empty"));
        }
        let mut by_cid = HashMap::<String, usize>::new();
        let mut verified = Vec::<SignedPlcOperation>::new();
        let mut parents = Vec::<Option<usize>>::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.did != self.expected {
                return Err(fail(index, "entry DID differs from expected DID"));
            }
            if index > 0
                && entry
                    .created_at
                    .compare(&self.entries[index - 1].created_at)
                    == std::cmp::Ordering::Less
            {
                return Err(fail(index, "directory timestamps are not ordered"));
            }
            let parent = if let Some(prev) = entry.raw["prev"].as_str() {
                Some(*by_cid.get(prev).ok_or_else(|| {
                    fail(index, "prev must reference an earlier verified operation")
                })?)
            } else {
                if index != 0 {
                    return Err(fail(index, "only the first entry may be genesis"));
                }
                None
            };
            let authority = parent
                .map(|p| rotation_keys(verified[p].raw()))
                .unwrap_or_else(|| rotation_keys(&entry.raw));
            let operation = SignedPlcOperation::validate(
                entry.raw.clone(),
                &authority,
                &self.origin,
                &format!("entry[{index}]"),
            )
            .map_err(|cause| fail(index, "operation verification failed").with_cause(cause))?;
            if index == 0 {
                if entry.nullified {
                    return Err(fail(index, "genesis may not be nullified"));
                }
                if operation.genesis_did() != Some(&self.expected) {
                    return Err(fail(index, "signed genesis bytes derive a different DID"));
                }
            }
            if operation.cid() != &entry.cid {
                return Err(fail(index, "signed operation bytes derive a different CID"));
            }
            if by_cid
                .insert(entry.cid.as_str().to_owned(), index)
                .is_some()
            {
                return Err(fail(index, "duplicate operation CID"));
            }
            parents.push(parent);
            verified.push(operation);
        }
        let mut active = vec![0usize];
        for index in 1..self.entries.len() {
            let parent =
                parents[index].ok_or_else(|| fail(index, "non-genesis operation requires prev"))?;
            if active.last().copied() != Some(parent) {
                let fork_position = active
                    .iter()
                    .position(|entry| *entry == parent)
                    .ok_or_else(|| fail(index, "recovery prev is outside the active chain"))?;
                let invalidated = active[fork_position + 1];
                if verified[index].signer_index() >= verified[invalidated].signer_index() {
                    return Err(fail(index, "recovery signer has no higher authority"));
                }
                if !self.entries[index]
                    .created_at
                    .within_seconds_after(&self.entries[invalidated].created_at, 72 * 3600)
                {
                    return Err(fail(index, "recovery exceeds exact 72-hour window"));
                }
                active.truncate(fork_position + 1);
            }
            active.push(index);
        }
        let active_indices: HashSet<usize> = active.iter().copied().collect();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.nullified != !active_indices.contains(&index) {
                return Err(fail(
                    index,
                    "directory nullified flags differ from replayed active chain",
                ));
            }
        }
        let latest = *active
            .last()
            .ok_or_else(|| fail(0, "validated log is empty"))?;
        Ok(VerifiedPlcState {
            did: self.expected.clone(),
            current: verified[latest].clone(),
            origin: self.origin.clone(),
            directory_assumption: DirectoryOrderAssumption {
                timestamps: self.entries.iter().map(|e| e.created_at.clone()).collect(),
                order: self.entries.iter().map(|e| e.cid.clone()).collect(),
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryOrderAssumption {
    timestamps: Vec<Datetime>,
    order: Vec<Cid>,
}
impl DirectoryOrderAssumption {
    pub fn timestamps(&self) -> &[Datetime] {
        &self.timestamps
    }
    pub fn operation_order(&self) -> &[Cid] {
        &self.order
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPlcState {
    did: Did,
    current: SignedPlcOperation,
    origin: String,
    directory_assumption: DirectoryOrderAssumption,
}
impl VerifiedPlcState {
    pub fn from_genesis(genesis: &SignedPlcOperation) -> Result<Self, IdentityFailure> {
        let did = genesis.genesis_did().cloned().ok_or_else(|| {
            failure(
                "construct_plc_state",
                "supplied signed operation",
                "prev",
                "signed genesis required",
            )
        })?;
        Ok(Self {
            did,
            current: genesis.clone(),
            origin: "local signature verification".to_owned(),
            directory_assumption: DirectoryOrderAssumption {
                timestamps: vec![],
                order: vec![],
            },
        })
    }
    pub fn apply(&self, operation: &SignedPlcOperation) -> Result<Self, IdentityFailure> {
        let current =
            SignedPlcOperation::decode_update(operation.raw().clone(), self, &self.origin)?;
        Ok(Self {
            did: self.did.clone(),
            current,
            origin: self.origin.clone(),
            directory_assumption: self.directory_assumption.clone(),
        })
    }
    pub fn did(&self) -> &Did {
        &self.did
    }
    pub fn cid(&self) -> &Cid {
        self.current.cid()
    }
    pub fn operation(&self) -> &SignedPlcOperation {
        &self.current
    }
    pub fn directory_assumption(&self) -> &DirectoryOrderAssumption {
        &self.directory_assumption
    }
    pub fn deactivated(&self) -> bool {
        self.current.raw["type"] == "plc_tombstone"
    }
    pub fn rotation_keys(&self) -> Vec<String> {
        rotation_keys(self.current.raw())
    }
    pub fn document(&self) -> Result<DidDocument, IdentityFailure> {
        if self.deactivated() {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DidDeactivated,
                "derive_plc_document",
                &self.origin,
                "operation",
                "DID is deactivated",
            ));
        }
        let raw = self.current.raw();
        let (aliases, methods, services) = if raw["type"] == "create" {
            (
                json!([format!("at://{}", raw["handle"].as_str().unwrap())]),
                json!({"atproto":raw["signingKey"]}),
                json!({"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":raw["service"]}}),
            )
        } else {
            (
                raw["alsoKnownAs"].clone(),
                raw["verificationMethods"].clone(),
                raw["services"].clone(),
            )
        };
        let methods: Vec<Value> = methods.as_object().unwrap().iter().map(|(name,key)| json!({"id":format!("{}#{name}",self.did.as_str()),"type":"Multikey","controller":self.did.as_str(),"publicKeyMultibase":key.as_str().unwrap().strip_prefix("did:key:").unwrap()})).collect();
        let services: Vec<Value> = services.as_object().unwrap().iter().map(|(name,service)| json!({"id":format!("#{name}"),"type":service["type"],"serviceEndpoint":service["endpoint"]})).collect();
        let value = json!({"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],"id":self.did.as_str(),"alsoKnownAs":aliases,"verificationMethod":methods,"service":services});
        let bytes = serde_json::to_vec(&value).map_err(|e| {
            failure(
                "derive_plc_document",
                &self.origin,
                "document",
                "JSON encoding failed",
            )
            .with_witness(e.to_string())
        })?;
        crate::document::decode_did_document(&self.did, &bytes, &self.origin, SourceKind::Plc)
    }
}

fn rotation_keys(raw: &Value) -> Vec<String> {
    match raw["type"].as_str() {
        Some("plc_operation") => raw["rotationKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect(),
        Some("create") => vec![
            raw["recoveryKey"].as_str().unwrap().to_owned(),
            raw["signingKey"].as_str().unwrap().to_owned(),
        ],
        _ => vec![],
    }
}

fn validate_schema(
    raw: &Value,
    signed: bool,
    allow_legacy: bool,
    origin: &str,
    locator: &str,
) -> Result<(), IdentityFailure> {
    let fail = |field: &str, condition: &str| {
        failure(
            "validate_plc_schema",
            origin,
            &format!("{locator}.{field}"),
            condition,
        )
    };
    let object = raw
        .as_object()
        .ok_or_else(|| fail("operation", "operation must be an object"))?;
    let kind = raw["type"]
        .as_str()
        .ok_or_else(|| fail("type", "operation type required"))?;
    let fields: &[&str] = match kind {
        "plc_operation" => &[
            "type",
            "rotationKeys",
            "verificationMethods",
            "alsoKnownAs",
            "services",
            "prev",
        ],
        "plc_tombstone" => &["type", "prev"],
        "create" if allow_legacy => &[
            "type",
            "signingKey",
            "recoveryKey",
            "handle",
            "service",
            "prev",
        ],
        _ => return Err(fail("type", "unsupported operation schema")),
    };
    if object.len() != fields.len() + usize::from(signed)
        || fields.iter().any(|f| !object.contains_key(*f))
        || (signed && !raw["sig"].is_string())
    {
        return Err(fail("operation", "exact operation fields required"));
    }
    if object
        .keys()
        .any(|k| !fields.contains(&k.as_str()) && !(signed && k == "sig"))
    {
        return Err(fail("operation", "unknown operation field"));
    }
    if kind == "plc_tombstone" && !raw["prev"].is_string() {
        return Err(fail("prev", "tombstone prev must be a CID"));
    }
    if kind == "create" && !raw["prev"].is_null() {
        return Err(fail("prev", "legacy create is genesis-only"));
    }
    if !raw["prev"].is_null() {
        let prev = raw["prev"]
            .as_str()
            .ok_or_else(|| fail("prev", "prev must be a CID or null"))?;
        let cid = neco_cid::Cid::from_multibase(prev)
            .map_err(|e| fail("prev", "invalid prev CID").with_witness(e.to_string()))?;
        if cid.codec() != neco_cid::Codec::DagCbor {
            return Err(fail("prev", "prev must use dag-cbor codec"));
        }
    }
    if kind == "plc_operation" {
        let keys = raw["rotationKeys"]
            .as_array()
            .ok_or_else(|| fail("rotationKeys", "rotation keys must be an array"))?;
        if !(1..=5).contains(&keys.len()) {
            return Err(fail(
                "rotationKeys",
                "rotation key count must be 1 through 5",
            ));
        }
        let mut unique = HashSet::new();
        for (index, key) in keys.iter().enumerate() {
            let key = key
                .as_str()
                .ok_or_else(|| fail("rotationKeys", "rotation key must be a string"))?;
            if !unique.insert(key) {
                return Err(fail("rotationKeys", "rotation keys must be unique"));
            }
            parse_did_key(key).map_err(|cause| {
                fail(&format!("rotationKeys[{index}]"), "invalid rotation key").with_cause(cause)
            })?;
        }
        let methods = raw["verificationMethods"]
            .as_object()
            .ok_or_else(|| fail("verificationMethods", "verification methods must be a map"))?;
        for (name, key) in methods {
            let key = key
                .as_str()
                .ok_or_else(|| fail("verificationMethods", "verification key must be a string"))?;
            let base58 = key
                .strip_prefix("did:key:z")
                .ok_or_else(|| fail(name, "verification key requires base58btc did:key"))?;
            let bytes = base58btc_decode(base58).map_err(|e| {
                fail(name, "invalid verification key encoding").with_witness(format!("{e:?}"))
            })?;
            if bytes.is_empty() {
                return Err(fail(name, "verification key is empty"));
            }
        }
        let aliases = raw["alsoKnownAs"]
            .as_array()
            .ok_or_else(|| fail("alsoKnownAs", "aliases must be an array"))?;
        if aliases.iter().any(|v| !v.is_string()) {
            return Err(fail("alsoKnownAs", "aliases must be strings"));
        }
        let services = raw["services"]
            .as_object()
            .ok_or_else(|| fail("services", "services must be a map"))?;
        for (name, service) in services {
            if !service.as_object().is_some_and(|m| {
                m.len() == 2 && m.contains_key("type") && m.contains_key("endpoint")
            }) || !service["type"].is_string()
                || !service["endpoint"].is_string()
            {
                return Err(fail(
                    name,
                    "service requires exact type and endpoint strings",
                ));
            }
        }
    }
    if kind == "create" {
        for field in ["signingKey", "recoveryKey"] {
            let key = raw[field]
                .as_str()
                .ok_or_else(|| fail(field, "legacy key must be a string"))?;
            parse_did_key(key)
                .map_err(|cause| fail(field, "invalid legacy key").with_cause(cause))?;
        }
        if !raw["handle"].is_string() || !raw["service"].is_string() {
            return Err(fail("create", "legacy handle and service must be strings"));
        }
    }
    Ok(())
}

fn canonical_bytes(raw: &Value, origin: &str, locator: &str) -> Result<Vec<u8>, IdentityFailure> {
    fn cbor(value: &Value) -> Option<CborValue> {
        match value {
            Value::String(s) => Some(CborValue::Text(s.clone())),
            Value::Null => Some(CborValue::Null),
            Value::Array(v) => Some(CborValue::Array(
                v.iter().map(cbor).collect::<Option<Vec<_>>>()?,
            )),
            Value::Object(v) => Some(CborValue::Map(
                v.iter()
                    .map(|(k, v)| Some((CborValue::Text(k.clone()), cbor(v)?)))
                    .collect::<Option<Vec<_>>>()?,
            )),
            _ => None,
        }
    }
    let value = cbor(raw).ok_or_else(|| {
        failure(
            "encode_plc_operation",
            origin,
            locator,
            "operation contains unsupported CBOR value",
        )
    })?;
    neco_cbor::encode_dag(&value).map_err(|e| {
        failure(
            "encode_plc_operation",
            origin,
            locator,
            "DAG-CBOR encoding failed",
        )
        .with_witness(format!("{e:?}"))
    })
}

fn verify_signature(
    digest: &[u8; 32],
    encoded: &str,
    authority: &[String],
    origin: &str,
    locator: &str,
) -> Result<usize, IdentityFailure> {
    let fail = |condition: &str| {
        IdentityFailure::new(
            IdentityFailureKind::Signature,
            "verify_plc_signature",
            origin,
            format!("{locator}.sig"),
            condition,
        )
    };
    let bytes = base64url_decode_strict(encoded)
        .map_err(|e| fail("signature is not strict base64url").with_witness(format!("{e:?}")))?;
    let bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| fail("signature must be raw64"))?;
    let mut causes = Vec::new();
    for (index, key) in authority.iter().enumerate() {
        let key = parse_did_key(key)
            .map_err(|cause| fail("invalid signature authority key").with_cause(cause))?;
        let valid = match key.algorithm() {
            KeyAlgorithm::Secp256k1 => {
                let public = neco_secp::PublicKey::from_sec1_bytes(key.compressed_public_key())
                    .map_err(|e| {
                        fail("invalid secp256k1 authority").with_witness(format!("{e:?}"))
                    })?;
                public
                    .verify_ecdsa_prehash(*digest, &neco_secp::EcdsaSignature::from_bytes(bytes))
                    .map_err(|e| format!("{e:?}"))
            }
            KeyAlgorithm::P256 => {
                let public = neco_p256::PublicKey::from_sec1_bytes(key.compressed_public_key())
                    .map_err(|e| fail("invalid P-256 authority").with_witness(format!("{e:?}")))?;
                public
                    .verify_ecdsa_prehash(*digest, &neco_p256::EcdsaSignature::from_bytes(bytes))
                    .map_err(|e| format!("{e:?}"))
            }
        };
        match valid {
            Ok(()) => return Ok(index),
            Err(condition) => causes.push(format!("key[{index}]:{condition}")),
        }
    }
    Err(fail("no rotation authority verifies a low-S signature").with_witness(causes.join(";")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did_key::{encode_did_key, ParsedDidKey};

    struct Signer {
        secret: neco_secp::SecretKey,
        did_key: String,
    }

    impl PlcSigner for Signer {
        fn did_key(&self) -> &str {
            &self.did_key
        }

        fn sign(&self, prehash: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
            self.secret
                .sign_ecdsa_prehash(*prehash)
                .map(|signature| signature.to_bytes())
                .map_err(|error| {
                    failure(
                        "sign_test_genesis",
                        "test-key",
                        "sig",
                        &format!("{error:?}"),
                    )
                })
        }
    }

    #[test]
    fn decode_genesis_preserves_signed_state_and_rejects_invalid_operations() {
        let secret = neco_secp::SecretKey::from_bytes([19; 32]).expect("secret");
        let bytes = secret.public_key().expect("public key").to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes).expect("validated key");
        let signer = Signer {
            secret,
            did_key: encode_did_key(&key),
        };
        let signed = PlcOperationBuilder::new()
            .rotation_key(signer.did_key())
            .verification_method("atproto", signer.did_key())
            .handle(&neco_atproto_core::Handle::new("alice.test").expect("handle"))
            .pds_endpoint("https://pds.example")
            .build_genesis()
            .expect("unsigned genesis")
            .sign_genesis(&signer)
            .expect("signed genesis");
        let decoded = SignedPlcOperation::decode_genesis(signed.raw().clone(), "stored-genesis")
            .expect("decoded genesis");
        assert_eq!(decoded, signed);
        assert_eq!(
            VerifiedPlcState::from_genesis(&decoded)
                .expect("decoded state")
                .document()
                .expect("decoded document"),
            VerifiedPlcState::from_genesis(&signed)
                .expect("signed state")
                .document()
                .expect("signed document"),
        );

        let mut tampered = signed.raw().clone();
        tampered["alsoKnownAs"] = json!(["at://mallory.test"]);
        assert_eq!(
            SignedPlcOperation::decode_genesis(tampered, "tampered")
                .unwrap_err()
                .kind(),
            IdentityFailureKind::Signature
        );

        let mut update = signed.raw().clone();
        update["prev"] = Value::String(signed.cid().as_str().to_owned());
        let error = SignedPlcOperation::decode_genesis(update, "update").unwrap_err();
        assert_eq!(error.origin(), "update");
        assert_eq!(error.locator(), "prev");

        for invalid in [
            Value::Null,
            json!({"type": "plc_operation", "prev": null}),
            json!({"type": "plc_operation", "rotationKeys": [42], "prev": null}),
        ] {
            assert!(SignedPlcOperation::decode_genesis(invalid, "malformed").is_err());
        }
        let mut invalid_signature = signed.raw().clone();
        invalid_signature["sig"] = json!("");
        assert!(
            SignedPlcOperation::decode_genesis(invalid_signature, "invalid-signature").is_err()
        );
    }
}
