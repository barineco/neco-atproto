use crate::did_key::{parse_did_key, SRule};
use crate::ecdsa_signature::EcdsaSignature;
use crate::encoding::base58btc_decode;
use crate::failure::{IdentityFailure, IdentityFailureKind, IdentityHashFailure};
use crate::types::{DidDocument, SourceKind};
use neco_atproto_core::{Cid, Datetime, Did};
use neco_cbor::CborValue;
use neco_sha2::Sha256;
use necoherence::exact_json::{parse_json_text, JsonValue};
use necoherence::semantic_codegen_runtime as rt;
use std::collections::{BTreeMap, HashMap, HashSet};

fn json_field<'a>(value: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    match value {
        JsonValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn json_str(value: &JsonValue) -> Option<&str> {
    match value {
        JsonValue::Str(text) => Some(text.as_str()),
        _ => None,
    }
}

fn json_bool(value: &JsonValue) -> Option<bool> {
    match value {
        JsonValue::Bool(flag) => Some(*flag),
        _ => None,
    }
}

fn json_arr(value: &JsonValue) -> Option<&[JsonValue]> {
    match value {
        JsonValue::Arr(items) => Some(items.as_slice()),
        _ => None,
    }
}

fn json_obj(value: &JsonValue) -> Option<&[(String, JsonValue)]> {
    match value {
        JsonValue::Obj(members) => Some(members.as_slice()),
        _ => None,
    }
}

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
        let services: Vec<(String, JsonValue)> = self
            .services
            .into_iter()
            .map(|(name, s)| {
                (
                    name,
                    JsonValue::Obj(vec![
                        ("type".to_owned(), JsonValue::Str(s.service_type)),
                        ("endpoint".to_owned(), JsonValue::Str(s.endpoint)),
                    ]),
                )
            })
            .collect();
        let verification_methods: Vec<(String, JsonValue)> = self
            .verification_methods
            .into_iter()
            .map(|(k, v)| (k, JsonValue::Str(v)))
            .collect();
        let prev_value = match prev {
            Some(cid) => JsonValue::Str(cid.to_owned()),
            None => JsonValue::Null,
        };
        UnsignedPlcOperation::new(
            JsonValue::Obj(vec![
                (
                    "type".to_owned(),
                    JsonValue::Str("plc_operation".to_owned()),
                ),
                (
                    "rotationKeys".to_owned(),
                    JsonValue::Arr(self.rotation_keys.into_iter().map(JsonValue::Str).collect()),
                ),
                (
                    "verificationMethods".to_owned(),
                    JsonValue::Obj(verification_methods),
                ),
                (
                    "alsoKnownAs".to_owned(),
                    JsonValue::Arr(self.also_known_as.into_iter().map(JsonValue::Str).collect()),
                ),
                ("services".to_owned(), JsonValue::Obj(services)),
                ("prev".to_owned(), prev_value),
            ]),
            "supplied operation builder",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedPlcOperation {
    raw: JsonValue,
    bytes: Vec<u8>,
    origin: String,
}
impl UnsignedPlcOperation {
    pub fn new(raw: JsonValue, origin: impl Into<String>) -> Result<Self, IdentityFailure> {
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
            JsonValue::Obj(vec![
                (
                    "type".to_owned(),
                    JsonValue::Str("plc_tombstone".to_owned()),
                ),
                (
                    "prev".to_owned(),
                    JsonValue::Str(previous.cid().as_str().to_owned()),
                ),
            ]),
            "verified previous state",
        )
    }
    pub fn raw(&self) -> &JsonValue {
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
        if json_field(&self.raw, "type").and_then(json_str) != Some("plc_operation")
            || !json_field(&self.raw, "prev").is_some_and(|v| matches!(v, JsonValue::Null))
        {
            return Err(failure(
                "sign_plc_genesis",
                &self.origin,
                "prev",
                "current genesis operation required",
            ));
        }
        let authority = extract_rotation_keys(&self.raw, &self.origin, "operation")?;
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
        if json_field(&self.raw, "prev").and_then(json_str) != Some(previous.cid().as_str()) {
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
        let JsonValue::Obj(ref mut object) = raw else {
            return Err(failure(
                "sign_plc_operation",
                &self.origin,
                "operation",
                "operation must be an object",
            ));
        };
        object.retain(|(k, _)| k != "sig");
        object.push((
            "sig".to_owned(),
            JsonValue::Str(neco_base64::encode_url(&signature)),
        ));
        SignedPlcOperation::validate(raw, &authority, &self.origin, "operation")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPlcOperation {
    raw: JsonValue,
    bytes: Vec<u8>,
    cid: Cid,
    genesis_did: Option<Did>,
    signer_index: usize,
    rotation_keys: Vec<String>,
}
impl SignedPlcOperation {
    pub fn decode_genesis(raw: JsonValue, origin: &str) -> Result<Self, IdentityFailure> {
        validate_schema(&raw, true, true, origin, "operation")?;
        if !json_field(&raw, "prev").is_some_and(|v| matches!(v, JsonValue::Null)) {
            return Err(failure(
                "decode_plc_genesis",
                origin,
                "prev",
                "genesis operation required",
            ));
        }
        let authority = extract_rotation_keys(&raw, origin, "operation")?;
        Self::validate(raw, &authority, origin, "operation")
    }

    pub fn decode_update(
        raw: JsonValue,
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
        if json_field(&raw, "prev").and_then(json_str) != Some(previous.cid().as_str()) {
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
        raw: JsonValue,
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
        let JsonValue::Obj(ref mut object) = unsigned else {
            return Err(failure(
                "validate_plc_operation",
                origin,
                locator,
                "operation must be an object",
            ));
        };
        object.retain(|(k, _)| k != "sig");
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
        let sig = json_field(&raw, "sig").and_then(json_str).ok_or_else(|| {
            failure(
                "validate_plc_operation",
                origin,
                locator,
                "signature string required",
            )
        })?;
        let signer_index = verify_signature(&digest, sig, authority, origin, locator)?;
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
            .with_source(e)
        })?;
        let genesis_did = if json_field(&raw, "prev").is_some_and(|v| matches!(v, JsonValue::Null))
        {
            let hash = Sha256::digest(&bytes).map_err(|cause| {
                failure("compute_plc_did", origin, locator, "DID digest failed")
                    .with_hash(IdentityHashFailure::Digest(cause))
            })?;
            let encoded_hash = neco_cid::base32lower_encode(&hash);
            let prefix = encoded_hash.get(..24).ok_or_else(|| {
                failure(
                    "compute_plc_did",
                    origin,
                    locator,
                    "computed DID digest encoding too short",
                )
            })?;
            let spelling = format!("did:plc:{prefix}");
            Some(Did::new(spelling).map_err(|e| {
                failure(
                    "compute_plc_did",
                    origin,
                    locator,
                    "computed DID construction failed",
                )
                .with_source(e)
            })?)
        } else {
            None
        };
        let rotation_keys = extract_rotation_keys(&raw, origin, locator)?;
        Ok(Self {
            raw,
            bytes,
            cid,
            genesis_did,
            signer_index,
            rotation_keys,
        })
    }
    pub fn raw(&self) -> &JsonValue {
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
    raw: JsonValue,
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
    pub fn operation(&self) -> &JsonValue {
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
        let text =
            std::str::from_utf8(raw).map_err(|e| fail("log", "malformed JSON").with_source(e))?;
        let value =
            parse_json_text(text).map_err(|e| fail("log", "malformed JSON").with_source(e))?;
        let values = json_arr(&value).ok_or_else(|| fail("log", "audit log must be an array"))?;
        let mut entries = Vec::new();
        for (index, value) in values.iter().enumerate() {
            let locator = format!("entry[{index}]");
            let string = |field: &str| {
                json_field(value, field)
                    .and_then(json_str)
                    .ok_or_else(|| fail(&format!("{locator}.{field}"), "string field required"))
            };
            let did = Did::new(string("did")?).map_err(|e| {
                fail(&format!("{locator}.did"), "invalid DID syntax").with_source(e)
            })?;
            let cid = Cid::new(string("cid")?).map_err(|e| {
                fail(&format!("{locator}.cid"), "invalid CID syntax").with_source(e)
            })?;
            let created_at = Datetime::new(string("createdAt")?).map_err(|e| {
                fail(
                    &format!("{locator}.createdAt"),
                    "invalid directory timestamp",
                )
                .with_source(e)
            })?;
            let nullified = json_field(value, "nullified")
                .and_then(json_bool)
                .ok_or_else(|| fail(&format!("{locator}.nullified"), "boolean field required"))?;
            let operation = json_field(value, "operation")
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
        let mut previous_created_at: Option<&Datetime> = None;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.did != self.expected {
                return Err(fail(index, "entry DID differs from expected DID"));
            }
            if let Some(prev_created_at) = previous_created_at {
                if entry.created_at.compare(prev_created_at) == std::cmp::Ordering::Less {
                    return Err(fail(index, "directory timestamps are not ordered"));
                }
            }
            previous_created_at = Some(&entry.created_at);
            let parent = if let Some(prev) = json_field(&entry.raw, "prev").and_then(json_str) {
                Some(*by_cid.get(prev).ok_or_else(|| {
                    fail(index, "prev must reference an earlier verified operation")
                })?)
            } else {
                if index != 0 {
                    return Err(fail(index, "only the first entry may be genesis"));
                }
                None
            };
            let entry_locator = format!("entry[{index}]");
            let authority = match parent {
                Some(p) => verified
                    .get(p)
                    .ok_or_else(|| {
                        fail(index, "prev must reference an earlier verified operation")
                    })?
                    .rotation_keys
                    .clone(),
                None => extract_rotation_keys(&entry.raw, &self.origin, &entry_locator)?,
            };
            let operation = SignedPlcOperation::validate(
                entry.raw.clone(),
                &authority,
                &self.origin,
                &entry_locator,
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
        for (index, entry) in self.entries.iter().enumerate().skip(1) {
            let parent = parents
                .get(index)
                .copied()
                .flatten()
                .ok_or_else(|| fail(index, "non-genesis operation requires prev"))?;
            if active.last().copied() != Some(parent) {
                let fork_position = active
                    .iter()
                    .position(|active_entry| *active_entry == parent)
                    .ok_or_else(|| fail(index, "recovery prev is outside the active chain"))?;
                let Some(&invalidated) = active.get(fork_position + 1) else {
                    return Err(fail(index, "recovery prev is outside the active chain"));
                };
                let (Some(current_op), Some(invalidated_op)) =
                    (verified.get(index), verified.get(invalidated))
                else {
                    return Err(fail(index, "operation index out of range"));
                };
                if current_op.signer_index() >= invalidated_op.signer_index() {
                    return Err(fail(index, "recovery signer has no higher authority"));
                }
                let Some(invalidated_entry) = self.entries.get(invalidated) else {
                    return Err(fail(index, "invalidated entry index out of range"));
                };
                if !entry
                    .created_at
                    .within_seconds_after(&invalidated_entry.created_at, 72 * 3600)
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
        let current = verified
            .get(latest)
            .ok_or_else(|| fail(0, "validated log is empty"))?
            .clone();
        Ok(VerifiedPlcState {
            did: self.expected.clone(),
            current,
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
        json_field(&self.current.raw, "type").and_then(json_str) == Some("plc_tombstone")
    }
    pub fn rotation_keys(&self) -> Vec<String> {
        self.current.rotation_keys.clone()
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
        let (aliases, methods, services) = if json_field(raw, "type").and_then(json_str)
            == Some("create")
        {
            let handle = json_field(raw, "handle")
                .and_then(json_str)
                .ok_or_else(|| {
                    failure(
                        "derive_plc_document",
                        &self.origin,
                        "handle",
                        "legacy handle must be a string",
                    )
                })?;
            let signing_key = json_field(raw, "signingKey").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "signingKey",
                    "legacy signingKey required",
                )
            })?;
            let service = json_field(raw, "service").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "service",
                    "legacy service required",
                )
            })?;
            (
                JsonValue::Arr(vec![JsonValue::Str(format!("at://{handle}"))]),
                JsonValue::Obj(vec![("atproto".to_owned(), signing_key.clone())]),
                JsonValue::Obj(vec![(
                    "atproto_pds".to_owned(),
                    JsonValue::Obj(vec![
                        (
                            "type".to_owned(),
                            JsonValue::Str("AtprotoPersonalDataServer".to_owned()),
                        ),
                        ("endpoint".to_owned(), service.clone()),
                    ]),
                )]),
            )
        } else {
            let also_known_as = json_field(raw, "alsoKnownAs").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "alsoKnownAs",
                    "aliases must be an array",
                )
            })?;
            let verification_methods = json_field(raw, "verificationMethods").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "verificationMethods",
                    "verification methods must be a map",
                )
            })?;
            let services = json_field(raw, "services").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "services",
                    "services must be a map",
                )
            })?;
            (
                also_known_as.clone(),
                verification_methods.clone(),
                services.clone(),
            )
        };
        let methods_object = json_obj(&methods).ok_or_else(|| {
            failure(
                "derive_plc_document",
                &self.origin,
                "verificationMethods",
                "verification methods must be a map",
            )
        })?;
        let mut encoded_methods = Vec::with_capacity(methods_object.len());
        for (name, key) in methods_object {
            let key_str = json_str(key).ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "verificationMethods",
                    "verification key must be a string",
                )
            })?;
            let multibase = key_str.strip_prefix("did:key:").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "verificationMethods",
                    "verification key requires did:key prefix",
                )
            })?;
            encoded_methods.push(JsonValue::Obj(vec![
                (
                    "id".to_owned(),
                    JsonValue::Str(format!("{}#{name}", self.did.as_str())),
                ),
                ("type".to_owned(), JsonValue::Str("Multikey".to_owned())),
                (
                    "controller".to_owned(),
                    JsonValue::Str(self.did.as_str().to_owned()),
                ),
                (
                    "publicKeyMultibase".to_owned(),
                    JsonValue::Str(multibase.to_owned()),
                ),
            ]));
        }
        let services_object = json_obj(&services).ok_or_else(|| {
            failure(
                "derive_plc_document",
                &self.origin,
                "services",
                "services must be a map",
            )
        })?;
        let mut encoded_services = Vec::with_capacity(services_object.len());
        for (name, service) in services_object {
            let service_type = json_field(service, "type").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "services",
                    "service type required",
                )
            })?;
            let endpoint = json_field(service, "endpoint").ok_or_else(|| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "services",
                    "service endpoint required",
                )
            })?;
            encoded_services.push(JsonValue::Obj(vec![
                ("id".to_owned(), JsonValue::Str(format!("#{name}"))),
                ("type".to_owned(), service_type.clone()),
                ("serviceEndpoint".to_owned(), endpoint.clone()),
            ]));
        }
        let value = JsonValue::Obj(vec![
            (
                "@context".to_owned(),
                JsonValue::Arr(vec![
                    JsonValue::Str("https://www.w3.org/ns/did/v1".to_owned()),
                    JsonValue::Str("https://w3id.org/security/multikey/v1".to_owned()),
                ]),
            ),
            (
                "id".to_owned(),
                JsonValue::Str(self.did.as_str().to_owned()),
            ),
            ("alsoKnownAs".to_owned(), aliases),
            (
                "verificationMethod".to_owned(),
                JsonValue::Arr(encoded_methods),
            ),
            ("service".to_owned(), JsonValue::Arr(encoded_services)),
        ]);
        let bytes = rt::encode_json(&value)
            .map(String::into_bytes)
            .map_err(|e| {
                failure(
                    "derive_plc_document",
                    &self.origin,
                    "document",
                    "JSON encoding failed",
                )
                .with_source(e)
            })?;
        crate::document::decode_did_document(&self.did, &bytes, &self.origin, SourceKind::Plc)
    }
}

fn extract_rotation_keys(
    raw: &JsonValue,
    origin: &str,
    locator: &str,
) -> Result<Vec<String>, IdentityFailure> {
    match json_field(raw, "type").and_then(json_str) {
        Some("plc_operation") => {
            let keys = json_field(raw, "rotationKeys")
                .and_then(json_arr)
                .ok_or_else(|| {
                    failure(
                        "validate_plc_schema",
                        origin,
                        &format!("{locator}.rotationKeys"),
                        "rotation keys must be an array",
                    )
                })?;
            let mut result = Vec::with_capacity(keys.len());
            for key in keys {
                let key = json_str(key).ok_or_else(|| {
                    failure(
                        "validate_plc_schema",
                        origin,
                        &format!("{locator}.rotationKeys"),
                        "rotation key must be a string",
                    )
                })?;
                result.push(key.to_owned());
            }
            Ok(result)
        }
        Some("create") => {
            let recovery = json_field(raw, "recoveryKey")
                .and_then(json_str)
                .ok_or_else(|| {
                    failure(
                        "validate_plc_schema",
                        origin,
                        &format!("{locator}.recoveryKey"),
                        "legacy key must be a string",
                    )
                })?;
            let signing = json_field(raw, "signingKey")
                .and_then(json_str)
                .ok_or_else(|| {
                    failure(
                        "validate_plc_schema",
                        origin,
                        &format!("{locator}.signingKey"),
                        "legacy key must be a string",
                    )
                })?;
            Ok(vec![recovery.to_owned(), signing.to_owned()])
        }
        _ => Ok(vec![]),
    }
}

fn validate_schema(
    raw: &JsonValue,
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
    let object = json_obj(raw).ok_or_else(|| fail("operation", "operation must be an object"))?;
    let obj_get = |key: &str| object.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let kind = obj_get("type")
        .and_then(json_str)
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
        || fields.iter().any(|f| obj_get(f).is_none())
        || (signed && !obj_get("sig").is_some_and(|v| json_str(v).is_some()))
    {
        return Err(fail("operation", "exact operation fields required"));
    }
    if object
        .iter()
        .any(|(k, _)| !fields.contains(&k.as_str()) && !(signed && k == "sig"))
    {
        return Err(fail("operation", "unknown operation field"));
    }
    if kind == "plc_tombstone" && !obj_get("prev").is_some_and(|v| json_str(v).is_some()) {
        return Err(fail("prev", "tombstone prev must be a CID"));
    }
    if kind == "create" && !obj_get("prev").is_some_and(|v| matches!(v, JsonValue::Null)) {
        return Err(fail("prev", "legacy create is genesis-only"));
    }
    if let Some(prev_value) = obj_get("prev") {
        if !matches!(prev_value, JsonValue::Null) {
            let prev =
                json_str(prev_value).ok_or_else(|| fail("prev", "prev must be a CID or null"))?;
            let cid = neco_cid::Cid::from_multibase(prev)
                .map_err(|e| fail("prev", "invalid prev CID").with_source(e))?;
            if cid.codec() != neco_cid::Codec::DagCbor {
                return Err(fail("prev", "prev must use dag-cbor codec"));
            }
        }
    }
    if kind == "plc_operation" {
        let keys = obj_get("rotationKeys")
            .and_then(json_arr)
            .ok_or_else(|| fail("rotationKeys", "rotation keys must be an array"))?;
        if !(1..=5).contains(&keys.len()) {
            return Err(fail(
                "rotationKeys",
                "rotation key count must be 1 through 5",
            ));
        }
        let mut unique = HashSet::new();
        for (index, key) in keys.iter().enumerate() {
            let key = json_str(key)
                .ok_or_else(|| fail("rotationKeys", "rotation key must be a string"))?;
            if !unique.insert(key) {
                return Err(fail("rotationKeys", "rotation keys must be unique"));
            }
            parse_did_key(key).map_err(|cause| {
                fail(&format!("rotationKeys[{index}]"), "invalid rotation key").with_cause(cause)
            })?;
        }
        let methods = obj_get("verificationMethods")
            .and_then(json_obj)
            .ok_or_else(|| fail("verificationMethods", "verification methods must be a map"))?;
        for (name, key) in methods {
            let key = json_str(key)
                .ok_or_else(|| fail("verificationMethods", "verification key must be a string"))?;
            let base58 = key
                .strip_prefix("did:key:z")
                .ok_or_else(|| fail(name, "verification key requires base58btc did:key"))?;
            let bytes = base58btc_decode(base58)
                .map_err(|e| fail(name, "invalid verification key encoding").with_source(e))?;
            if bytes.is_empty() {
                return Err(fail(name, "verification key is empty"));
            }
        }
        let aliases = obj_get("alsoKnownAs")
            .and_then(json_arr)
            .ok_or_else(|| fail("alsoKnownAs", "aliases must be an array"))?;
        if aliases.iter().any(|v| json_str(v).is_none()) {
            return Err(fail("alsoKnownAs", "aliases must be strings"));
        }
        let services = obj_get("services")
            .and_then(json_obj)
            .ok_or_else(|| fail("services", "services must be a map"))?;
        for (name, service) in services {
            if !json_obj(service).is_some_and(|m| {
                m.len() == 2
                    && m.iter().any(|(k, v)| k == "type" && json_str(v).is_some())
                    && m.iter()
                        .any(|(k, v)| k == "endpoint" && json_str(v).is_some())
            }) {
                return Err(fail(
                    name,
                    "service requires exact type and endpoint strings",
                ));
            }
        }
    }
    if kind == "create" {
        for field in ["signingKey", "recoveryKey"] {
            let key = obj_get(field)
                .and_then(json_str)
                .ok_or_else(|| fail(field, "legacy key must be a string"))?;
            parse_did_key(key)
                .map_err(|cause| fail(field, "invalid legacy key").with_cause(cause))?;
        }
        if !obj_get("handle").is_some_and(|v| json_str(v).is_some())
            || !obj_get("service").is_some_and(|v| json_str(v).is_some())
        {
            return Err(fail("create", "legacy handle and service must be strings"));
        }
    }
    Ok(())
}

fn canonical_bytes(
    raw: &JsonValue,
    origin: &str,
    locator: &str,
) -> Result<Vec<u8>, IdentityFailure> {
    fn cbor(value: &JsonValue) -> Option<CborValue> {
        match value {
            JsonValue::Str(s) => Some(CborValue::Text(s.clone())),
            JsonValue::Null => Some(CborValue::Null),
            JsonValue::Arr(v) => Some(CborValue::Array(
                v.iter().map(cbor).collect::<Option<Vec<_>>>()?,
            )),
            JsonValue::Obj(v) => Some(CborValue::Map(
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
        .with_source(e)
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
    let bytes = neco_base64::decode_url_strict(encoded)
        .map_err(|e| fail("signature is not strict base64url").with_source(e))?;
    let signature = EcdsaSignature::from_bytes(&bytes)
        .map_err(|e| fail("signature must be raw64").with_source(e))?;
    let mut causes = Vec::new();
    for (index, key) in authority.iter().enumerate() {
        let key = parse_did_key(key)
            .map_err(|cause| fail("invalid signature authority key").with_cause(cause))?;
        match key.verify_prehash(digest, &signature, SRule::LowSRequired) {
            Ok(()) => return Ok(index),
            Err(cause) => causes.push(fail("signature verification failed").with_source(cause)),
        }
    }
    Err(fail("no rotation authority verifies a low-S signature").with_contributing(causes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};

    fn set_obj_field(value: &mut JsonValue, key: &str, new_val: JsonValue) {
        let JsonValue::Obj(ref mut members) = value else {
            panic!("expected object");
        };
        if let Some((_, slot)) = members.iter_mut().find(|(k, _)| k == key) {
            *slot = new_val;
        } else {
            members.push((key.to_owned(), new_val));
        }
    }

    fn exact(value: serde_json::Value) -> JsonValue {
        rt::decode_json(&value.to_string()).unwrap()
    }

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
        let decoded_doc = VerifiedPlcState::from_genesis(&decoded)
            .expect("decoded state")
            .document()
            .expect("decoded document");
        let signed_doc = VerifiedPlcState::from_genesis(&signed)
            .expect("signed state")
            .document()
            .expect("signed document");
        assert_eq!(decoded_doc.id(), signed_doc.id());
        assert_eq!(decoded_doc.raw(), signed_doc.raw());
        assert_eq!(decoded_doc.origin(), signed_doc.origin());
        assert_eq!(decoded_doc.source_kind(), signed_doc.source_kind());
        assert_eq!(decoded_doc.claimed_handle(), signed_doc.claimed_handle());
        assert_eq!(
            decoded_doc.signing_key().expect("decoded signing key"),
            signed_doc.signing_key().expect("signed signing key")
        );
        assert_eq!(
            decoded_doc.pds_endpoint().expect("decoded pds"),
            signed_doc.pds_endpoint().expect("signed pds")
        );

        let mut tampered = signed.raw().clone();
        set_obj_field(
            &mut tampered,
            "alsoKnownAs",
            exact(serde_json::json!(["at://mallory.test"])),
        );
        assert_eq!(
            SignedPlcOperation::decode_genesis(tampered, "tampered")
                .unwrap_err()
                .kind(),
            IdentityFailureKind::Signature
        );

        let mut update = signed.raw().clone();
        set_obj_field(
            &mut update,
            "prev",
            JsonValue::Str(signed.cid().as_str().to_owned()),
        );
        let error = SignedPlcOperation::decode_genesis(update, "update").unwrap_err();
        assert_eq!(error.origin(), "update");
        assert_eq!(error.locator(), "prev");

        for invalid in [
            JsonValue::Null,
            exact(serde_json::json!({"type": "plc_operation", "prev": null})),
            exact(serde_json::json!({"type": "plc_operation", "rotationKeys": [42], "prev": null})),
        ] {
            assert!(SignedPlcOperation::decode_genesis(invalid, "malformed").is_err());
        }
        let mut invalid_signature = signed.raw().clone();
        set_obj_field(&mut invalid_signature, "sig", JsonValue::Str(String::new()));
        assert!(
            SignedPlcOperation::decode_genesis(invalid_signature, "invalid-signature").is_err()
        );
    }

    #[test]
    fn plc_rotation_failure_keeps_contributing_source() {
        use std::error::Error;

        const SECP256K1_ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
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
        let mut high_s_op = signed.raw().clone();
        let sig_bytes = neco_base64::decode_url_strict(
            json_field(&high_s_op, "sig")
                .and_then(json_str)
                .expect("sig"),
        )
        .expect("decoded sig");
        let mut high_sig = [0u8; 64];
        high_sig.copy_from_slice(&sig_bytes);
        let mut borrow = 0u16;
        for idx in (0..32).rev() {
            let lhs = u16::from(SECP256K1_ORDER[idx]);
            let rhs = u16::from(high_sig[32 + idx]) + borrow;
            if lhs >= rhs {
                high_sig[32 + idx] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                high_sig[32 + idx] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        set_obj_field(
            &mut high_s_op,
            "sig",
            JsonValue::Str(neco_base64::encode_url(&high_sig)),
        );
        let err = SignedPlcOperation::decode_genesis(high_s_op, "high-s").unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::Signature);
        assert_eq!(
            err.condition(),
            "no rotation authority verifies a low-S signature"
        );
        assert_eq!(err.contributing().len(), 1);
        assert_eq!(
            err.contributing()[0]
                .source()
                .unwrap()
                .downcast_ref::<crate::did_key::DidKeyVerifyFailure>(),
            Some(&crate::did_key::DidKeyVerifyFailure::HighSRejected {
                algorithm: KeyAlgorithm::Secp256k1
            })
        );
    }

    #[test]
    fn plc_prev_failure_keeps_cid_source() {
        use std::error::Error;

        let err = UnsignedPlcOperation::new(
            exact(serde_json::json!({"type": "plc_tombstone", "prev": "not-a-cid"})),
            "test",
        )
        .unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::Plc);
        assert_eq!(err.condition(), "invalid prev CID");
        assert!(err
            .source()
            .unwrap()
            .downcast_ref::<neco_cid::CidError>()
            .is_some());
    }

    #[test]
    fn plc_payload_failure_names_condition() {
        use std::error::Error;

        let secret = neco_secp::SecretKey::from_bytes([19; 32]).expect("secret");
        let bytes = secret.public_key().expect("public key").to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes).expect("validated key");
        let signer = Signer {
            secret,
            did_key: encode_did_key(&key),
        };
        let op = UnsignedPlcOperation {
            raw: exact(serde_json::json!({"type": "plc_tombstone", "prev": null})),
            bytes: vec![],
            origin: "test".to_owned(),
        };
        let err = op.sign_genesis(&signer).unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::Plc);
        assert_eq!(err.condition(), "current genesis operation required");
        assert!(err.source().is_none());
    }
}
