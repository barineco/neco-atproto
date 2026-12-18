//! Identity and Witness types for durable PDS events.

use neco_sha2::Sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::{PdsEventAuthScope, PdsEventCoverage, PdsEventFailure};
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::{CommitData, DagCborMstDecoder};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdsVerifierCapability {
    identity: String,
    version: u64,
}

impl PdsVerifierCapability {
    fn repository_closure_v1() -> Self {
        Self {
            identity: "repository-closure-verifier".to_owned(),
            version: 1,
        }
    }

    fn account_state_v1() -> Self {
        Self {
            identity: "account-state-verifier".to_owned(),
            version: 1,
        }
    }

    fn identity_state_v1() -> Self {
        Self {
            identity: "identity-state-verifier".to_owned(),
            version: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurableEventProof {
    Repository(DurableEventReceipt),
    Identity(DurableIdentityEventReceipt),
    Account(DurableAccountEventReceipt),
}

impl DurableEventProof {
    pub fn identity(&self) -> &str {
        match self {
            Self::Repository(receipt) => receipt.identity(),
            Self::Identity(receipt) => &receipt.receipt_identity,
            Self::Account(receipt) => receipt.identity(),
        }
    }

    pub fn verify(&self, event: &PdsEventIdentity) -> Result<(), PdsEventFailure> {
        match self {
            Self::Repository(receipt) => {
                receipt.verify(event, &PdsVerifierCapability::repository_closure_v1())
            }
            Self::Identity(receipt) => {
                if receipt.receipt_identity != receipt.compute_identity()?
                    || receipt.event_identity != event.identity()?
                    || receipt.did.is_empty()
                    || receipt.observation_revision != event.provenance().subject_revision()
                    || receipt.payload_cid != event.provenance().payload_cid()
                    || receipt.verifier_identity != "identity-state-verifier"
                    || receipt.verifier_version != 1
                {
                    return Err(PdsEventFailure::IncompleteProof { source: None });
                }
                Ok(())
            }
            Self::Account(receipt) => {
                if receipt.receipt_identity != receipt.compute_identity()?
                    || receipt.event_identity != event.identity()?
                    || receipt.payload_cid != event.provenance().payload_cid()
                    || receipt.observation_revision.to_string()
                        != event.provenance().subject_revision()
                    || receipt.verifier_identity != "account-state-verifier"
                    || receipt.verifier_version != 1
                {
                    return Err(PdsEventFailure::IncompleteProof { source: None });
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableEventReceipt {
    receipt_identity: String,
    event_identity: String,
    subject_identity: String,
    subject_revision: String,
    payload_cid: String,
    verifier_identity: String,
    verifier_version: u64,
}

impl DurableEventReceipt {
    fn repository_verified(
        event: &PdsEventIdentity,
        subject_identity: String,
        subject_revision: String,
        payload_cid: String,
        verifier: &PdsVerifierCapability,
    ) -> Result<Self, PdsEventFailure> {
        let mut receipt = Self {
            receipt_identity: String::new(),
            event_identity: event.identity()?,
            subject_identity,
            subject_revision,
            payload_cid,
            verifier_identity: verifier.identity.clone(),
            verifier_version: verifier.version,
        };
        receipt.receipt_identity = receipt.compute_identity()?;
        Ok(receipt)
    }

    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "durable-event-receipt-v1",
            "repository",
            &self.event_identity,
            &self.subject_identity,
            &self.subject_revision,
            &self.payload_cid,
            &self.verifier_identity,
            &self.verifier_version.to_string(),
        ])
    }

    fn verify(
        &self,
        event: &PdsEventIdentity,
        verifier: &PdsVerifierCapability,
    ) -> Result<(), PdsEventFailure> {
        if self.receipt_identity != self.compute_identity()?
            || self.event_identity != event.identity()?
            || self.payload_cid != event.provenance().payload_cid()
            || self.subject_revision != event.provenance().subject_revision()
            || self.verifier_identity != verifier.identity
            || self.verifier_version != verifier.version
        {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        Ok(())
    }

    pub fn subject_identity(&self) -> &str {
        &self.subject_identity
    }

    pub fn identity(&self) -> &str {
        &self.receipt_identity
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableIdentityEventReceipt {
    receipt_identity: String,
    event_identity: String,
    did: String,
    observation_revision: String,
    payload_cid: String,
    verifier_identity: String,
    verifier_version: u64,
}

impl DurableIdentityEventReceipt {
    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "durable-event-receipt-v1",
            "identity",
            &self.event_identity,
            &self.did,
            &self.observation_revision,
            &self.payload_cid,
            &self.verifier_identity,
            &self.verifier_version.to_string(),
        ])
    }

    pub fn did(&self) -> &str {
        &self.did
    }
}

pub fn verify_identity_event(
    event: &PdsEventIdentity,
    did: &str,
    observation_revision: &str,
    payload: &[u8],
) -> Result<(DurableIdentityEventReceipt, PdsEventWitness), PdsEventFailure> {
    neco_atproto_core::Did::new(did).map_err(|cause| PdsEventFailure::IncompleteProof {
        source: Some(std::sync::Arc::new(cause)),
    })?;
    if observation_revision.is_empty() {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let payload_cid = neco_atproto_repo::cid_bridge::compute_cid(neco_cid::Codec::Raw, payload)
        .map_err(PdsEventFailure::CidCompute)?
        .to_multibase(neco_cid::Base::Base32Lower);
    if payload_cid != event.provenance().payload_cid()
        || observation_revision != event.provenance().subject_revision()
        || event.provenance().event_kind() != "#identity"
    {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let verifier = PdsVerifierCapability::identity_state_v1();
    let mut receipt = DurableIdentityEventReceipt {
        receipt_identity: String::new(),
        event_identity: event.identity()?,
        did: did.to_owned(),
        observation_revision: observation_revision.to_owned(),
        payload_cid,
        verifier_identity: verifier.identity.clone(),
        verifier_version: verifier.version,
    };
    receipt.receipt_identity = receipt.compute_identity()?;
    let witness = PdsEventWitness::from_verified_parts(
        event,
        &receipt.payload_cid,
        &receipt.receipt_identity,
        &verifier,
    )?;
    Ok((receipt, witness))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableAccountEventReceipt {
    receipt_identity: String,
    event_identity: String,
    did: String,
    observation_revision: u64,
    payload_cid: String,
    verifier_identity: String,
    verifier_version: u64,
}

impl DurableAccountEventReceipt {
    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "durable-event-receipt-v1",
            "account",
            &self.event_identity,
            &self.did,
            &self.observation_revision.to_string(),
            &self.payload_cid,
            &self.verifier_identity,
            &self.verifier_version.to_string(),
        ])
    }

    pub fn identity(&self) -> &str {
        &self.receipt_identity
    }

    pub fn did(&self) -> &str {
        &self.did
    }
}

pub fn verify_account_event(
    event: &PdsEventIdentity,
    did: &str,
    observation_revision: u64,
    payload: &[u8],
) -> Result<(DurableAccountEventReceipt, PdsEventWitness), PdsEventFailure> {
    neco_atproto_core::Did::new(did).map_err(|cause| PdsEventFailure::IncompleteProof {
        source: Some(std::sync::Arc::new(cause)),
    })?;
    if observation_revision == 0 {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let payload_cid = neco_atproto_repo::cid_bridge::compute_cid(neco_cid::Codec::Raw, payload)
        .map_err(PdsEventFailure::CidCompute)?
        .to_multibase(neco_cid::Base::Base32Lower);
    if payload_cid != event.provenance().payload_cid()
        || observation_revision.to_string() != event.provenance().subject_revision()
        || event.provenance().event_kind() != "#account"
    {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let verifier = PdsVerifierCapability::account_state_v1();
    let mut receipt = DurableAccountEventReceipt {
        receipt_identity: String::new(),
        event_identity: event.identity()?,
        did: did.to_owned(),
        observation_revision,
        payload_cid,
        verifier_identity: verifier.identity.clone(),
        verifier_version: verifier.version,
    };
    receipt.receipt_identity = receipt.compute_identity()?;
    let witness = PdsEventWitness::from_verified_parts(
        event,
        &receipt.payload_cid,
        receipt.identity(),
        &verifier,
    )?;
    Ok((receipt, witness))
}

pub fn verify_repository_event<S: BlockStore>(
    store: &S,
    event: &PdsEventIdentity,
    signed_commit_cid: &Cid,
    expected_prev: Option<&Cid>,
    event_car_bytes: &[u8],
) -> Result<(DurableEventReceipt, PdsEventWitness), PdsEventFailure> {
    let commit_bytes = verified_dag_block(store, signed_commit_cid)?;
    let commit =
        CommitData::decode(&commit_bytes).map_err(|cause| PdsEventFailure::IncompleteProof {
            source: Some(std::sync::Arc::new(cause)),
        })?;
    if commit.prev() != expected_prev
        || commit.rev().as_str() != event.provenance().subject_revision()
    {
        return Err(PdsEventFailure::SourceChanged);
    }
    neco_atproto_repo::verify_mst_integrity(store, &DagCborMstDecoder, commit.data()).map_err(
        |cause| PdsEventFailure::IncompleteProof {
            source: Some(std::sync::Arc::new(cause)),
        },
    )?;
    let mut visited_nodes = BTreeSet::new();
    let mut paths = BTreeMap::new();
    verify_repository_paths(store, commit.data(), &mut visited_nodes, &mut paths)?;
    let expected_car = neco_atproto_repo::build_diff_car(store, expected_prev, signed_commit_cid)
        .map_err(|cause| PdsEventFailure::IncompleteProof {
        source: Some(std::sync::Arc::new(cause)),
    })?;
    if expected_car != event_car_bytes {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let payload_cid =
        neco_atproto_repo::cid_bridge::compute_cid(neco_cid::Codec::Raw, event_car_bytes)
            .map_err(PdsEventFailure::CidCompute)?
            .to_multibase(neco_cid::Base::Base32Lower);
    if payload_cid != event.provenance().payload_cid() {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let verifier = PdsVerifierCapability::repository_closure_v1();
    let receipt = DurableEventReceipt::repository_verified(
        event,
        signed_commit_cid.as_str().to_owned(),
        commit.rev().as_str().to_owned(),
        payload_cid,
        &verifier,
    )?;
    let witness = PdsEventWitness::from_verified_receipt(event, &receipt, &verifier)?;
    Ok((receipt, witness))
}

pub fn verify_repository_event_local<S: BlockStore>(
    store: &S,
    event: &PdsEventIdentity,
    signed_commit_cid: &Cid,
    expected_prev: Option<&Cid>,
    event_car_bytes: &[u8],
) -> Result<(DurableEventReceipt, PdsEventWitness), PdsEventFailure> {
    let commit_bytes = verified_dag_block(store, signed_commit_cid)?;
    let commit =
        CommitData::decode(&commit_bytes).map_err(|cause| PdsEventFailure::IncompleteProof {
            source: Some(std::sync::Arc::new(cause)),
        })?;
    if commit.prev() != expected_prev
        || commit.rev().as_str() != event.provenance().subject_revision()
    {
        return Err(PdsEventFailure::SourceChanged);
    }
    let root_bytes = verified_dag_block(store, commit.data())?;
    neco_atproto_repo::mst::MstNodeDecoder::decode_node(&DagCborMstDecoder, &root_bytes).map_err(
        |cause| PdsEventFailure::IncompleteProof {
            source: Some(std::sync::Arc::new(cause)),
        },
    )?;
    let expected_car = neco_atproto_repo::build_diff_car(store, expected_prev, signed_commit_cid)
        .map_err(|cause| PdsEventFailure::IncompleteProof {
        source: Some(std::sync::Arc::new(cause)),
    })?;
    if expected_car != event_car_bytes {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let payload_cid =
        neco_atproto_repo::cid_bridge::compute_cid(neco_cid::Codec::Raw, event_car_bytes)
            .map_err(PdsEventFailure::CidCompute)?
            .to_multibase(neco_cid::Base::Base32Lower);
    if payload_cid != event.provenance().payload_cid() {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let verifier = PdsVerifierCapability::repository_closure_v1();
    let receipt = DurableEventReceipt::repository_verified(
        event,
        signed_commit_cid.as_str().to_owned(),
        commit.rev().as_str().to_owned(),
        payload_cid,
        &verifier,
    )?;
    let witness = PdsEventWitness::from_verified_receipt(event, &receipt, &verifier)?;
    Ok((receipt, witness))
}

fn verified_dag_block(store: &dyn BlockStore, cid: &Cid) -> Result<Vec<u8>, PdsEventFailure> {
    let bytes = store
        .read_block(cid)
        .map_err(|cause| match cause {
            neco_atproto_repo::blockstore::BlockStoreError::Content { .. } => {
                PdsEventFailure::IncompleteProof {
                    source: Some(std::sync::Arc::new(cause)),
                }
            }
            _ => PdsEventFailure::DurabilityFailure,
        })?
        .ok_or(PdsEventFailure::IncompleteProof { source: None })?;
    let computed = neco_atproto_repo::cid_bridge::compute_cid(neco_cid::Codec::DagCbor, &bytes)
        .map_err(PdsEventFailure::CidCompute)?
        .to_multibase(neco_cid::Base::Base32Lower);
    if computed != cid.as_str() {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    Ok(bytes)
}

fn verify_repository_paths(
    store: &dyn BlockStore,
    node_cid: &Cid,
    visited_nodes: &mut BTreeSet<String>,
    paths: &mut BTreeMap<String, String>,
) -> Result<(), PdsEventFailure> {
    if !visited_nodes.insert(node_cid.as_str().to_owned()) {
        return Err(PdsEventFailure::IncompleteProof { source: None });
    }
    let bytes = verified_dag_block(store, node_cid)?;
    let node = DagCborMstDecoder.decode_node(&bytes).map_err(|cause| {
        PdsEventFailure::IncompleteProof {
            source: Some(std::sync::Arc::new(cause)),
        }
    })?;
    if let Some(left) = node.left() {
        verify_repository_paths(store, left, visited_nodes, paths)?;
    }
    for entry in node.entries() {
        if paths
            .insert(entry.key().to_owned(), entry.value().as_str().to_owned())
            .is_some()
        {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        let record = verified_dag_block(store, entry.value())?;
        if !matches!(
            neco_cbor::decode_dag(&record),
            Ok(neco_cbor::CborValue::Map(_))
        ) {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        if let Some(tree) = entry.tree() {
            verify_repository_paths(store, tree, visited_nodes, paths)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventNamespace {
    service_did: String,
    endpoint: String,
    subscription_nsid: String,
}

impl PdsEventNamespace {
    pub fn new(
        service_did: String,
        endpoint: String,
        subscription_nsid: String,
    ) -> Result<Self, PdsEventFailure> {
        if service_did.is_empty() || endpoint.is_empty() || subscription_nsid.is_empty() {
            return Err(PdsEventFailure::DecodeFailure);
        }
        Ok(Self {
            service_did,
            endpoint,
            subscription_nsid,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn service_did(&self) -> &str {
        &self.service_did
    }

    pub fn subscription_nsid(&self) -> &str {
        &self.subscription_nsid
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventProvenance {
    source_generation_identity: String,
    source_cursor: u64,
    payload_cid: String,
    event_kind: String,
    subject_revision: String,
}

impl PdsEventProvenance {
    pub fn new(
        source_generation_identity: String,
        source_cursor: u64,
        payload_cid: String,
        event_kind: String,
        subject_revision: String,
    ) -> Result<Self, PdsEventFailure> {
        if source_generation_identity.is_empty()
            || source_cursor == 0
            || payload_cid.is_empty()
            || event_kind.is_empty()
            || subject_revision.is_empty()
        {
            return Err(PdsEventFailure::DecodeFailure);
        }
        Ok(Self {
            source_generation_identity,
            source_cursor,
            payload_cid,
            event_kind,
            subject_revision,
        })
    }

    pub fn source_generation_identity(&self) -> &str {
        &self.source_generation_identity
    }

    pub fn source_cursor(&self) -> u64 {
        self.source_cursor
    }

    pub fn payload_cid(&self) -> &str {
        &self.payload_cid
    }

    pub fn event_kind(&self) -> &str {
        &self.event_kind
    }

    pub fn subject_revision(&self) -> &str {
        &self.subject_revision
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventIdentity {
    namespace: PdsEventNamespace,
    provenance: PdsEventProvenance,
}

impl PdsEventIdentity {
    pub fn new(namespace: PdsEventNamespace, provenance: PdsEventProvenance) -> Self {
        Self {
            namespace,
            provenance,
        }
    }

    pub fn identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "pds-event-v1",
            &self.namespace.service_did,
            &self.namespace.endpoint,
            &self.namespace.subscription_nsid,
            &self.provenance.source_generation_identity,
            &self.provenance.source_cursor.to_string(),
            &self.provenance.payload_cid,
            &self.provenance.event_kind,
            &self.provenance.subject_revision,
        ])
    }

    pub fn namespace(&self) -> &PdsEventNamespace {
        &self.namespace
    }

    pub fn provenance(&self) -> &PdsEventProvenance {
        &self.provenance
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsSourceGeneration {
    source_identity: String,
    generation_identity: String,
    started_by_observation: String,
    first_cursor: u64,
}

impl PdsSourceGeneration {
    pub fn new(
        source_identity: String,
        generation_identity: String,
        started_by_observation: String,
        first_cursor: u64,
    ) -> Result<Self, PdsEventFailure> {
        if source_identity.is_empty()
            || generation_identity.is_empty()
            || started_by_observation.is_empty()
            || first_cursor == 0
        {
            return Err(PdsEventFailure::DecodeFailure);
        }
        Ok(Self {
            source_identity,
            generation_identity,
            started_by_observation,
            first_cursor,
        })
    }

    pub fn generation_identity(&self) -> &str {
        &self.generation_identity
    }

    pub fn first_cursor(&self) -> u64 {
        self.first_cursor
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventCursor {
    namespace: PdsEventNamespace,
    generation_identity: String,
    sequence: u64,
}

impl PdsEventCursor {
    pub fn new(
        namespace: PdsEventNamespace,
        generation_identity: String,
        sequence: u64,
    ) -> Result<Self, PdsEventFailure> {
        if generation_identity.is_empty() || sequence == 0 {
            return Err(PdsEventFailure::FutureCursor);
        }
        Ok(Self {
            namespace,
            generation_identity,
            sequence,
        })
    }

    pub fn generation_identity(&self) -> &str {
        &self.generation_identity
    }

    pub fn namespace(&self) -> &PdsEventNamespace {
        &self.namespace
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsEventWitness {
    witness_identity: String,
    event_identity: String,
    payload_verification: String,
    repository_or_identity_receipt: String,
    verifier_identity: String,
    verifier_version: u64,
}

impl PdsEventWitness {
    fn from_verified_receipt(
        event: &PdsEventIdentity,
        receipt: &DurableEventReceipt,
        verifier: &PdsVerifierCapability,
    ) -> Result<Self, PdsEventFailure> {
        receipt.verify(event, verifier)?;
        let mut witness = Self {
            witness_identity: String::new(),
            event_identity: event.identity()?,
            payload_verification: receipt.payload_cid.clone(),
            repository_or_identity_receipt: receipt.receipt_identity.clone(),
            verifier_identity: verifier.identity.clone(),
            verifier_version: verifier.version,
        };
        witness.witness_identity = witness.compute_identity()?;
        Ok(witness)
    }

    fn from_verified_parts(
        event: &PdsEventIdentity,
        payload_cid: &str,
        receipt_identity: &str,
        verifier: &PdsVerifierCapability,
    ) -> Result<Self, PdsEventFailure> {
        if payload_cid != event.provenance().payload_cid() || receipt_identity.is_empty() {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        let mut witness = Self {
            witness_identity: String::new(),
            event_identity: event.identity()?,
            payload_verification: payload_cid.to_owned(),
            repository_or_identity_receipt: receipt_identity.to_owned(),
            verifier_identity: verifier.identity.clone(),
            verifier_version: verifier.version,
        };
        witness.witness_identity = witness.compute_identity()?;
        Ok(witness)
    }

    pub fn verify(&self, event: &PdsEventIdentity) -> Result<(), PdsEventFailure> {
        if self.event_identity != event.identity()?
            || self.witness_identity != self.compute_identity()?
        {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        Ok(())
    }

    pub fn verify_proof(
        &self,
        event: &PdsEventIdentity,
        proof: &DurableEventProof,
    ) -> Result<(), PdsEventFailure> {
        self.verify(event)?;
        proof.verify(event)?;
        if self.repository_or_identity_receipt != proof.identity() {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        Ok(())
    }

    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "pds-event-witness-v1",
            &self.event_identity,
            &self.payload_verification,
            &self.repository_or_identity_receipt,
            &self.verifier_identity,
            &self.verifier_version.to_string(),
        ])
    }

    pub fn identity(&self) -> &str {
        &self.witness_identity
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsDeliveryWitness {
    witness_identity: String,
    event_identity: String,
    coverage_identity: String,
    coverage_revision: u64,
    auth_scope: PdsEventAuthScope,
    capability_identity: String,
    delivery_cursor: PdsEventCursor,
}

impl PdsDeliveryWitness {
    pub fn verify_delivery(
        event: &PdsEventIdentity,
        coverage: &PdsEventCoverage,
        auth_scope: PdsEventAuthScope,
        capability_identity: String,
        delivery_cursor: PdsEventCursor,
    ) -> Result<Self, PdsEventFailure> {
        if coverage.auth_scope() != &auth_scope
            || capability_identity.is_empty()
            || auth_scope.capability_identity() != capability_identity
        {
            return Err(PdsEventFailure::AuthenticationFailure);
        }
        if coverage.generation_identity() != delivery_cursor.generation_identity() {
            return Err(PdsEventFailure::SourceGenerationMismatch);
        }
        if event.provenance().source_generation_identity() != delivery_cursor.generation_identity()
            || event.namespace() != delivery_cursor.namespace()
        {
            return Err(PdsEventFailure::SourceGenerationMismatch);
        }
        if event.provenance().source_cursor() != delivery_cursor.sequence() {
            return Err(PdsEventFailure::FutureCursor);
        }
        let mut witness = Self {
            witness_identity: String::new(),
            event_identity: event.identity()?,
            coverage_identity: coverage.identity()?,
            coverage_revision: coverage.measurement_revision(),
            auth_scope,
            capability_identity,
            delivery_cursor,
        };
        witness.witness_identity = witness.compute_identity()?;
        Ok(witness)
    }

    pub fn verify(
        &self,
        event: &PdsEventIdentity,
        coverage: &PdsEventCoverage,
        auth_scope: &PdsEventAuthScope,
        capability_identity: &str,
        cursor: &PdsEventCursor,
    ) -> Result<(), PdsEventFailure> {
        if self.event_identity != event.identity()?
            || self.witness_identity != self.compute_identity()?
        {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        verify_coverage_binding(
            &self.coverage_identity,
            self.coverage_revision,
            &self.auth_scope,
            &self.capability_identity,
            &self.delivery_cursor,
            coverage,
            auth_scope,
            capability_identity,
            cursor,
        )
    }

    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "pds-delivery-witness-v1",
            &self.event_identity,
            &self.coverage_identity,
            &self.coverage_revision.to_string(),
            &self.auth_scope.binding_identity(),
            &self.capability_identity,
            self.delivery_cursor.generation_identity(),
            &self.delivery_cursor.sequence().to_string(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsSubscriptionWitness {
    witness_identity: String,
    subscription_identity: String,
    coverage_identity: String,
    coverage_revision: u64,
    auth_scope: PdsEventAuthScope,
    capability_identity: String,
    source_generation_identity: String,
}

impl PdsSubscriptionWitness {
    pub fn verify_subscription(
        subscription_identity: String,
        coverage: &PdsEventCoverage,
        auth_scope: PdsEventAuthScope,
        capability_identity: String,
        source_generation_identity: String,
    ) -> Result<Self, PdsEventFailure> {
        if subscription_identity.is_empty()
            || capability_identity.is_empty()
            || auth_scope.capability_identity() != capability_identity
        {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        if coverage.auth_scope() != &auth_scope {
            return Err(PdsEventFailure::AuthenticationFailure);
        }
        if coverage.generation_identity() != source_generation_identity {
            return Err(PdsEventFailure::SourceGenerationMismatch);
        }
        let mut witness = Self {
            witness_identity: String::new(),
            subscription_identity,
            coverage_identity: coverage.identity()?,
            coverage_revision: coverage.measurement_revision(),
            auth_scope,
            capability_identity,
            source_generation_identity,
        };
        witness.witness_identity = witness.compute_identity()?;
        Ok(witness)
    }

    pub fn verify(
        &self,
        coverage: &PdsEventCoverage,
        auth_scope: &PdsEventAuthScope,
        capability_identity: &str,
        source_generation_identity: &str,
    ) -> Result<(), PdsEventFailure> {
        if self.witness_identity != self.compute_identity()? {
            return Err(PdsEventFailure::IncompleteProof { source: None });
        }
        if self.source_generation_identity != source_generation_identity {
            return Err(PdsEventFailure::SourceGenerationMismatch);
        }
        if self.coverage_identity != coverage.identity()?
            || self.coverage_revision != coverage.measurement_revision()
        {
            return Err(PdsEventFailure::CoverageMismatch);
        }
        if &self.auth_scope != auth_scope || self.capability_identity != capability_identity {
            return Err(PdsEventFailure::AuthenticationFailure);
        }
        Ok(())
    }

    fn compute_identity(&self) -> Result<String, PdsEventFailure> {
        hash_parts(&[
            "pds-subscription-witness-v1",
            &self.subscription_identity,
            &self.coverage_identity,
            &self.coverage_revision.to_string(),
            &self.auth_scope.binding_identity(),
            &self.capability_identity,
            &self.source_generation_identity,
        ])
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_coverage_binding(
    witness_coverage_identity: &str,
    witness_coverage_revision: u64,
    witness_auth_scope: &PdsEventAuthScope,
    witness_capability_identity: &str,
    witness_cursor: &PdsEventCursor,
    coverage: &PdsEventCoverage,
    auth_scope: &PdsEventAuthScope,
    capability_identity: &str,
    cursor: &PdsEventCursor,
) -> Result<(), PdsEventFailure> {
    if witness_cursor.generation_identity != cursor.generation_identity {
        return Err(PdsEventFailure::SourceGenerationMismatch);
    }
    if witness_cursor != cursor {
        return Err(PdsEventFailure::FutureCursor);
    }
    if witness_coverage_identity != coverage.identity()?
        || witness_coverage_revision != coverage.measurement_revision()
    {
        return Err(PdsEventFailure::CoverageMismatch);
    }
    if witness_auth_scope != auth_scope || witness_capability_identity != capability_identity {
        return Err(PdsEventFailure::AuthenticationFailure);
    }
    Ok(())
}

pub(crate) fn hash_parts(parts: &[&str]) -> Result<String, PdsEventFailure> {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    let digest = Sha256::digest(&bytes).map_err(PdsEventFailure::IdentityDigest)?;
    let hex_digit = |nibble: u8| -> char {
        match nibble & 0x0f {
            0 => '0',
            1 => '1',
            2 => '2',
            3 => '3',
            4 => '4',
            5 => '5',
            6 => '6',
            7 => '7',
            8 => '8',
            9 => '9',
            10 => 'a',
            11 => 'b',
            12 => 'c',
            13 => 'd',
            14 => 'e',
            _ => 'f',
        }
    };
    let mut result = String::with_capacity(digest.len() * 2);
    for byte in digest {
        result.push(hex_digit(byte >> 4));
        result.push(hex_digit(byte));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{verify_repository_event, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance};
    use crate::PdsEventFailure;
    use neco_atproto_core::Cid;
    use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
    use neco_atproto_repo::CommitDecodeError;
    use neco_cid::{Base, Codec};
    use std::error::Error;

    #[test]
    fn event_identity_failure_keeps_commit_decode_source() {
        let invalid_commit = b"not-a-valid-commit-cbor".to_vec();
        let commit_cid = Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, &invalid_commit)
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("commit CID");
        let mut store = MemoryBlockStore::new();
        store
            .write_block(commit_cid.clone(), invalid_commit)
            .expect("write block");
        let namespace = PdsEventNamespace::new(
            "did:web:pds.example".to_owned(),
            "https://pds.example".to_owned(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .expect("namespace");
        let provenance = PdsEventProvenance::new(
            "generation-1".to_owned(),
            1,
            commit_cid.as_str().to_owned(),
            "#commit".to_owned(),
            "3k7c4o5j7z2ab".to_owned(),
        )
        .expect("provenance");
        let event = PdsEventIdentity::new(namespace, provenance);
        let err = verify_repository_event(&store, &event, &commit_cid, None, &[])
            .expect_err("invalid commit bytes must fail");
        assert!(matches!(err, PdsEventFailure::IncompleteProof { .. }));
        let source = err.source().expect("CommitDecodeError source");
        assert!(source.downcast_ref::<CommitDecodeError>().is_some());
    }
}
