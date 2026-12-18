// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::{Cid, Did, Handle};
use neco_atproto_repo::RepoOp;
use neco_atproto_sync::{
    encode_account_event, encode_identity_event, verify_account_event, verify_identity_event,
    verify_repository_event, PdsEventAuthScope, PdsEventCoverage, PdsEventCursor, PdsEventIdentity,
    PdsEventNamespace, PdsEventProvenance, PdsSourceGeneration,
};

use crate::event_codec::encode_event;
use crate::persistent_state::{DurableEvent, PersistenceFailure};
use crate::storage_ports::MetadataBatchOp;
use crate::write_transaction::view::TransactionView;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EventDraftKind {
    Identity {
        did: Did,
        handle: Option<Handle>,
        document_revision: String,
    },
    Account {
        did: Did,
        active: bool,
        status: Option<String>,
        observation_revision: u64,
    },
    Repository {
        did: Did,
        kind: String,
        revision: String,
        payload: Vec<u8>,
        ops: Vec<RepoOp>,
        commit_cid: Cid,
        previous_commit_cid: Option<Cid>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventDraft {
    pub(crate) server_did: Did,
    pub(crate) pds_endpoint: String,
    pub(crate) sequenced_at: String,
    pub(crate) auth_scope: PdsEventAuthScope,
    pub(crate) capability_identity: String,
    pub(crate) creation_intent_id: Option<String>,
    pub(crate) kind: EventDraftKind,
}

impl EventDraft {
    fn did_and_kind(&self) -> (&str, &str) {
        match &self.kind {
            EventDraftKind::Identity { did, .. } => (did.as_str(), "#identity"),
            EventDraftKind::Account { did, .. } => (did.as_str(), "#account"),
            EventDraftKind::Repository { did, kind, .. } => (did.as_str(), kind.as_str()),
        }
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn materialize_events(
    view: &TransactionView<'_>,
    drafts: &[EventDraft],
) -> Result<(u64, Vec<DurableEvent>, Vec<MetadataBatchOp>), PersistenceFailure> {
    let base_seq = view.last_seq()?;
    let mut next_seq = base_seq;
    let generation_identity = view.event_generation_identity()?;
    let read_only_blocks = view.blocks().as_read_only_store();

    let mut events = Vec::with_capacity(drafts.len());
    let mut ops = Vec::with_capacity(drafts.len().saturating_mul(3));

    for draft in drafts {
        let (draft_did, draft_kind) = draft.did_and_kind();
        if let Some(intent_id) = draft.creation_intent_id.as_deref() {
            if let Some(existing) = view.find_event_by_intent(intent_id, draft_did, draft_kind)? {
                next_seq = next_seq.max(existing.cursor());
                events.push(existing);
                continue;
            }
        }
        let seq = next_seq
            .checked_add(1)
            .ok_or_else(|| PersistenceFailure::LimitExceeded("event sequence exceeds u64"))?;
        next_seq = seq;

        let source_identity = format!("{}|{}", draft.server_did.as_str(), draft.pds_endpoint);
        let namespace = PdsEventNamespace::new(
            draft.server_did.as_str().to_owned(),
            draft.pds_endpoint.clone(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .map_err(PersistenceFailure::EventIdentity)?;
        let generation = PdsSourceGeneration::new(
            source_identity.clone(),
            generation_identity.clone(),
            "persistent-store-open-v1".to_owned(),
            1,
        )
        .map_err(PersistenceFailure::EventIdentity)?;

        let (did_str, kind_str, revision, payload) = match &draft.kind {
            EventDraftKind::Identity {
                did,
                handle,
                document_revision,
            } => {
                let payload = encode_identity_event(seq, did, &draft.sequenced_at, handle.as_ref())
                    .map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "encode identity event",
                            did.as_str(),
                            err,
                        )
                    })?;
                (
                    did.as_str().to_owned(),
                    "#identity".to_owned(),
                    document_revision.clone(),
                    payload,
                )
            }
            EventDraftKind::Account {
                did,
                active,
                status,
                observation_revision,
            } => {
                let payload =
                    encode_account_event(seq, did, &draft.sequenced_at, *active, status.as_deref())
                        .map_err(|err| {
                            PersistenceFailure::decode_with_source(
                                "encode account event",
                                did.as_str(),
                                err,
                            )
                        })?;
                (
                    did.as_str().to_owned(),
                    "#account".to_owned(),
                    observation_revision.to_string(),
                    payload,
                )
            }
            EventDraftKind::Repository {
                did,
                kind,
                revision,
                payload,
                ..
            } => (
                did.as_str().to_owned(),
                kind.clone(),
                revision.clone(),
                payload.clone(),
            ),
        };

        let payload_cid = crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload)
            .map_err(PersistenceFailure::Hash)?;
        let provenance = PdsEventProvenance::new(
            generation_identity.clone(),
            seq,
            payload_cid,
            kind_str.clone(),
            revision.clone(),
        )
        .map_err(PersistenceFailure::EventIdentity)?;
        let identity = PdsEventIdentity::new(namespace.clone(), provenance);
        let cursor = PdsEventCursor::new(namespace, generation_identity.clone(), seq)
            .map_err(PersistenceFailure::EventIdentity)?;
        let coverage = PdsEventCoverage::new(
            source_identity,
            generation_identity.clone(),
            vec![did_str.clone()],
            vec![kind_str.clone()],
            draft.auth_scope.clone(),
            1024,
            seq,
        )
        .map_err(PersistenceFailure::EventIdentity)?;

        let event = match &draft.kind {
            EventDraftKind::Identity { .. } => {
                let (proof, witness) =
                    verify_identity_event(&identity, &did_str, &revision, &payload)
                        .map_err(PersistenceFailure::EventIdentity)?;
                DurableEvent::new_identity(
                    identity,
                    generation,
                    cursor,
                    draft.sequenced_at.clone(),
                    revision,
                    payload,
                    proof,
                    witness,
                    coverage,
                    draft.auth_scope.clone(),
                    draft.capability_identity.clone(),
                )?
            }
            EventDraftKind::Account {
                observation_revision,
                ..
            } => {
                let (proof, witness) =
                    verify_account_event(&identity, &did_str, *observation_revision, &payload)
                        .map_err(PersistenceFailure::EventIdentity)?;
                DurableEvent::new_account(
                    identity,
                    generation,
                    cursor,
                    draft.sequenced_at.clone(),
                    revision,
                    payload,
                    proof,
                    witness,
                    coverage,
                    draft.auth_scope.clone(),
                    draft.capability_identity.clone(),
                )?
            }
            EventDraftKind::Repository {
                ops: repo_ops,
                commit_cid,
                previous_commit_cid,
                ..
            } => {
                let (proof, witness) = verify_repository_event(
                    &read_only_blocks,
                    &identity,
                    commit_cid,
                    previous_commit_cid.as_ref(),
                    &payload,
                )
                .map_err(PersistenceFailure::EventIdentity)?;
                DurableEvent::new(
                    identity,
                    generation,
                    cursor,
                    draft.sequenced_at.clone(),
                    kind_str,
                    revision,
                    payload,
                    repo_ops.clone(),
                    proof,
                    witness,
                    coverage,
                    draft.auth_scope.clone(),
                    draft.capability_identity.clone(),
                )?
            }
        };

        let event = if let Some(intent_id) = draft.creation_intent_id.as_deref() {
            event.with_creation_intent_id(intent_id.to_owned())
        } else {
            event
        };
        let event_identity = event
            .identity()
            .map_err(PersistenceFailure::EventIdentity)?;
        let encoded_bytes = encode_event(&event).map_err(PersistenceFailure::storage)?;
        ops.push(MetadataBatchOp::AppendEvent {
            seq,
            identity: event_identity.clone(),
            bytes: encoded_bytes,
        });
        ops.push(MetadataBatchOp::PutEventIdentityIndex {
            identity: event_identity,
            seq,
        });
        if let Some(intent_id) = event.creation_intent_id() {
            let intent_key = crate::persistent_state::intent_event_identity_key(
                intent_id,
                &did_str,
                event.kind(),
            );
            ops.push(MetadataBatchOp::PutEventIdentityIndex {
                identity: intent_key,
                seq,
            });
        }
        events.push(event);
    }

    Ok((base_seq, events, ops))
}
