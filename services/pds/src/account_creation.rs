use neco_atproto_core::{Did, Handle};
use neco_atproto_repo::{CommitManager, ValidateMode};
use neco_atproto_server_core::{
    context::{PdsContextError, ServerFailure},
    state::PdsState,
};
use neco_atproto_sync::{
    encode_account_event, encode_identity_event, PdsEventAuthScope, PdsEventCoverage,
    PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance, PdsSourceGeneration,
    SubscribeReposFrame,
};

use crate::core::{PdsCore, RepoBlockStore};
use crate::persistent_state::{DurableEvent, RepoHead, StoredBlock};
use crate::signing::RepositoryAuthorityReceipt;

pub(crate) struct CreatedRepository {
    pub manager: CommitManager<RepoBlockStore>,
    pub head: RepoHead,
    pub blocks: std::collections::BTreeMap<String, StoredBlock>,
    pub events: Vec<DurableEvent>,
    event: neco_atproto_repo::CommitEvent,
    car: Vec<u8>,
    time: String,
}

fn failure(error: impl std::error::Error + Send + Sync + 'static) -> PdsContextError {
    PdsContextError::Internal(
        ServerFailure::new("account repository creation failed").with_source(error),
    )
}

pub(crate) fn prepare(
    core: &mut PdsCore,
    did: &Did,
    handle: &Handle,
    receipt: &RepositoryAuthorityReceipt,
    availability: &crate::account::AccountAvailability,
) -> Result<CreatedRepository, PdsContextError> {
    let manager = core.get_or_create_repo(did)?.state.commit_manager().clone();
    let mut state = PdsState::new(
        manager,
        Box::new(core.repository_signing.creation_signer(receipt.clone())),
    );
    let outcome = state
        .apply_writes_batch(Vec::new(), None, ValidateMode::Disabled, None, &[])
        .map_err(failure)?;
    let event = outcome.event().clone();
    let manager = state.commit_manager().clone();
    let (head, blocks) =
        crate::persistent_state::materialize_repository_head(manager.store(), &event.commit_cid)
            .map_err(failure)?;
    let car = neco_atproto_repo::build_diff_car(manager.store(), None, &event.commit_cid)
        .map_err(failure)?;
    let time = neco_atproto_sync::producer::sequence_time().map_err(failure)?;
    let mut created = CreatedRepository {
        manager,
        head,
        blocks,
        events: Vec::new(),
        event,
        car,
        time,
    };
    if let Some(store) = &core.repository_store {
        let persistent = store.persistent().map_err(failure)?;
        let sequence = persistent
            .state()
            .events
            .last()
            .map_or(1, |event| event.cursor() + 1);
        let generation_identity = persistent.state().event_generation_identity.clone();
        drop(persistent);
        let grant =
            crate::account::authorize_public_sync(did, availability, true, 1).map_err(failure)?;
        let capability_identity = grant.identity().map_err(failure)?;
        let auth_scope = PdsEventAuthScope::PublicSync {
            capability_identity: capability_identity.clone(),
            declaration_revision: 1,
        };
        let source_identity = format!("{}|{}", core.server_did.as_str(), core.pds_endpoint);
        let namespace = PdsEventNamespace::new(
            core.server_did.as_str().to_owned(),
            core.pds_endpoint.clone(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .map_err(failure)?;
        let generation = PdsSourceGeneration::new(
            source_identity.clone(),
            generation_identity.clone(),
            "persistent-store-open-v1".to_owned(),
            1,
        )
        .map_err(failure)?;
        for (offset, kind) in ["#identity", "#account", "#commit", "#sync"]
            .into_iter()
            .enumerate()
        {
            let seq = sequence + offset as u64;
            let (revision, payload) = match kind {
                "#identity" => (
                    receipt.did_document_revision.clone(),
                    encode_identity_event(seq, did, &created.time, Some(handle))
                        .map_err(failure)?,
                ),
                "#account" => (
                    availability.receipt().observation_revision().to_string(),
                    encode_account_event(seq, did, &created.time, true, None).map_err(failure)?,
                ),
                _ => (
                    created.event.commit.rev().as_str().to_owned(),
                    created.car.clone(),
                ),
            };
            let payload_cid = crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload)
                .map_err(failure)?;
            let identity = PdsEventIdentity::new(
                namespace.clone(),
                PdsEventProvenance::new(
                    generation_identity.clone(),
                    seq,
                    payload_cid,
                    kind.to_owned(),
                    revision.clone(),
                )
                .map_err(failure)?,
            );
            let cursor = PdsEventCursor::new(namespace.clone(), generation_identity.clone(), seq)
                .map_err(failure)?;
            let coverage = PdsEventCoverage::new(
                source_identity.clone(),
                generation_identity.clone(),
                vec![did.as_str().to_owned()],
                vec![kind.to_owned()],
                auth_scope.clone(),
                1024,
                seq,
            )
            .map_err(failure)?;
            let event = match kind {
                "#identity" => {
                    let (proof, witness) = neco_atproto_sync::verify_identity_event(
                        &identity,
                        did.as_str(),
                        &revision,
                        &payload,
                    )
                    .map_err(failure)?;
                    DurableEvent::new_identity(
                        identity,
                        generation.clone(),
                        cursor,
                        created.time.clone(),
                        revision,
                        payload,
                        proof,
                        witness,
                        coverage,
                        auth_scope.clone(),
                        capability_identity.clone(),
                    )
                }
                "#account" => {
                    let (proof, witness) = neco_atproto_sync::verify_account_event(
                        &identity,
                        did.as_str(),
                        availability.receipt().observation_revision(),
                        &payload,
                    )
                    .map_err(failure)?;
                    DurableEvent::new_account(
                        identity,
                        generation.clone(),
                        cursor,
                        created.time.clone(),
                        revision,
                        payload,
                        proof,
                        witness,
                        coverage,
                        auth_scope.clone(),
                        capability_identity.clone(),
                    )
                }
                _ => {
                    let (proof, witness) = neco_atproto_sync::verify_repository_event(
                        created.manager.store(),
                        &identity,
                        &created.event.commit_cid,
                        None,
                        &payload,
                    )
                    .map_err(failure)?;
                    DurableEvent::new(
                        identity,
                        generation.clone(),
                        cursor,
                        created.time.clone(),
                        kind.to_owned(),
                        revision,
                        payload,
                        Vec::new(),
                        proof,
                        witness,
                        coverage,
                        auth_scope.clone(),
                        capability_identity.clone(),
                    )
                }
            }
            .map_err(failure)?;
            created.events.push(event);
        }
    }
    Ok(created)
}

pub(crate) fn publish(
    core: &PdsCore,
    did: &Did,
    handle: &Handle,
    created: &CreatedRepository,
) -> Result<(), PdsContextError> {
    let Some(bus) = &core.event_bus else {
        return Ok(());
    };
    if core.repository_store.is_some() {
        let frames =
            crate::firehose::durable_event_frames_since(&created.events, 0).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account event encoding failed").with_subject(error),
                )
            })?;
        for frame in frames {
            bus.publish_durable(frame).map_err(failure)?;
        }
    } else {
        for kind in [
            neco_atproto_sync::helper::SubscribeReposKind::Identity,
            neco_atproto_sync::helper::SubscribeReposKind::Account,
            neco_atproto_sync::helper::SubscribeReposKind::Commit,
            neco_atproto_sync::helper::SubscribeReposKind::Sync,
        ] {
            bus.publish_commit(|seq| {
                let payload = match kind {
                    neco_atproto_sync::helper::SubscribeReposKind::Identity => {
                        encode_identity_event(seq, did, &created.time, Some(handle))?
                    }
                    neco_atproto_sync::helper::SubscribeReposKind::Account => {
                        encode_account_event(seq, did, &created.time, true, None)?
                    }
                    neco_atproto_sync::helper::SubscribeReposKind::Commit => {
                        let wire = neco_atproto_sync::repo_event_to_wire(
                            did,
                            seq,
                            &created.event,
                            created.car.clone(),
                            &created.time,
                        );
                        neco_atproto_sync::encode_commit_event(&wire)?
                    }
                    _ => {
                        let wire = neco_atproto_sync::producer::repo_sync_to_wire(
                            did,
                            seq,
                            &created.event,
                            created.car.clone(),
                            &created.time,
                        )
                        .map_err(|_| {
                            neco_atproto_sync::error::SyncError::Encode("invalid sync time")
                        })?;
                        neco_atproto_sync::encode::encode_sync_event(&wire)?
                    }
                };
                Ok(SubscribeReposFrame { seq, kind, payload })
            })
            .map_err(failure)?;
        }
    }
    Ok(())
}
