use neco_atproto_core::{Did, Handle};
use neco_atproto_repo::{CommitManager, ValidateMode};
use neco_atproto_server_core::{
    context::{PdsContextError, ServerFailure},
    state::PdsState,
};
use neco_atproto_sync::PdsEventAuthScope;

use crate::core::{PdsCore, RepoBlockStore};
use crate::persistent_state::{DurableEvent, RepoHead, StoredBlock};
use crate::signing::RepositoryAuthorityReceipt;
use crate::write_transaction::{EventDraft, EventDraftKind};

pub(crate) struct CreatedRepository {
    pub manager: CommitManager<RepoBlockStore>,
    pub head: RepoHead,
    pub blocks: std::collections::BTreeMap<String, StoredBlock>,
    pub event_drafts: Vec<EventDraft>,
    pub events: Vec<DurableEvent>,
}

fn failure(error: impl std::error::Error + Send + Sync + 'static) -> PdsContextError {
    PdsContextError::Internal(
        ServerFailure::new("failure", "account repository creation failed").with_source(error),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_from_manager(
    manager: CommitManager<RepoBlockStore>,
    repository_signing: &crate::signing::RepositorySigningService,
    server_did: &Did,
    pds_endpoint: &str,
    did: &Did,
    handle: &Handle,
    receipt: &RepositoryAuthorityReceipt,
    availability: &crate::account::AccountAvailability,
    creation_intent_id: Option<&str>,
) -> Result<CreatedRepository, PdsContextError> {
    let mut state = PdsState::new(
        manager,
        Box::new(repository_signing.creation_signer(receipt.clone())),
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

    let grant =
        crate::account::authorize_public_sync(did, availability, true, 1).map_err(failure)?;
    let capability_identity = grant.identity().map_err(failure)?;
    let auth_scope = PdsEventAuthScope::PublicSync {
        capability_identity: capability_identity.clone(),
        declaration_revision: 1,
    };

    let commit_revision = event.commit.rev().as_str().to_owned();
    let mut event_drafts = Vec::with_capacity(4);
    for kind in ["#identity", "#account", "#commit", "#sync"] {
        let draft_kind = match kind {
            "#identity" => EventDraftKind::Identity {
                did: did.clone(),
                handle: Some(handle.clone()),
                document_revision: receipt.did_document_revision.clone(),
            },
            "#account" => EventDraftKind::Account {
                did: did.clone(),
                active: true,
                status: None,
                observation_revision: availability.receipt().observation_revision(),
            },
            _ => EventDraftKind::Repository {
                did: did.clone(),
                kind: kind.to_owned(),
                revision: commit_revision.clone(),
                payload: car.clone(),
                ops: Vec::new(),
                commit_cid: event.commit_cid.clone(),
                previous_commit_cid: None,
            },
        };
        event_drafts.push(EventDraft {
            server_did: server_did.clone(),
            pds_endpoint: pds_endpoint.to_owned(),
            sequenced_at: time.clone(),
            auth_scope: auth_scope.clone(),
            capability_identity: capability_identity.clone(),
            creation_intent_id: creation_intent_id.map(str::to_owned),
            kind: draft_kind,
        });
    }

    Ok(CreatedRepository {
        manager,
        head,
        blocks,
        event_drafts,
        events: Vec::new(),
    })
}

pub(crate) fn publish_on_bus(
    bus: Option<&crate::core::PdsEventBus>,
    created: &CreatedRepository,
) -> Result<(), PdsContextError> {
    let Some(bus) = bus else {
        return Ok(());
    };
    let frames =
        crate::firehose::durable_event_frames_since(&created.events, 0).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("publish", "account event encoding failed").with_source(error),
            )
        })?;
    for frame in frames {
        bus.publish_durable(frame).map_err(failure)?;
    }
    Ok(())
}

pub(crate) fn publish(
    core: &PdsCore,
    _did: &Did,
    _handle: &Handle,
    created: &CreatedRepository,
) -> Result<(), PdsContextError> {
    publish_on_bus(core.event_bus.as_deref(), created)
}
