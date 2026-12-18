//! Repository and record operations for `PdsCore`.

use crate::contracts::PdsContracts;
use crate::core::{mutation_err, PdsCore, RepoEntry};
use crate::record_validation::GraphRecordValidator;
use neco_atproto_core::{AtIdentifier, Did, Handle, RecordKey};
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::car::export_repo;
use neco_atproto_repo::commit_manager::{
    CommitEvent, RecordSchemaValidator, RecordValidationStatus, ValidateMode,
};
use neco_atproto_repo::mst::MstWalker;
use neco_atproto_repo::mutation::RepoWrite;
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{
    build_record_proof_car, CurrentHeadSnapshot, DagCborMstDecoder, RecordProofLimits,
    RecordProofOutcome as RepoRecordProofOutcome, RepoWriteResult,
};
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::context::{
    ApplyWrite, ApplyWriteResult, ApplyWriteValidationStatus, ApplyWritesInput, ApplyWritesOutput,
    ApplyWritesValidation, CommitMeta, CreateRecordOutput, PdsContext, PdsContextError,
    RecordProofOutcome, RepositoryOperationFailure, SyncGetRecordInput,
};
use neco_atproto_server_core::dag_cbor::encode_record;
use neco_atproto_server_core::json::JsonValueExt;
use neco_atproto_sync::{encode_commit_event, repo_event_to_wire, PdsEventAuthScope};
use necoherence::exact_json::JsonValue;

pub(crate) fn validation_mode(validation: ApplyWritesValidation) -> ValidateMode {
    match validation {
        ApplyWritesValidation::KnownLexicons => ValidateMode::Unset,
        ApplyWritesValidation::Required => ValidateMode::Required,
        ApplyWritesValidation::Disabled => ValidateMode::Disabled,
    }
}

pub(crate) fn create_record(
    core: &mut PdsCore,
    repo: &Did,
    collection: &str,
    rkey: Option<&str>,
    record: &JsonValue,
    validate_mode: ValidateMode,
    validator: Option<&dyn RecordSchemaValidator>,
) -> Result<CreateRecordOutput, PdsContextError> {
    let previous = core.repo(repo).and_then(|entry| {
        entry
            .state
            .commit_manager()
            .head()
            .map(|(cid, _)| cid.clone())
    });
    let entry = core.get_or_create_repo(repo)?;
    let snapshot = entry.state.commit_manager().clone();
    let output =
        match entry
            .state
            .create_record(repo, collection, rkey, record, validate_mode, validator)
        {
            Ok(output) => output,
            Err(error) => {
                entry.state.restore_commit_manager(snapshot);
                return Err(error);
            }
        };
    if let Err(error) = persist_repository_commit(core, repo, previous) {
        restore_repo_snapshot(core, repo, snapshot)?;
        return Err(error);
    }
    Ok(output)
}

pub(crate) fn get_record(
    core: &PdsCore,
    repo: &Did,
    collection: &str,
    rkey: &str,
) -> Result<JsonValue, PdsContextError> {
    core.repo(repo)
        .ok_or(PdsContextError::NotFound)?
        .state
        .get_record(repo, collection, rkey)
}

pub(crate) fn put_record(
    core: &mut PdsCore,
    repo: &Did,
    collection: &str,
    rkey: &str,
    record: &JsonValue,
    validate_mode: ValidateMode,
    validator: Option<&dyn RecordSchemaValidator>,
) -> Result<CreateRecordOutput, PdsContextError> {
    let previous = core.repo(repo).and_then(|entry| {
        entry
            .state
            .commit_manager()
            .head()
            .map(|(cid, _)| cid.clone())
    });
    let entry = core.get_or_create_repo(repo)?;
    let snapshot = entry.state.commit_manager().clone();
    let output =
        match entry
            .state
            .put_record(repo, collection, rkey, record, validate_mode, validator)
        {
            Ok(output) => output,
            Err(error) => {
                entry.state.restore_commit_manager(snapshot);
                return Err(error);
            }
        };
    if let Err(error) = persist_repository_commit(core, repo, previous) {
        restore_repo_snapshot(core, repo, snapshot)?;
        return Err(error);
    }
    Ok(output)
}

pub(crate) fn delete_record(
    core: &mut PdsCore,
    repo: &Did,
    collection: &str,
    rkey: &str,
) -> Result<(), PdsContextError> {
    let previous = core.repo(repo).and_then(|entry| {
        entry
            .state
            .commit_manager()
            .head()
            .map(|(cid, _)| cid.clone())
    });
    let entry = core.repo_mut(repo).ok_or(PdsContextError::NotFound)?;
    let snapshot = entry.state.commit_manager().clone();
    if let Err(error) = entry.state.delete_record(repo, collection, rkey) {
        entry.state.restore_commit_manager(snapshot);
        return Err(error);
    }
    if let Err(error) = persist_repository_commit(core, repo, previous) {
        restore_repo_snapshot(core, repo, snapshot)?;
        return Err(error);
    }
    Ok(())
}

pub(crate) fn list_records(
    core: &PdsCore,
    repo: &Did,
    collection: &str,
    limit: Option<usize>,
    cursor: Option<&str>,
    reverse: bool,
) -> Result<JsonValue, PdsContextError> {
    core.repo(repo)
        .ok_or(PdsContextError::NotFound)?
        .state
        .list_records(repo, collection, limit, cursor, reverse)
}

pub(crate) fn repository_did(core: &PdsCore, repository: &str) -> Result<Did, PdsContextError> {
    match Did::new(repository) {
        Ok(did) => Ok(did),
        Err(_) => {
            let handle = Handle::new(repository).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("repository_did", "invalid repo")
                        .with_subject(repository.to_string())
                        .with_source(cause),
                )
            })?;
            resolve_handle_typed(core, &handle)
        }
    }
}

pub(crate) fn resolve_handle_typed(
    core: &PdsCore,
    handle: &Handle,
) -> Result<Did, PdsContextError> {
    let did_str = core
        .store
        .resolve_handle(handle.as_str())
        .map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("resolve_handle_typed", "handle resolution failed")
                    .with_source(e),
            )
        })?
        .into_iter()
        .next()
        .ok_or(PdsContextError::NotFound)?;
    Did::new(did_str).map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("resolve_handle_typed", "invalid stored did")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })
}

pub(crate) fn describe_repo_typed(
    core: &PdsCore,
    repo: &str,
) -> Result<JsonValue, PdsContextError> {
    let did = repository_did(core, repo)?;
    let account = core
        .load_account(did.as_str())?
        .ok_or(PdsContextError::NotFound)?;
    let collections = list_collections_from_repo_entry(core.repo(&did));
    Ok(JsonValue::Obj(vec![
        (
            "handle".into(),
            JsonValue::Str(account.handle.as_str().to_owned()),
        ),
        ("did".into(), JsonValue::Str(did.as_str().to_owned())),
        (
            "didDoc".into(),
            JsonValue::Obj(vec![("id".into(), JsonValue::Str(did.as_str().to_owned()))]),
        ),
        ("collections".into(), JsonValue::Arr(collections)),
        ("handleIsCorrect".into(), JsonValue::Bool(true)),
    ]))
}

pub(crate) fn apply_writes_typed(
    core: &mut PdsCore,
    input: ApplyWritesInput,
) -> Result<ApplyWritesOutput, RepositoryOperationFailure> {
    if input.writes.is_empty() {
        return Err(RepositoryOperationFailure::EmptyWrites);
    }
    let previous = core.repo(&input.repo).and_then(|entry| {
        entry
            .state
            .commit_manager()
            .head()
            .map(|(cid, _)| cid.clone())
    });
    let entry = core
        .get_or_create_repo(&input.repo)
        .map_err(context_repository_failure)?;
    let snapshot = entry.state.commit_manager().clone();
    let mut writes = Vec::with_capacity(input.writes.len());
    let mut record_blocks = Vec::new();
    for write in input.writes {
        match write {
            ApplyWrite::Create {
                collection,
                rkey,
                value,
            } => {
                let rkey = match rkey {
                    Some(key) => key,
                    None => RecordKey::new(
                        entry
                            .state
                            .next_tid()
                            .map_err(mutation_repository_failure)?
                            .as_str(),
                    )
                    .map_err(|cause| {
                        RepositoryOperationFailure::Context(PdsContextError::Internal(
                            ServerFailure::new(
                                "apply_writes_typed",
                                "generated record key is invalid",
                            )
                            .with_source(cause),
                        ))
                    })?,
                };
                let (bytes, cid) = encode_record(&value).map_err(|error| {
                    RepositoryOperationFailure::Context(PdsContextError::InvalidRequest(
                        ServerFailure::new("apply_writes_typed", "record encoding failed")
                            .with_source(error),
                    ))
                })?;
                record_blocks.push((cid.clone(), bytes));
                writes.push(RepoWrite::create(
                    RecordLocator::new(input.repo.clone(), collection, rkey),
                    cid,
                    input.swap_commit.clone(),
                ));
            }
            ApplyWrite::Update {
                collection,
                rkey,
                value,
            } => {
                let (bytes, cid) = encode_record(&value).map_err(|error| {
                    RepositoryOperationFailure::Context(PdsContextError::InvalidRequest(
                        ServerFailure::new("apply_writes_typed", "record encoding failed")
                            .with_source(error),
                    ))
                })?;
                record_blocks.push((cid.clone(), bytes));
                writes.push(RepoWrite::update(
                    RecordLocator::new(input.repo.clone(), collection, rkey),
                    cid,
                    neco_atproto_repo::mutation::RecordCas::Any,
                    input.swap_commit.clone(),
                ));
            }
            ApplyWrite::Delete { collection, rkey } => writes.push(RepoWrite::delete(
                RecordLocator::new(input.repo.clone(), collection, rkey),
                neco_atproto_repo::mutation::RecordCas::Any,
                input.swap_commit.clone(),
            )),
        }
    }
    let validate_mode = validation_mode(input.validate);
    let validator = GraphRecordValidator::new(PdsContracts::embedded().map_err(|cause| {
        RepositoryOperationFailure::Context(PdsContextError::Internal(
            ServerFailure::new("apply_writes_typed", "record contracts admission failed")
                .with_source(cause),
        ))
    })?);
    let applied = entry.state.apply_writes_batch(
        writes,
        input.swap_commit,
        validate_mode,
        Some(&validator),
        &record_blocks,
    );
    let (_, event, results, _hook_outcomes) = match applied {
        Ok(value) => value.into_parts(),
        Err(error) => {
            entry.state.restore_commit_manager(snapshot);
            return Err(mutation_repository_failure(error));
        }
    };
    if let Err(error) = persist_repository_commit(core, &input.repo, previous) {
        restore_repo_snapshot(core, &input.repo, snapshot).map_err(context_repository_failure)?;
        return Err(context_repository_failure(error));
    }
    Ok(ApplyWritesOutput {
        commit: Some(CommitMeta {
            cid: event.commit_cid,
            rev: event.commit.rev().clone(),
        }),
        results: Some(results.into_iter().map(map_write_result).collect()),
    })
}

pub(crate) fn sync_get_record_typed(
    core: &PdsCore,
    input: &SyncGetRecordInput,
) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure> {
    let entry = core
        .repo(&input.did)
        .ok_or(RepositoryOperationFailure::RepoNotFound)?;
    let manager = entry.state.commit_manager();
    let (commit_cid, _) = manager
        .head()
        .ok_or(RepositoryOperationFailure::RepoNotFound)?;
    let generation = core
        .store
        .read(|view| -> Result<String, RepositoryOperationFailure> {
            let durable = view
                .get_kv(crate::storage_ports::TABLE_REPO_HEADS, input.did.as_str())
                .map_err(|cause| {
                    RepositoryOperationFailure::Context(PdsContextError::Internal(
                        ServerFailure::new(
                            "sync_get_record_typed",
                            "repository head reading failed",
                        )
                        .with_source(cause),
                    ))
                })?
                .map(|bytes| {
                    serde_json::from_slice::<crate::persistent_state::RepoHead>(&bytes).map_err(
                        |cause| {
                            RepositoryOperationFailure::Context(PdsContextError::Internal(
                                ServerFailure::new(
                                    "sync_get_record_typed",
                                    "repository head decoding failed",
                                )
                                .with_source(cause),
                            ))
                        },
                    )
                })
                .transpose()?
                .ok_or(RepositoryOperationFailure::RepoNotFound)?;
            if durable.commit_cid != commit_cid.as_str() {
                return Err(RepositoryOperationFailure::Context(
                    PdsContextError::Internal(ServerFailure::new(
                        "sync_get_record_typed",
                        "in-memory and durable repository heads differ",
                    )),
                ));
            }
            view.event_generation_identity().map_err(|cause| {
                RepositoryOperationFailure::Context(PdsContextError::Internal(
                    ServerFailure::new("sync_get_record_typed", "event generation reading failed")
                        .with_source(cause),
                ))
            })
        })
        .map_err(|cause| {
            RepositoryOperationFailure::Context(PdsContextError::Internal(
                ServerFailure::new("sync_get_record_typed", "repository state lock failed")
                    .with_source(cause),
            ))
        })??;
    let snapshot = CurrentHeadSnapshot::verify(
        manager.store(),
        input.did.as_str(),
        commit_cid.clone(),
        generation,
    )
    .map_err(|error| {
        RepositoryOperationFailure::Context(PdsContextError::InvalidRequest(
            ServerFailure::new("sync_get_record_typed", "repository proof failed")
                .with_source(error),
        ))
    })?;
    let path = format!("{}/{}", input.collection.as_str(), input.rkey.as_str());
    let (bytes, outcome) = build_record_proof_car(
        manager.store(),
        &snapshot,
        &path,
        RecordProofLimits {
            max_total_bytes: 4 * 1024 * 1024,
            max_block_count: 4_096,
            max_block_bytes: 1024 * 1024,
            max_depth: 128,
        },
    )
    .map_err(|error| {
        RepositoryOperationFailure::Context(PdsContextError::InvalidRequest(
            ServerFailure::new("sync_get_record_typed", "repository proof failed")
                .with_source(error),
        ))
    })?;
    let outcome = match outcome {
        RepoRecordProofOutcome::Inclusion(cid) => RecordProofOutcome::Inclusion(cid),
        RepoRecordProofOutcome::Exclusion => RecordProofOutcome::Exclusion,
    };
    Ok((bytes, outcome))
}

fn map_write_result(result: RepoWriteResult) -> ApplyWriteResult {
    match result {
        RepoWriteResult::Create {
            uri,
            cid,
            validation,
        } => ApplyWriteResult::Create {
            uri,
            cid,
            validation: map_validation_status(validation),
        },
        RepoWriteResult::Update {
            uri,
            cid,
            validation,
        } => ApplyWriteResult::Update {
            uri,
            cid,
            validation: map_validation_status(validation),
        },
        RepoWriteResult::Delete => ApplyWriteResult::Delete,
    }
}

fn map_validation_status(status: RecordValidationStatus) -> ApplyWriteValidationStatus {
    match status {
        RecordValidationStatus::Valid => ApplyWriteValidationStatus::Valid,
        RecordValidationStatus::Unknown => ApplyWriteValidationStatus::Unknown,
    }
}

fn mutation_repository_failure(
    error: neco_atproto_repo::mutation::MutationError,
) -> RepositoryOperationFailure {
    RepositoryOperationFailure::Context(mutation_err(error))
}

fn context_repository_failure(error: PdsContextError) -> RepositoryOperationFailure {
    RepositoryOperationFailure::Context(error)
}

fn restore_repo_snapshot(
    core: &mut PdsCore,
    repo: &Did,
    snapshot: neco_atproto_repo::CommitManager<crate::core::RepoBlockStore>,
) -> Result<(), PdsContextError> {
    let entry = core.repo_mut(repo).ok_or_else(|| {
        PdsContextError::Internal(ServerFailure::new(
            "restore_repo_snapshot",
            "repository disappeared during durable rollback",
        ))
    })?;
    entry.state.restore_commit_manager(snapshot);
    Ok(())
}

fn persist_repository_commit(
    core: &mut PdsCore,
    repo: &Did,
    previous: Option<neco_atproto_core::Cid>,
) -> Result<(), PdsContextError> {
    #[cfg(test)]
    if core.repository_failure_injection.take()
        == Some(crate::core::RepositoryFailureInjection::CorruptPendingCommit)
    {
        let commit_cid = core
            .repo(repo)
            .and_then(|entry| {
                entry
                    .state
                    .commit_manager()
                    .head()
                    .map(|(cid, _)| cid.clone())
            })
            .ok_or(PdsContextError::NotFound)?;
        core.repo_mut(repo)
            .ok_or(PdsContextError::NotFound)?
            .state
            .commit_manager_mut()
            .store_mut()
            .corrupt_pending_block(&commit_cid);
    }
    let (commit_cid, commit, head, blocks, payload, ops) = {
        let entry = core.repo(repo).ok_or(PdsContextError::NotFound)?;
        let (commit_cid, commit) = entry
            .state
            .commit_manager()
            .head()
            .ok_or(PdsContextError::NotFound)?;
        let mut blocks = entry.state.commit_manager().store().pending_blocks();
        if !blocks.contains_key(commit_cid.as_str()) {
            let commit_bytes = entry
                .state
                .commit_manager()
                .store()
                .read_block(commit_cid)
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "persist_repository_commit",
                            "repository commit reading failed",
                        )
                        .with_source(error),
                    )
                })?
                .ok_or_else(|| {
                    PdsContextError::Internal(ServerFailure::new(
                        "persist_repository_commit",
                        "repository commit block is absent",
                    ))
                })?;
            blocks.insert(
                commit_cid.as_str().to_owned(),
                crate::persistent_state::StoredBlock {
                    codec: crate::persistent_state::StoredBlockCodec::DagCbor,
                    bytes: commit_bytes,
                },
            );
        }
        let head = crate::persistent_state::RepoHead {
            did: commit.did().as_str().to_owned(),
            revision: commit.rev().as_str().to_owned(),
            commit_cid: commit_cid.as_str().to_owned(),
            reachable_blocks: Vec::new(),
        };
        let payload = neco_atproto_repo::build_diff_car(
            entry.state.commit_manager().store(),
            previous.as_ref(),
            commit_cid,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "persist_repository_commit",
                    "durable event construction failed",
                )
                .with_source(error),
            )
        })?;
        let ops = derive_repository_ops(
            entry.state.commit_manager().store(),
            previous.as_ref(),
            commit,
        )
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "persist_repository_commit",
                    "repository operation derivation failed",
                )
                .with_source(cause),
            )
        })?;
        (
            commit_cid.clone(),
            commit.clone(),
            head,
            blocks,
            payload,
            ops,
        )
    };
    let notifications = reply_notifications(core, repo, &ops)?;
    let public_sync_grant = crate::account::authorize_persistent_public_sync(core, repo)?;
    crate::account::consume_persistent_public_sync(core, repo, &public_sync_grant)?;
    let public_sync_identity = public_sync_grant.identity().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "persist_repository_commit",
                "public sync grant identity failed",
            )
            .with_source(error),
        )
    })?;
    let sequenced_at = neco_atproto_sync::producer::sequence_time().map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("persist_repository_commit", "event sequencing clock failed")
                .with_source(cause),
        )
    })?;
    {
        let entry = core.repo_mut(repo).ok_or(PdsContextError::NotFound)?;
        entry
            .state
            .commit_manager_mut()
            .store_mut()
            .flush_pending()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "persist_repository_commit",
                        "repository block flush failed",
                    )
                    .with_source(error),
                )
            })?;
    }
    let event_draft = crate::write_transaction::EventDraft {
        server_did: core.server_did.clone(),
        pds_endpoint: core.pds_endpoint.clone(),
        sequenced_at: sequenced_at.clone(),
        auth_scope: PdsEventAuthScope::PublicSync {
            capability_identity: public_sync_identity.clone(),
            declaration_revision: 1,
        },
        capability_identity: public_sync_identity,
        creation_intent_id: None,
        kind: crate::write_transaction::EventDraftKind::Repository {
            did: repo.clone(),
            kind: "#commit".to_owned(),
            revision: commit.rev().as_str().to_owned(),
            payload: payload.clone(),
            ops: ops.clone(),
            commit_cid: commit_cid.clone(),
            previous_commit_cid: previous.clone(),
        },
    };
    let committed_event = core
        .store
        .repository()
        .publish_delta_draft(
            repo.clone(),
            previous.as_ref().map(|cid| cid.as_str().to_owned()),
            head,
            blocks,
            std::collections::BTreeMap::new(),
            notifications,
            event_draft,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("persist_repository_commit", "repository publication failed")
                    .with_source(error),
            )
        })?;
    if let Some(bus) = &core.event_bus {
        let sequence = committed_event.cursor();
        let repository_event = CommitEvent {
            commit_cid,
            prev: previous,
            commit,
            ops,
        };
        let wire = repo_event_to_wire(repo, sequence, &repository_event, payload, &sequenced_at);
        let payload = encode_commit_event(&wire).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("persist_repository_commit", "durable event encoding failed")
                    .with_source(error),
            )
        })?;
        bus.publish_durable(crate::firehose::build_firehose_frame(sequence, payload))
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "persist_repository_commit",
                        "durable event publication failed",
                    )
                    .with_source(error),
                )
            })?;
    }
    Ok(())
}

fn reply_notifications(
    core: &PdsCore,
    actor_did: &Did,
    operations: &[neco_atproto_repo::RepoOp],
) -> Result<
    std::collections::BTreeMap<String, Vec<crate::persistent_state::StoredNotification>>,
    PdsContextError,
> {
    let mut notifications = std::collections::BTreeMap::new();
    for operation in operations {
        let neco_atproto_repo::RepoOp::Create { path, cid } = operation else {
            continue;
        };
        if path.strip_prefix("app.bsky.feed.post/").is_none() {
            continue;
        }
        let record = core
            .repo(actor_did)
            .ok_or(PdsContextError::NotFound)?
            .state
            .commit_manager()
            .store()
            .read_block(cid)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("reply_notifications", "reply record loading failed")
                        .with_source(error),
                )
            })?
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "reply_notifications",
                    "reply record block is absent",
                ))
            })?;
        let value =
            neco_atproto_server_core::dag_cbor::decode_record(&record).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("reply_notifications", "reply record decoding failed")
                        .with_source(error),
                )
            })?;
        let Some(parent_uri) = value
            .get("reply")
            .and_then(|reply| reply.get("parent"))
            .and_then(|parent| parent.get("uri"))
            .and_then(necoherence::exact_json::JsonValue::as_str)
        else {
            continue;
        };
        let parent_uri = neco_atproto_core::AtUri::new(parent_uri).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("reply_notifications", "reply parent URI is invalid")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        })?;
        let parent_did = match parent_uri.authority() {
            AtIdentifier::Did(did) => did.clone(),
            AtIdentifier::Handle(handle) => resolve_handle_typed(core, handle)?,
        };
        let collection = parent_uri
            .collection()
            .filter(|collection| collection.as_str() == "app.bsky.feed.post")
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "reply_notifications",
                    "reply parent URI must identify an app.bsky.feed.post record",
                ))
            })?;
        let rkey = parent_uri.record_key().ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "reply_notifications",
                "reply parent URI must identify an app.bsky.feed.post record",
            ))
        })?;
        get_record(core, &parent_did, collection.as_str(), rkey.as_str())?;
        if &parent_did == actor_did {
            continue;
        }
        let actor = core
            .load_account(actor_did.as_str())?
            .ok_or(PdsContextError::NotFound)?;
        let indexed_at = value
            .get("createdAt")
            .and_then(necoherence::exact_json::JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "reply_notifications",
                    "reply createdAt is absent",
                ))
            })?;
        let uri = format!("at://{}/{}", actor_did.as_str(), path);
        notifications
            .entry(parent_did.as_str().to_owned())
            .or_insert_with(Vec::new)
            .push(crate::persistent_state::StoredNotification {
                recipient_did: parent_did.as_str().to_owned(),
                uri,
                cid: cid.as_str().to_owned(),
                actor_did: actor_did.as_str().to_owned(),
                actor_handle: actor.handle.as_str().to_owned(),
                reason: "reply".to_owned(),
                reason_subject: Some(parent_uri.as_str().to_owned()),
                record: crate::contracts::encode_exact_json_bytes(&value).map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "reply_notifications",
                            "notification record encoding failed",
                        )
                        .with_source(error),
                    )
                })?,
                indexed_at: indexed_at.to_owned(),
                is_read: false,
            });
    }
    Ok(notifications)
}

pub(crate) fn derive_repository_ops<S: BlockStore>(
    store: &S,
    previous: Option<&neco_atproto_core::Cid>,
    current: &neco_atproto_repo::CommitData,
) -> Result<Vec<neco_atproto_repo::RepoOp>, ServerFailure> {
    let old_root = if let Some(previous) = previous {
        let bytes = store
            .read_block(previous)
            .map_err(|error| {
                ServerFailure::new(
                    "derive_repository_ops",
                    "previous repository commit read failed",
                )
                .with_source(error)
            })?
            .ok_or_else(|| {
                ServerFailure::new(
                    "derive_repository_ops",
                    "previous repository commit is absent",
                )
            })?;
        let commit = neco_atproto_repo::CommitData::decode(&bytes).map_err(|error| {
            ServerFailure::new(
                "derive_repository_ops",
                "previous repository commit decoding failed",
            )
            .with_source(error)
        })?;
        Some(commit.data().clone())
    } else {
        None
    };
    let diffs =
        neco_atproto_repo::diff_mst(store, &DagCborMstDecoder, old_root.as_ref(), current.data())
            .map_err(|error| {
            ServerFailure::new("derive_repository_ops", "repository MST diff failed")
                .with_source(error)
        })?;
    let mut operations = Vec::with_capacity(diffs.len());
    for entry in diffs {
        match (entry.old_cid, entry.new_cid) {
            (None, Some(cid)) => operations.push(neco_atproto_repo::RepoOp::Create {
                path: entry.path,
                cid,
            }),
            (Some(prev_cid), Some(cid)) => operations.push(neco_atproto_repo::RepoOp::Update {
                path: entry.path,
                prev_cid,
                cid,
            }),
            (Some(prev_cid), None) => operations.push(neco_atproto_repo::RepoOp::Delete {
                path: entry.path,
                prev_cid,
            }),
            (None, None) => {}
        }
    }
    Ok(operations)
}

pub(crate) fn get_repo_typed(core: &PdsCore, did: &Did) -> Result<Vec<u8>, PdsContextError> {
    let entry = core.repo(did).ok_or(PdsContextError::NotFound)?;
    let cm = entry.state.commit_manager();
    let (head_cid, _) = cm.head().ok_or(PdsContextError::NotFound)?;
    export_repo(cm.store(), head_cid).map_err(|e| {
        PdsContextError::Internal(
            ServerFailure::new("get_repo_typed", "repository CAR export failed").with_source(e),
        )
    })
}

/// `input` から handle 文字列を抽出する。
/// `String(s)` または `Object.handle` フィールドを受け付ける。
fn extract_handle_str_from_input(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("handle")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "extract_handle_str_from_input",
                    "handle required",
                ))
            })
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_handle_str_from_input",
            "handle required",
        ))),
    }
}

/// `input` から DID 文字列を抽出する。
/// `String(s)` または `Object.did` フィールドを受け付ける。
fn extract_did_str_from_input_for_repo(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "extract_did_str_from_input_for_repo",
                    "did required",
                ))
            })
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_did_str_from_input_for_repo",
            "did required",
        ))),
    }
}

/// repo エントリからコレクション一覧を列挙する。
fn list_collections_from_repo_entry(entry: Option<&RepoEntry>) -> Vec<JsonValue> {
    let Some(repo_entry) = entry else {
        return vec![];
    };
    let cm = repo_entry.state.commit_manager();
    let Some((_, commit)) = cm.head() else {
        return vec![];
    };
    let walker = MstWalker::new(cm.store(), &DagCborMstDecoder);
    walker
        .list_by_prefix(commit.data(), "", None, None)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, _)| key.split('/').next().map(|s| s.to_owned()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(JsonValue::Str)
        .collect()
}

pub(crate) fn resolve_handle(
    core: &PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let handle_str = extract_handle_str_from_input(&input)?;
    let handle = Handle::new(&handle_str).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("resolve_handle", "invalid handle")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let did = resolve_handle_typed(core, &handle)?;
    Ok(JsonValue::Obj(vec![(
        "did".into(),
        JsonValue::Str(did.as_str().to_owned()),
    )]))
}

pub(crate) fn get_repo(core: &PdsCore, input: JsonValue) -> Result<JsonValue, PdsContextError> {
    let did_str = extract_did_str_from_input_for_repo(&input)?;
    let did = Did::new(did_str).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("get_repo", "invalid did")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let bytes = get_repo_typed(core, &did)?;
    Ok(JsonValue::Obj(vec![(
        "car".into(),
        JsonValue::Obj(vec![(
            "$bytes".into(),
            JsonValue::Str(necoherence::semantic_codegen_runtime::base64_encode(
                &neco_atproto_server_core::dag_cbor::atproto_bytes_policy(),
                &bytes,
            )),
        )]),
    )]))
}
