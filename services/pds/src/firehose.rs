//! `com.atproto.sync.subscribeRepos` の WebSocket ハンドラーを提供する。

use std::sync::Arc;

use neco_atproto_core::Did;
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook};
use neco_atproto_server_core::http_host::WebSocket;
use neco_atproto_sync::decode::RawFrameKind;
use neco_atproto_sync::helper::SubscribeReposKind;
use neco_atproto_sync::{
    build_error_frame, build_raw_frame, encode_commit_event, repo_event_to_wire, EventBus,
    EventChannel, EventChannelError, EventReceiver, ReplayClassification, SubscribeReposFrame,
};

use crate::core::PdsEventBus;

pub type EventDeliveryAuthorizer = Arc<dyn Fn(&SubscribeReposFrame) -> bool + Send + Sync>;
pub type ReplaySource = Arc<dyn Fn(u64) -> Result<ReplayClassification, String> + Send + Sync>;

/// repo 文字列を `Did` に変換する。不正な場合は `Err(String)` を返す。
pub fn parse_repo_did(repo: &str) -> Result<Did, String> {
    Did::new(repo.to_owned()).map_err(|_| format!("firehose: invalid did from commit hook: {repo}"))
}

/// seq + payload bytes から `SubscribeReposFrame` を組み立てる純粋変換。
pub fn build_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Commit,
        payload,
    }
}

pub fn build_account_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Account,
        payload,
    }
}

pub fn build_identity_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Identity,
        payload,
    }
}

pub(crate) fn classify_replay(
    core: &crate::core::PdsCore,
    cursor: u64,
) -> Result<ReplayClassification, String> {
    let Some(repository_store) = core.repository_store.as_ref() else {
        return core
            .event_bus
            .as_ref()
            .ok_or_else(|| "firehose is unavailable".to_owned())?
            .classify_replay(cursor)
            .map_err(|error| error.to_string());
    };
    let store = repository_store
        .persistent()
        .map_err(|error| error.to_string())?;
    let latest = store
        .state()
        .events
        .last()
        .map_or(0, |event| event.cursor());
    if cursor > latest {
        return Ok(ReplayClassification::Future);
    }
    durable_event_frames_since(&store.state().events, cursor).map(ReplayClassification::Within)
}

pub fn durable_event_frames_since(
    events: &[crate::persistent_state::DurableEvent],
    cursor: u64,
) -> Result<Vec<SubscribeReposFrame>, String> {
    events
        .iter()
        .filter(|event| event.cursor() > cursor)
        .map(durable_frame)
        .collect()
}

fn durable_frame(
    event: &crate::persistent_state::DurableEvent,
) -> Result<SubscribeReposFrame, String> {
    match event.kind() {
        "#account" => Ok(build_account_firehose_frame(
            event.cursor(),
            event.payload().to_vec(),
        )),
        "#identity" => Ok(build_identity_firehose_frame(
            event.cursor(),
            event.payload().to_vec(),
        )),
        "#commit" | "#sync" => {
            let archive = neco_atproto_repo::CarArchive::from_bytes(event.payload())
                .map_err(|error| error.to_string())?;
            let commit_cid = archive
                .roots()
                .first()
                .cloned()
                .ok_or_else(|| "durable commit CAR root is absent".to_owned())?;
            let commit_bytes = archive
                .blockstore()
                .read_block(&commit_cid)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "durable commit block is absent".to_owned())?;
            let commit = neco_atproto_repo::CommitData::decode(&commit_bytes)
                .map_err(|error| error.to_string())?;
            let did =
                Did::new(commit.did().as_str()).map_err(|_| "invalid commit DID".to_owned())?;
            let repository_event = CommitEvent {
                commit_cid,
                prev: commit.prev().cloned(),
                commit,
                ops: event.repository_ops().map_err(|error| error.to_string())?,
            };
            let wire = repo_event_to_wire(
                &did,
                event.cursor(),
                &repository_event,
                event.payload().to_vec(),
                event.sequenced_at(),
            );
            if event.kind() == "#sync" {
                let wire = neco_atproto_sync::producer::repo_sync_to_wire(
                    &did,
                    event.cursor(),
                    &repository_event,
                    event.payload().to_vec(),
                    event.sequenced_at(),
                )
                .map_err(|error| error.to_string())?;
                let payload = neco_atproto_sync::encode::encode_sync_event(&wire)
                    .map_err(|error| error.to_string())?;
                return Ok(SubscribeReposFrame {
                    seq: event.cursor(),
                    kind: SubscribeReposKind::Sync,
                    payload,
                });
            }
            let payload = encode_commit_event(&wire).map_err(|error| format!("{error:?}"))?;
            Ok(build_firehose_frame(event.cursor(), payload))
        }
        kind => Err(format!("unsupported durable event kind: {kind}")),
    }
}

/// firehose の event bus を保持する adapter。
/// `CommitHook` として注入され、`on_commit` で bus に publish する。
pub struct FirehoseAdapter {
    bus: Arc<PdsEventBus>,
}

impl FirehoseAdapter {
    pub fn new(bus: Arc<PdsEventBus>) -> Self {
        Self { bus }
    }

    pub fn bus(&self) -> &Arc<PdsEventBus> {
        &self.bus
    }
}

impl CommitHook for FirehoseAdapter {
    fn identity(&self) -> &str {
        "repository-firehose"
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Result<(), neco_atproto_repo::HookFailure> {
        let repo_did = Did::new(repo).map_err(|cause| {
            neco_atproto_repo::HookFailure::new(
                "firehose DID",
                repo,
                &event.commit_cid,
                None,
                cause,
            )
        })?;
        let blocks =
            neco_atproto_repo::build_diff_car(store, event.prev.as_ref(), &event.commit_cid)
                .map_err(|cause| {
                    neco_atproto_repo::HookFailure::new(
                        "firehose diff CAR",
                        repo,
                        &event.commit_cid,
                        None,
                        cause,
                    )
                })?;
        self.bus
            .publish_commit(|seq| {
                let sequenced_at =
                    neco_atproto_sync::producer::sequence_time().map_err(|cause| {
                        neco_atproto_sync::error::SyncError::SequencingClock {
                            before_epoch: cause.duration(),
                        }
                    })?;
                let wire_event = repo_event_to_wire(&repo_did, seq, event, blocks, &sequenced_at);
                let payload = encode_commit_event(&wire_event)?;
                Ok(build_firehose_frame(seq, payload))
            })
            .map_err(|cause| {
                neco_atproto_repo::HookFailure::new(
                    "firehose frame publication",
                    repo,
                    &event.commit_cid,
                    None,
                    cause,
                )
            })?;
        Ok(())
    }
}

/// `com.atproto.sync.subscribeRepos` の受信ループを処理する。
/// subscribe から cursor リプレイ、live loop の順で処理し、切断時はエラーフレームを送る。
pub async fn run_session<C>(
    mut socket: WebSocket,
    bus: Arc<EventBus<C>>,
    cursor: Option<u64>,
    authorizer: EventDeliveryAuthorizer,
    replay_source: ReplaySource,
) where
    C: EventChannel<SubscribeReposFrame> + 'static,
{
    let mut rx = bus.subscribe();

    let mut delivered = cursor.unwrap_or(0);
    if let Some(c) = cursor {
        let classification = match replay_source(c) {
            Ok(classification) => classification,
            Err(message) => {
                let _ = send_ws_error(&mut socket, "InternalError", Some(&message)).await;
                return;
            }
        };
        let frames = match classification {
            ReplayClassification::Future => {
                let _ = send_ws_error(
                    &mut socket,
                    "FutureCursor",
                    Some("cursor is ahead of the event log"),
                )
                .await;
                return;
            }
            ReplayClassification::Within(frames) => frames,
            ReplayClassification::Outdated(frames) => {
                if send_outdated_info(&mut socket).await.is_err() {
                    return;
                }
                frames
            }
        };
        for frame in frames {
            delivered = delivered.max(frame.seq);
            if frame_is_authorized(&frame, &authorizer)
                && send_ws_frame(&mut socket, &frame).await.is_err()
            {
                return;
            }
        }
    }

    loop {
        match rx.recv().await {
            Ok(frame) => {
                if frame.seq <= delivered {
                    continue;
                }
                delivered = frame.seq;
                if frame_is_authorized(&frame, &authorizer)
                    && send_ws_frame(&mut socket, &frame).await.is_err()
                {
                    return;
                }
            }
            Err(EventChannelError::Closed) => return,
            Err(EventChannelError::Lagged(_)) => {
                let _ =
                    send_ws_error(&mut socket, "ConsumerTooSlow", Some("subscriber lagged")).await;
                return;
            }
            Err(EventChannelError::SequenceMismatch { .. }) => return,
        }
    }
}

fn frame_is_authorized(frame: &SubscribeReposFrame, authorizer: &EventDeliveryAuthorizer) -> bool {
    authorizer(frame)
}

pub(crate) fn authorize_persistent_event_delivery(
    core: &crate::core::PdsCore,
    frame: &SubscribeReposFrame,
) -> bool {
    use neco_atproto_sync::decode::{RawFrame, SyncEvent};
    match SyncEvent::decode(RawFrame::new(
        RawFrameKind::Message(frame.kind),
        frame.payload.clone(),
    )) {
        Ok(SyncEvent::Commit(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.repo()).is_ok()
        }
        Ok(SyncEvent::Sync(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.did()).is_ok()
        }
        Ok(SyncEvent::Identity(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.did()).is_ok()
        }
        Ok(SyncEvent::Account(account)) => {
            if core.repository_store.is_none() {
                return account.active()
                    && crate::account::authorize_persistent_public_sync(core, account.did())
                        .is_ok();
            }
            let Ok(persistent) = core
                .repository_store
                .as_ref()
                .ok_or(())
                .and_then(|store| store.persistent().map_err(|_| ()))
            else {
                return false;
            };
            let Some(event) = persistent
                .state()
                .events
                .iter()
                .find(|event| event.cursor() == frame.seq && event.payload() == frame.payload)
            else {
                return false;
            };
            if account.active()
                && event.subject_revision() == "1"
                && matches!(
                    event.proof(),
                    neco_atproto_sync::DurableEventProof::Account(_)
                )
                && event.validate().is_ok()
            {
                drop(persistent);
                return crate::account::authorize_persistent_public_sync(core, account.did())
                    .is_ok();
            }
            let Ok(event_identity) = event.identity() else {
                return false;
            };
            persistent
                .state()
                .account_transition_receipts
                .values()
                .any(|receipt| {
                    receipt
                        .publication_event_identity()
                        .is_some_and(|identity| identity == event_identity)
                        && receipt.verify_publication(event).is_ok()
                })
        }
        Ok(SyncEvent::Info(_)) => true,
        Err(_) => false,
    }
}

async fn send_ws_frame(socket: &mut WebSocket, frame: &SubscribeReposFrame) -> Result<(), ()> {
    let bytes = match build_raw_frame(RawFrameKind::Message(frame.kind), frame.payload.clone()) {
        Ok(b) => b,
        Err(_) => {
            return Ok(());
        }
    };
    socket
        .send(neco_atproto_server_core::http_host::WebSocketMessage::binary(bytes))
        .await
        .map_err(|_| ())
}

async fn send_ws_error(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
) -> Result<(), ()> {
    let bytes = match build_error_frame(name, message) {
        Ok(b) => b,
        Err(_) => return Ok(()),
    };
    socket
        .send(neco_atproto_server_core::http_host::WebSocketMessage::binary(bytes))
        .await
        .map_err(|_| ())
}

async fn send_outdated_info(socket: &mut WebSocket) -> Result<(), ()> {
    let payload = neco_atproto_sync::encode::encode_info(
        "OutdatedCursor",
        Some("Requested cursor exceeded limit. Possibly missing events"),
    )
    .map_err(|_| ())?;
    send_ws_frame(
        socket,
        &SubscribeReposFrame {
            seq: 0,
            kind: SubscribeReposKind::Info,
            payload,
        },
    )
    .await
}
