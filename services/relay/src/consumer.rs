use crate::{
    error::{BgsCause, BgsFailure},
    state::BgsEventBus,
};
use neco_atproto::subscription::{
    SubscribeReposMessage, SubscriptionControl, SubscriptionCursor, SubscriptionDelivery,
    SubscriptionEnd, SubscriptionOpen, SubscriptionReceive, SubscriptionRequest,
    SubscriptionRetryAdvice,
};
use neco_atproto_datum::MstIndexStore;
use neco_atproto_sync::{
    decode::split_frame, error::SyncError, helper::SubscribeReposKind, SubscribeReposFrame,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub struct BgsConsumerHandler {
    bus: Arc<BgsEventBus>,
    datum_index: Option<Arc<Mutex<MstIndexStore>>>,
}
impl BgsConsumerHandler {
    pub fn new(bus: Arc<BgsEventBus>, datum_index: Option<Arc<Mutex<MstIndexStore>>>) -> Self {
        Self { bus, datum_index }
    }
    pub(crate) fn datum_index(&self) -> Option<&Arc<Mutex<MstIndexStore>>> {
        self.datum_index.as_ref()
    }
    pub fn handle_delivery(
        &mut self,
        delivery: &SubscriptionDelivery,
        processed: Option<SubscriptionCursor>,
    ) -> Result<(), BgsFailure> {
        let failure = |cause| BgsFailure { processed, cause };
        let kind = match &delivery.message {
            SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(_) => {
                let raw = split_frame(&delivery.raw_bytes)
                    .map_err(|cause| failure(BgsCause::Projection(cause)))?;
                let event = neco_atproto_sync::decode::SyncEvent::decode(raw)
                    .map_err(|cause| failure(BgsCause::Projection(cause)))?;
                if let neco_atproto_sync::decode::SyncEvent::Commit(commit) = event {
                    self.ingest_commit_from_ops(commit.repo().as_str(), commit.ops())
                        .map_err(|cause| failure(BgsCause::Index(cause)))?;
                }
                SubscribeReposKind::Commit
            }
            SubscribeReposMessage::com_atproto_sync_subscribeRepos_sync(_) => {
                SubscribeReposKind::Sync
            }
            SubscribeReposMessage::com_atproto_sync_subscribeRepos_identity(_) => {
                SubscribeReposKind::Identity
            }
            SubscribeReposMessage::com_atproto_sync_subscribeRepos_account(_) => {
                SubscribeReposKind::Account
            }
            SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(_) => {
                SubscribeReposKind::Info
            }
            SubscribeReposMessage::otherwise(_) => {
                return Err(failure(BgsCause::Projection(SyncError::Decode(
                    "unexpected native message variant",
                ))))
            }
        };
        let raw = split_frame(&delivery.raw_bytes)
            .map_err(|cause| failure(BgsCause::Projection(cause)))?;
        let payload = raw.payload().to_vec();
        self.bus
            .publish_commit(|seq| Ok(SubscribeReposFrame { seq, kind, payload }))
            .map_err(|cause| failure(BgsCause::Publication(cause)))?;
        Ok(())
    }
}
fn active(
    control: &SubscriptionControl,
    processed: Option<SubscriptionCursor>,
) -> Result<bool, BgsFailure> {
    if control.cancellation().is_cancelled() {
        return Ok(false);
    }
    if let Some(deadline) = control.deadline() {
        if Instant::now() >= deadline {
            return Err(BgsFailure {
                processed,
                cause: BgsCause::DeadlineExceeded { deadline },
            });
        }
    }
    Ok(true)
}
fn reconnect_delay(
    control: &SubscriptionControl,
    processed: Option<SubscriptionCursor>,
) -> Result<bool, BgsFailure> {
    if !active(control, processed)? {
        return Ok(false);
    }
    let delay = control
        .deadline()
        .map(|deadline| {
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now()))
        })
        .unwrap_or(Duration::from_millis(100));
    std::thread::sleep(delay);
    active(control, processed)
}
pub fn run_consumer(
    request: SubscriptionRequest,
    control: SubscriptionControl,
    mut handler: BgsConsumerHandler,
) -> Result<(), BgsFailure> {
    let mut processed = None;
    loop {
        if !active(&control, processed)? {
            return Ok(());
        }
        let next = match processed {
            Some(cursor) => request.resume(cursor).map_err(|cause| BgsFailure {
                processed,
                cause: BgsCause::Subscription(cause),
            })?,
            None => request.clone(),
        };
        let mut subscription = match next.open(control.clone()) {
            Ok(SubscriptionOpen::Cancelled) => return Ok(()),
            Ok(SubscriptionOpen::Open(subscription)) => subscription,
            Err(cause) => {
                if matches!(
                    cause.retry_advice(),
                    SubscriptionRetryAdvice::ExplicitReconnect
                        | SubscriptionRetryAdvice::AfterCallerSelectedDelay
                ) {
                    if !reconnect_delay(&control, processed)? {
                        return Ok(());
                    }
                    continue;
                }
                return Err(BgsFailure {
                    processed,
                    cause: BgsCause::Subscription(cause),
                });
            }
        };
        loop {
            if !active(&control, processed)? {
                return Ok(());
            }
            match subscription.receive() {
                Ok(SubscriptionReceive::Delivery(delivery)) => {
                    handler.handle_delivery(&delivery, processed)?;
                    if let Some(sequence) = delivery.sequence {
                        processed = Some(sequence);
                    }
                }
                Ok(SubscriptionReceive::Ignored { .. } | SubscriptionReceive::Control(_)) => {}
                Ok(SubscriptionReceive::End(
                    SubscriptionEnd::Cancelled | SubscriptionEnd::LocalClosed,
                )) => return Ok(()),
                Ok(SubscriptionReceive::End(
                    SubscriptionEnd::Closed | SubscriptionEnd::PeerClosed { .. },
                )) => break,
                Ok(SubscriptionReceive::End(SubscriptionEnd::Failed)) => {
                    return Err(BgsFailure {
                        processed,
                        cause: BgsCause::Projection(SyncError::Decode(
                            "subscription failed without cause",
                        )),
                    })
                }
                Err(cause) => {
                    if matches!(
                        cause.retry_advice(),
                        SubscriptionRetryAdvice::ExplicitReconnect
                            | SubscriptionRetryAdvice::AfterCallerSelectedDelay
                    ) {
                        break;
                    }
                    return Err(BgsFailure {
                        processed,
                        cause: BgsCause::Subscription(cause),
                    });
                }
            }
        }
        drop(subscription);
        if !reconnect_delay(&control, processed)? {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{build_bgs_event_bus, BgsBuilder};
    use neco_atproto::subscription::{
        SubscribeReposParameters, SubscriptionControl, SubscriptionEndpoint,
    };
    use neco_atproto_sync::decode::split_frame;
    use neco_cbor::{encode_dag, CborValue};
    use std::{
        net::TcpListener,
        sync::{mpsc, Arc},
        time::{Duration, Instant},
    };
    use tokio_tungstenite::tungstenite::{accept_hdr, Message};

    fn request(
        endpoint: &str,
        cursor: Option<i64>,
    ) -> neco_atproto::subscription::SubscriptionRequest {
        neco_atproto::Client::new()
            .unwrap()
            .subscription_request(
                SubscriptionEndpoint::development(endpoint).unwrap(),
                SubscribeReposParameters {
                    cursor: cursor
                        .map(|n| neco_atproto::subscription::SubscriptionCursor::new(n).unwrap()),
                    extras: vec![],
                },
            )
            .unwrap()
    }
    fn frame(kind: &str, body: CborValue) -> Vec<u8> {
        let mut raw = encode_dag(&CborValue::Map(vec![
            (CborValue::Text("op".into()), CborValue::Unsigned(1)),
            (CborValue::Text("t".into()), CborValue::Text(kind.into())),
        ]))
        .unwrap();
        raw.extend(encode_dag(&body).unwrap());
        raw
    }
    fn identity(seq: u64) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(seq)),
            (
                CborValue::Text("did".into()),
                CborValue::Text("did:plc:relaytest123".into()),
            ),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2026-10-14T00:00:00Z".into()),
            ),
            (
                CborValue::Text("extra_n".into()),
                CborValue::Unsigned(9007199254740993),
            ),
        ])
    }
    #[test]
    fn native_worker_preserves_initial_cursor_and_resumes_processed_after_delivery() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("ws://{}", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let (continue_tx, continue_rx) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            for round in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let tx = tx.clone();
                let mut socket = accept_hdr(
                    stream,
                    move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          response| {
                        tx.send(req.uri().to_string()).unwrap();
                        Ok(response)
                    },
                )
                .unwrap();
                if round == 0 {
                    socket
                        .send(Message::Binary(
                            frame(
                                "#info",
                                CborValue::Map(vec![(
                                    CborValue::Text("name".into()),
                                    CborValue::Text("OutdatedCursor".into()),
                                )]),
                            )
                            .into(),
                        ))
                        .unwrap();
                    socket.send(Message::Ping(vec![3].into())).unwrap();
                    socket
                        .send(Message::Binary(
                            frame("#unknown", CborValue::Map(vec![])).into(),
                        ))
                        .unwrap();
                    socket
                        .send(Message::Binary(frame("#identity", identity(55)).into()))
                        .unwrap();
                    continue_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    socket.close(None).unwrap();
                } else {
                    continue_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                }
            }
        });
        let initial = request(&endpoint, Some(7));
        let builder = BgsBuilder::new(initial.clone());
        assert_eq!(
            builder.subscription_request().upgrade_url(),
            initial.upgrade_url()
        );
        let bus = Arc::new(build_bgs_event_bus(8));
        let control = SubscriptionControl::new(
            Default::default(),
            Some(Instant::now() + Duration::from_secs(6)),
        );
        let worker = builder.start_consumer(bus.clone(), control.clone());
        assert!(rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .ends_with("?cursor=7"));
        let deadline = Instant::now() + Duration::from_secs(3);
        while bus.history_len() < 2 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let neco_atproto_sync::ReplayClassification::Within(frames) =
            bus.classify_replay(0).unwrap()
        else {
            panic!("zero cursor must be within retention");
        };
        if frames.len() != 2 {
            control.cancellation().cancel();
            panic!(
                "worker outcome {:?}, frame count {}",
                worker.join().unwrap(),
                frames.len()
            );
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0].payload,
            split_frame(&frame(
                "#info",
                CborValue::Map(vec![(
                    CborValue::Text("name".into()),
                    CborValue::Text("OutdatedCursor".into())
                )])
            ))
            .unwrap()
            .payload()
        );
        let expected = identity(55);
        assert_eq!(
            neco_cbor::decode_dag(&frames[1].payload).unwrap(),
            neco_cbor::decode_dag(&encode_dag(&expected).unwrap()).unwrap()
        );
        continue_tx.send(()).unwrap();
        assert!(rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .ends_with("?cursor=55"));
        control.cancellation().cancel();
        continue_tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
        peer.join().unwrap();
    }
    #[test]
    fn native_worker_cancel_before_open_and_deadline_are_observable_by_join() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let builder = BgsBuilder::new(request(
            &format!("ws://{}", listener.local_addr().unwrap()),
            None,
        ));
        let cancelled = SubscriptionControl::default();
        cancelled.cancellation().cancel();
        builder
            .start_consumer(Arc::new(build_bgs_event_bus(8)), cancelled)
            .join()
            .unwrap()
            .unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let expired = SubscriptionControl::new(Default::default(), Some(Instant::now()));
        let error = builder
            .start_consumer(Arc::new(build_bgs_event_bus(8)), expired)
            .join()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            error.cause,
            crate::error::BgsCause::DeadlineExceeded { .. }
        ));
        assert!(error.processed.is_none());
    }

    #[test]
    fn info_control_ignored_then_peer_close_preserves_initial_request_cursor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("ws://{}", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            for round in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let tx = tx.clone();
                let mut socket = accept_hdr(
                    stream,
                    move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          response| {
                        tx.send(request.uri().to_string()).unwrap();
                        Ok(response)
                    },
                )
                .unwrap();
                if round == 0 {
                    socket
                        .send(Message::Binary(
                            frame(
                                "#info",
                                CborValue::Map(vec![(
                                    CborValue::Text("name".into()),
                                    CborValue::Text("OutdatedCursor".into()),
                                )]),
                            )
                            .into(),
                        ))
                        .unwrap();
                    socket.send(Message::Ping(vec![1].into())).unwrap();
                    socket
                        .send(Message::Binary(
                            frame("#unknown", CborValue::Map(vec![])).into(),
                        ))
                        .unwrap();
                    socket.close(None).unwrap();
                    let _ = socket.read();
                } else {
                    stop_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                }
            }
        });
        let builder = BgsBuilder::new(request(&endpoint, Some(7)));
        let bus = Arc::new(build_bgs_event_bus(8));
        let control = SubscriptionControl::new(
            Default::default(),
            Some(Instant::now() + Duration::from_secs(5)),
        );
        let worker = builder.start_consumer(bus.clone(), control.clone());
        assert!(rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .ends_with("?cursor=7"));
        assert!(rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .ends_with("?cursor=7"));
        assert_eq!(bus.history_len(), 1);
        control.cancellation().cancel();
        stop_tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
        peer.join().unwrap();
    }

    #[test]
    fn connected_worker_deadline_is_terminal_and_preserves_processed_cursor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("ws://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut socket = tokio_tungstenite::tungstenite::accept(stream).unwrap();
            socket
                .send(Message::Binary(frame("#identity", identity(55)).into()))
                .unwrap();
            assert!(socket.read().is_err());
        });
        let builder = BgsBuilder::new(request(&endpoint, None));
        let control = SubscriptionControl::new(
            Default::default(),
            Some(Instant::now() + Duration::from_millis(750)),
        );
        let error = builder
            .start_consumer(Arc::new(build_bgs_event_bus(8)), control)
            .join()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.processed.unwrap().as_i64(), 55);
        match error.cause {
            crate::error::BgsCause::DeadlineExceeded { .. } => {}
            crate::error::BgsCause::Subscription(cause) => {
                assert_eq!(
                    cause.condition,
                    neco_atproto::subscription::SubscriptionCondition::DeadlineExceeded
                );
            }
            cause => panic!("unexpected deadline cause: {cause:?}"),
        }
        peer.join().unwrap();
    }
}
