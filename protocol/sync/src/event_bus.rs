//! `subscribeRepos` のイベントを連番付きで配信し、カーソルから再生する。

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::helper::SubscribeReposKind;

/// Multi-subscriber event channel.
pub trait EventChannel<T>: Send + Sync
where
    T: Clone + Send + 'static,
{
    /// Receiver type returned by `subscribe`.
    type Receiver: EventReceiver<T>;

    /// Sends a value to all subscribers.
    fn send(&self, value: T) -> Result<(), EventChannelError>;

    /// Creates a new receiver.
    fn subscribe(&self) -> Self::Receiver;

    /// Returns the current subscriber count.
    fn subscriber_count(&self) -> usize;
}

/// Receiver side of an event channel.
pub trait EventReceiver<T>: Send
where
    T: Send,
{
    /// Receives the next value.
    fn recv(&mut self) -> impl Future<Output = Result<T, EventChannelError>> + Send;
}

/// Event channel error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventChannelError {
    /// The channel is closed.
    Closed,
    /// The receiver lagged behind and lost `u64` messages.
    Lagged(u64),
    /// A durable producer attempted to publish a non-consecutive cursor.
    SequenceMismatch {
        expected: u64,
        actual: u64,
    },
    Poisoned,
}

impl core::fmt::Display for EventChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Closed => write!(f, "event channel closed"),
            Self::Lagged(count) => write!(f, "event channel lagged by {count} messages"),
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "event sequence mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Poisoned => f.write_str("event channel lock poisoned"),
        }
    }
}

impl std::error::Error for EventChannelError {}

/// EventBus が配信する 1 フレーム単位。`payload` は header 無しの
/// payload bytes で、WebSocket 受信側が最終ワイヤー bytes に組み立てる。
#[derive(Debug, Clone)]
pub struct SubscribeReposFrame {
    /// 単調増加する seq 番号。EventBus が割り当てる。
    pub seq: u64,
    /// メッセージ種別 (commit/sync/identity/account/info)。
    pub kind: SubscribeReposKind,
    /// CBOR エンコード済みの payload bytes (header 無し)。
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum ReplayClassification {
    Future,
    Within(Vec<SubscribeReposFrame>),
    Outdated(Vec<SubscribeReposFrame>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBusError {
    HistoryPoisoned,
}

impl core::fmt::Display for EventBusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HistoryPoisoned => f.write_str("event bus history poisoned"),
        }
    }
}

impl std::error::Error for EventBusError {}

/// `subscribeRepos` イベントの発行、購読、履歴再生を提供する。
pub struct EventBus<C: EventChannel<SubscribeReposFrame>> {
    seq_counter: AtomicU64,
    inner: C,
    history: Mutex<VecDeque<SubscribeReposFrame>>,
    capacity: usize,
}

impl<C: EventChannel<SubscribeReposFrame>> EventBus<C> {
    pub fn new(inner: C, history_capacity: usize) -> Self {
        Self {
            seq_counter: AtomicU64::new(0),
            inner,
            history: Mutex::new(VecDeque::with_capacity(history_capacity)),
            capacity: history_capacity,
        }
    }

    fn lock_history(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, VecDeque<SubscribeReposFrame>>, EventChannelError> {
        match self.history.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                drop(poisoned);
                Err(EventChannelError::Poisoned)
            }
        }
    }

    /// 1 フレームを発行する。`build` は予約済み seq を受け取り、その seq を
    /// 埋め込んだフレームを返す。history 追加と内部 channel 送信を順に行い、
    /// send 失敗時は `EventChannelError::Closed` を返す。
    pub fn publish<F>(&self, build: F) -> Result<u64, EventChannelError>
    where
        F: FnOnce(u64) -> SubscribeReposFrame,
    {
        let mut history = self.lock_history()?;
        let seq = self.seq_counter.load(Ordering::SeqCst) + 1;
        let frame = build(seq);
        if frame.seq != seq {
            return Err(EventChannelError::SequenceMismatch {
                expected: seq,
                actual: frame.seq,
            });
        }

        self.seq_counter.store(seq, Ordering::SeqCst);
        history.push_back(frame.clone());
        while history.len() > self.capacity {
            history.pop_front();
        }
        self.inner.send(frame)?;
        Ok(seq)
    }

    pub fn publish_commit<F>(&self, build: F) -> Result<u64, CommitPublishError>
    where
        F: FnOnce(u64) -> Result<SubscribeReposFrame, crate::error::SyncError>,
    {
        let mut history = self.lock_history().map_err(|cause| match cause {
            EventChannelError::Poisoned => CommitPublishError::Poisoned {
                seq: self.seq_counter.load(Ordering::SeqCst) + 1,
            },
            other => CommitPublishError::Channel {
                seq: self.seq_counter.load(Ordering::SeqCst) + 1,
                cause: other,
            },
        })?;
        let seq = self.seq_counter.load(Ordering::SeqCst) + 1;
        let frame = build(seq).map_err(|cause| CommitPublishError::Encode { seq, cause })?;
        if frame.seq != seq {
            return Err(CommitPublishError::Sequence {
                seq,
                actual: frame.seq,
            });
        }
        self.seq_counter.store(seq, Ordering::SeqCst);
        history.push_back(frame.clone());
        while history.len() > self.capacity {
            history.pop_front();
        }
        self.inner
            .send(frame)
            .map_err(|cause| CommitPublishError::Channel { seq, cause })?;
        Ok(seq)
    }

    /// Sets the next publish position from a verified durable cursor.
    pub fn resume_after(&self, cursor: u64) -> Result<(), EventChannelError> {
        let history = self.lock_history()?;
        self.seq_counter.store(cursor, Ordering::SeqCst);
        drop(history);
        Ok(())
    }

    /// Publishes a frame whose sequence was assigned by the durable event log.
    pub fn publish_durable(&self, frame: SubscribeReposFrame) -> Result<u64, EventChannelError> {
        let mut history = self.lock_history()?;
        let expected = self.seq_counter.load(Ordering::SeqCst) + 1;
        if frame.seq != expected {
            return Err(EventChannelError::SequenceMismatch {
                expected,
                actual: frame.seq,
            });
        }
        self.seq_counter.store(frame.seq, Ordering::SeqCst);
        history.push_back(frame.clone());
        while history.len() > self.capacity {
            history.pop_front();
        }
        self.inner.send(frame.clone())?;
        Ok(frame.seq)
    }

    pub fn subscribe(&self) -> C::Receiver {
        self.inner.subscribe()
    }

    /// 現在の subscriber 数。
    pub fn subscriber_count(&self) -> usize {
        self.inner.subscriber_count()
    }

    pub fn classify_replay(&self, cursor: u64) -> Result<ReplayClassification, EventBusError> {
        let history = match self.history.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(EventBusError::HistoryPoisoned);
            }
        };
        if cursor > self.seq_counter.load(Ordering::SeqCst) {
            return Ok(ReplayClassification::Future);
        }
        if cursor != 0
            && history
                .front()
                .is_some_and(|frame| cursor < frame.seq.saturating_sub(1))
        {
            return Ok(ReplayClassification::Outdated(
                history.iter().cloned().collect(),
            ));
        }
        Ok(ReplayClassification::Within(
            history
                .iter()
                .filter(|frame| frame.seq > cursor)
                .cloned()
                .collect(),
        ))
    }
    /// 現在の history サイズ (test/debug 用)。
    pub fn history_len(&self) -> usize {
        self.history
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[derive(Debug)]
pub enum CommitPublishError {
    Encode {
        seq: u64,
        cause: crate::error::SyncError,
    },
    Channel {
        seq: u64,
        cause: EventChannelError,
    },
    Sequence {
        seq: u64,
        actual: u64,
    },
    Poisoned {
        seq: u64,
    },
}
impl std::fmt::Display for CommitPublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "publish commit frame: {self:?}")
    }
}
impl std::error::Error for CommitPublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode { cause, .. } => Some(cause),
            Self::Channel { cause, .. } => Some(cause),
            Self::Sequence { .. } | Self::Poisoned { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use std::sync::Arc;

    struct ArcTestChannel(Arc<Mutex<VecDeque<SubscribeReposFrame>>>);

    impl EventChannel<SubscribeReposFrame> for ArcTestChannel {
        type Receiver = ArcTestReceiver;

        fn send(&self, value: SubscribeReposFrame) -> Result<(), EventChannelError> {
            self.0.lock().unwrap().push_back(value);
            Ok(())
        }

        fn subscribe(&self) -> Self::Receiver {
            ArcTestReceiver(self.0.clone())
        }

        fn subscriber_count(&self) -> usize {
            0
        }
    }

    struct ArcTestReceiver(Arc<Mutex<VecDeque<SubscribeReposFrame>>>);

    impl EventReceiver<SubscribeReposFrame> for ArcTestReceiver {
        fn recv(
            &mut self,
        ) -> impl Future<Output = Result<SubscribeReposFrame, EventChannelError>> + Send {
            let value = self.0.lock().unwrap().pop_front();
            async move { value.ok_or(EventChannelError::Closed) }
        }
    }

    fn make_bus_with_capacity(capacity: usize) -> EventBus<ArcTestChannel> {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        EventBus::new(ArcTestChannel(queue), capacity)
    }

    fn dummy_frame(seq: u64) -> SubscribeReposFrame {
        SubscribeReposFrame {
            seq,
            kind: SubscribeReposKind::Commit,
            payload: vec![seq as u8],
        }
    }

    #[test]
    fn publish_assigns_seq_and_records_history() {
        let bus = make_bus_with_capacity(16);
        let s1 = bus.publish(dummy_frame).expect("publish 1");
        let s2 = bus.publish(dummy_frame).expect("publish 2");
        let s3 = bus.publish(dummy_frame).expect("publish 3");
        assert_eq!((s1, s2, s3), (1, 2, 3));
        assert_eq!(bus.history_len(), 3);
    }

    #[test]
    fn publish_closure_must_use_assigned_seq() {
        let bus = make_bus_with_capacity(16);
        bus.publish(|seq| SubscribeReposFrame {
            seq,
            kind: SubscribeReposKind::Commit,
            payload: vec![],
        })
        .unwrap();
    }

    #[test]
    fn history_ringbuffer_drops_oldest_when_capacity_exceeded() {
        let bus = make_bus_with_capacity(3);
        for _ in 0..5 {
            bus.publish(dummy_frame).unwrap();
        }
        assert_eq!(bus.history_len(), 3);
        let history = bus.history.lock().unwrap();
        assert_eq!(history.front().unwrap().seq, 3);
        assert_eq!(history.back().unwrap().seq, 5);
    }

    #[test]
    fn classify_replay_distinguishes_cursor_positions() {
        let bus = make_bus_with_capacity(3);
        for _ in 0..5 {
            bus.publish(dummy_frame).unwrap();
        }
        assert!(matches!(
            bus.classify_replay(6).unwrap(),
            ReplayClassification::Future
        ));
        let ReplayClassification::Within(frames) = bus.classify_replay(5).unwrap() else {
            panic!("current cursor must be within retention");
        };
        assert!(frames.is_empty());
        for cursor in [0, 2] {
            let ReplayClassification::Within(frames) = bus.classify_replay(cursor).unwrap() else {
                panic!("cursor must be within retention");
            };
            assert_eq!(
                frames.iter().map(|frame| frame.seq).collect::<Vec<_>>(),
                vec![3, 4, 5]
            );
        }
        let ReplayClassification::Outdated(frames) = bus.classify_replay(1).unwrap() else {
            panic!("cursor must be outdated");
        };
        assert_eq!(
            frames.iter().map(|frame| frame.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        let ReplayClassification::Within(frames) = bus.classify_replay(3).unwrap() else {
            panic!("cursor must be within retention");
        };
        assert_eq!(
            frames.iter().map(|frame| frame.seq).collect::<Vec<_>>(),
            vec![4, 5]
        );
        assert!(matches!(
            bus.classify_replay(u64::MAX).unwrap(),
            ReplayClassification::Future
        ));
    }

    #[test]
    fn classify_replay_handles_empty_and_poisoned_history() {
        let bus = make_bus_with_capacity(3);
        assert!(
            matches!(bus.classify_replay(0).unwrap(), ReplayClassification::Within(frames) if frames.is_empty())
        );
        assert!(matches!(
            bus.classify_replay(1).unwrap(),
            ReplayClassification::Future
        ));
        let _ = std::panic::catch_unwind(|| {
            let _history = bus.history.lock().unwrap();
            panic!("poison history");
        });
        assert!(matches!(
            bus.classify_replay(0),
            Err(EventBusError::HistoryPoisoned)
        ));
    }

    #[test]
    fn publish_commit_preserves_encoding_cause_and_publishes_no_failed_frame() {
        let bus = make_bus_with_capacity(16);
        let error = bus
            .publish_commit(|_| Err(crate::error::SyncError::Encode("injected commit encoding")))
            .unwrap_err();
        assert!(matches!(
            error,
            CommitPublishError::Encode {
                seq: 1,
                cause: crate::error::SyncError::Encode("injected commit encoding")
            }
        ));
        assert_eq!(bus.history_len(), 0);
        assert!(bus.inner.0.lock().unwrap().is_empty());
        let seq = bus.publish_commit(|seq| Ok(dummy_frame(seq))).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(bus.history_len(), 1);
        assert_eq!(bus.inner.0.lock().unwrap().front().unwrap().seq, 1);
    }

    #[test]
    fn concurrent_publishers_deliver_consecutive_sequences_in_publication_order() {
        use futures_util::FutureExt;
        use std::sync::mpsc;
        use std::time::Duration;

        for first_is_commit in [false, true] {
            for second_is_commit in [false, true] {
                let bus = Arc::new(make_bus_with_capacity(128));
                let mut receiver = bus.subscribe();
                let (entered_tx, entered_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let first_bus = bus.clone();
                let first = std::thread::spawn(move || {
                    let build = |seq| {
                        entered_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        dummy_frame(seq)
                    };
                    if first_is_commit {
                        first_bus.publish_commit(|seq| Ok(build(seq))).unwrap();
                    } else {
                        first_bus.publish(build).unwrap();
                    }
                });
                entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let (done_tx, done_rx) = mpsc::channel();
                let second_bus = bus.clone();
                let second = std::thread::spawn(move || {
                    for _ in 0..64 {
                        if second_is_commit {
                            second_bus
                                .publish_commit(|seq| Ok(dummy_frame(seq)))
                                .unwrap();
                        } else {
                            second_bus.publish(dummy_frame).unwrap();
                        }
                    }
                    done_tx.send(()).unwrap();
                });
                let _ = done_rx.recv_timeout(Duration::from_millis(100));
                release_tx.send(()).unwrap();
                first.join().unwrap();
                second.join().unwrap();
                let delivered = (0..65)
                    .map(|_| {
                        receiver
                            .recv()
                            .now_or_never()
                            .expect("ready frame")
                            .expect("received frame")
                            .seq
                    })
                    .collect::<Vec<_>>();
                assert!(matches!(
                    receiver.recv().now_or_never(),
                    Some(Err(EventChannelError::Closed))
                ));
                assert_eq!(delivered, (1..=65).collect::<Vec<_>>());
                let ReplayClassification::Within(frames) = bus.classify_replay(0).unwrap() else {
                    panic!("zero cursor must be within retention");
                };
                assert_eq!(
                    frames.iter().map(|frame| frame.seq).collect::<Vec<_>>(),
                    delivered
                );
            }
        }
    }

    #[test]
    fn publish_commit_rejects_wrong_sequence_without_consuming_cursor() {
        let bus = make_bus_with_capacity(16);
        assert!(matches!(
            bus.publish_commit(|seq| Ok(dummy_frame(seq + 1))),
            Err(CommitPublishError::Sequence { seq: 1, actual: 2 })
        ));
        assert_eq!(bus.history_len(), 0);
        assert!(bus.inner.0.lock().unwrap().is_empty());
        assert_eq!(bus.publish_commit(|seq| Ok(dummy_frame(seq))).unwrap(), 1);
    }

    #[test]
    fn poisoned_history_returns_error_without_panicking() {
        let bus = make_bus_with_capacity(4);
        bus.publish(dummy_frame).unwrap();
        let _ = std::panic::catch_unwind(|| {
            let _guard = bus.history.lock().unwrap();
            panic!("poison bus history");
        });
        assert_eq!(bus.publish(dummy_frame), Err(EventChannelError::Poisoned));
        assert_eq!(
            bus.publish_durable(dummy_frame(2)),
            Err(EventChannelError::Poisoned)
        );
        assert_eq!(bus.history_len(), 1);
        assert_eq!(bus.resume_after(10), Err(EventChannelError::Poisoned));
        assert_eq!(bus.seq_counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn event_bus_sequence_failure_names_condition() {
        use std::error::Error;
        let bus = make_bus_with_capacity(4);
        let err = bus
            .publish(|seq| dummy_frame(seq + 1))
            .expect_err("sequence mismatch must fail");
        assert!(err.source().is_none());
        assert_eq!(
            err,
            EventChannelError::SequenceMismatch {
                expected: 1,
                actual: 2,
            }
        );
    }

    #[test]
    fn event_channel_poisoned_names_condition() {
        use std::error::Error;
        let bus = std::sync::Arc::new(make_bus_with_capacity(4));
        let poisoned = std::sync::Arc::clone(&bus);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.history.lock().unwrap();
            panic!("poison bus history");
        })
        .join();
        let err = bus
            .resume_after(10)
            .expect_err("poisoned history must fail resume_after");
        assert!(err.source().is_none());
        assert_eq!(err, EventChannelError::Poisoned);
    }

    #[test]
    fn commit_publish_error_source_chains_to_root_causes() {
        use std::error::Error;
        let decode_err = neco_cbor::decode_dag(&[]).unwrap_err();
        let encode_err = CommitPublishError::Encode {
            seq: 1,
            cause: crate::error::SyncError::CborDecode(decode_err.clone()),
        };
        let hop1 = encode_err.source().expect("SyncError source");
        assert!(hop1.downcast_ref::<crate::error::SyncError>().is_some());
        let hop2 = hop1.source().expect("DecodeError source");
        assert_eq!(
            hop2.downcast_ref::<neco_cbor::DecodeError>(),
            Some(&decode_err)
        );

        let channel_err = CommitPublishError::Channel {
            seq: 2,
            cause: EventChannelError::Poisoned,
        };
        let source = channel_err.source().expect("EventChannelError source");
        assert_eq!(
            source.downcast_ref::<EventChannelError>(),
            Some(&EventChannelError::Poisoned)
        );
    }
}
