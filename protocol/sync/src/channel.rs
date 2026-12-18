use std::sync::Mutex;

use crate::event_bus::{EventChannel, EventChannelError, EventReceiver};
use futures_channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
use futures_util::stream::StreamExt;

pub struct UnboundedEventChannel<T> {
    subscribers: Mutex<Vec<UnboundedSender<T>>>,
}

impl<T> UnboundedEventChannel<T> {
    pub fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
        }
    }
}

impl<T> Default for UnboundedEventChannel<T> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct UnboundedEventReceiver<T> {
    inner: UnboundedReceiver<T>,
}

impl<T> EventReceiver<T> for UnboundedEventReceiver<T>
where
    T: Send,
{
    async fn recv(&mut self) -> Result<T, EventChannelError> {
        self.inner.next().await.ok_or(EventChannelError::Closed)
    }
}

impl<T> EventChannel<T> for UnboundedEventChannel<T>
where
    T: Clone + Send + 'static,
{
    type Receiver = UnboundedEventReceiver<T>;

    fn send(&self, value: T) -> Result<(), EventChannelError> {
        let mut subscribers = match self.subscribers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(EventChannelError::Poisoned);
            }
        };
        subscribers.retain_mut(|sender: &mut UnboundedSender<T>| {
            sender.unbounded_send(value.clone()).is_ok()
        });
        Ok(())
    }

    fn subscribe(&self) -> Self::Receiver {
        let (sender, receiver) = unbounded();
        if let Ok(mut subscribers) = self.subscribers.lock() {
            subscribers.push(sender);
        }
        UnboundedEventReceiver { inner: receiver }
    }

    fn subscriber_count(&self) -> usize {
        self.subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_subscribers_returns_error_on_send_and_recovers_on_reads() {
        use futures_util::FutureExt;

        let channel = UnboundedEventChannel::<u64>::new();
        let _rx = channel.subscribe();
        let _ = std::panic::catch_unwind(|| {
            let _guard = channel.subscribers.lock().unwrap();
            panic!("poison subscribers");
        });
        assert_eq!(channel.send(1), Err(EventChannelError::Poisoned));
        assert_eq!(channel.subscriber_count(), 1);
        let mut rx2 = channel.subscribe();
        assert_eq!(channel.subscriber_count(), 1);
        assert_eq!(
            rx2.recv().now_or_never(),
            Some(Err(EventChannelError::Closed))
        );
    }
}
