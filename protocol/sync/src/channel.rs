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
        let mut subscribers = self
            .subscribers
            .lock()
            .expect("event channel subscribers poisoned");
        subscribers.retain_mut(|sender: &mut UnboundedSender<T>| {
            sender.unbounded_send(value.clone()).is_ok()
        });
        Ok(())
    }

    fn subscribe(&self) -> Self::Receiver {
        let (sender, receiver) = unbounded();
        self.subscribers
            .lock()
            .expect("event channel subscribers poisoned")
            .push(sender);
        UnboundedEventReceiver { inner: receiver }
    }

    fn subscriber_count(&self) -> usize {
        self.subscribers
            .lock()
            .expect("event channel subscribers poisoned")
            .len()
    }
}
