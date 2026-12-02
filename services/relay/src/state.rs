use std::sync::{Arc, Mutex};

use neco_atproto_datum::MstIndexStore;
use neco_atproto_sync::{EventBus, SubscribeReposFrame, UnboundedEventChannel};

pub type BgsEventBus = EventBus<UnboundedEventChannel<SubscribeReposFrame>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub did: String,
    pub url: String,
    pub active: bool,
}

impl HostEntry {
    pub fn status(&self) -> &'static str {
        if self.active {
            "active"
        } else {
            "inactive"
        }
    }
}

pub struct BgsState {
    event_bus: Arc<BgsEventBus>,
    hosts: Vec<HostEntry>,
    datum_index: Option<Arc<Mutex<MstIndexStore>>>,
}

impl BgsState {
    pub fn new(
        event_bus: Arc<BgsEventBus>,
        hosts: Vec<HostEntry>,
        datum_index: Option<Arc<Mutex<MstIndexStore>>>,
    ) -> Self {
        Self {
            event_bus,
            hosts,
            datum_index,
        }
    }

    pub fn event_bus(&self) -> &Arc<BgsEventBus> {
        &self.event_bus
    }

    pub fn hosts(&self) -> &[HostEntry] {
        &self.hosts
    }

    pub fn datum_index(&self) -> Option<&Arc<Mutex<MstIndexStore>>> {
        self.datum_index.as_ref()
    }
}

pub fn build_bgs_event_bus(capacity: usize) -> BgsEventBus {
    EventBus::new(UnboundedEventChannel::new(), capacity)
}

#[cfg(test)]
mod tests {
    use super::HostEntry;

    #[test]
    fn host_entry_reports_active_and_inactive_status() {
        let active = HostEntry {
            did: "did:plc:active123".to_owned(),
            url: "https://active.test".to_owned(),
            active: true,
        };
        let inactive = HostEntry {
            did: "did:plc:inactive123".to_owned(),
            url: "https://inactive.test".to_owned(),
            active: false,
        };

        assert_eq!(active.status(), "active");
        assert_eq!(inactive.status(), "inactive");
    }
}
