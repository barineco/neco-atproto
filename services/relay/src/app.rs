use std::net::SocketAddr;
use std::sync::Arc;

use neco_atproto_server_core::http_host::{bind_listener, serve, App};

use crate::state::BgsState;

pub struct BgsApp {
    router: App<Arc<BgsState>>,
}

impl BgsApp {
    pub(crate) fn new(router: App<Arc<BgsState>>) -> Self {
        Self { router }
    }

    pub fn serve(self, addr: SocketAddr, sink: crate::ConnectionFailureSink) -> Result<(), String> {
        let listener = bind_listener(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        serve(listener, self.router, sink).map_err(|e| format!("serve {addr}: {e}"))?;
        Ok(())
    }
}
