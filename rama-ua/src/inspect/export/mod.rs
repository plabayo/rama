use std::collections::VecDeque;

use ahash::{HashMap, HashMapExt as _};

use rama_http::inspect::capture::ExchangeCapture;

use super::*;

/// A pinned selection grouped by observed User-Agent. Only capture handles are
/// sorted and retained; each call constructs one merged profile from stored heads.
pub struct ProfileExport {
    captures: VecDeque<ExchangeCapture>,
    connection_owners: HashMap<u64, u64>,
    skipped_http3_exchanges: u64,
    #[cfg(feature = "tls")]
    skipped_tls_connections: u64,
}

fn user_agent(capture: &ExchangeCapture) -> Option<&str> {
    capture
        .metadata()
        .exchange
        .get_ref::<UserAgentObservation>()?
        .user_agent
        .as_ref()
        .map(UserAgent::header_str)
}

impl ProfileExport {
    pub fn new(
        store: &CaptureStore,
        requests: &BTreeSet<u64>,
        connections: &BTreeSet<u64>,
    ) -> Self {
        let mut selection = store.selected_exchanges(requests, connections);
        let mut captures = Vec::new();
        while let Some(capture) = selection.next_capture() {
            if user_agent(&capture).is_some() {
                captures.push(capture);
            }
        }
        captures.sort_unstable_by(|a, b| {
            user_agent(a)
                .cmp(&user_agent(b))
                .then_with(|| a.id().cmp(&b.id()))
        });
        let mut connection_owners = HashMap::new();
        for capture in &captures {
            let connection = capture.snapshot().connection_id;
            if connection == 0 {
                continue;
            }
            connection_owners
                .entry(connection)
                .and_modify(|id: &mut u64| *id = (*id).min(capture.id()))
                .or_insert(capture.id());
        }
        Self {
            captures: captures.into(),
            connection_owners,
            skipped_http3_exchanges: 0,
            #[cfg(feature = "tls")]
            skipped_tls_connections: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.captures.is_empty()
    }

    /// HTTP/3 exchanges whose QUIC or HTTP/3 evidence was incomplete, such as a connection
    /// served without QUIC observation, and so exported nothing.
    pub fn skipped_http3_exchanges(&self) -> u64 {
        self.skipped_http3_exchanges
    }

    /// Connections whose TLS evidence was incomplete, such as accepted ECH
    /// without its outer hello, and so exported only their request evidence.
    #[cfg(feature = "tls")]
    pub fn skipped_tls_connections(&self) -> u64 {
        self.skipped_tls_connections
    }
}

mod observations;
