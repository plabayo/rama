//! Userspace TCP over complete IP packets.
//!
//! Route TCP flows exclusively to this stack, for example through a
//! dedicated tunnel. The `userspace_tcp` example connects both ends
//! through a private memory link without device privileges.
//!
//! For host services use [crate::server::TcpListener]. See [capture]
//! to inspect SYN options on kernel connections.
//!
//! Create a [Stack] on an owned packet endpoint and spawn [Driver::run].
//! For a small, latency-sensitive exchange, [Driver::run_until] can run the
//! application and its drivers in one task. Use [Driver::run_group] for
//! independently routed queues.
//!
//! Use [Stack::listen] for an exact local address or [Stack::connect] to
//! initiate an outbound flow. [Stack::connector] adapts a literal IP target
//! to Rama's connector service. All three take an optional full [Policy]
//! override, selected before the first packet. A [Stream] carries
//! [Handshake] evidence in its extensions.
//!
//! A forwarding proxy can instead call
//! [rama_net::ip::dispatch::Dispatcher::dispatch_packet] on
//! packets selected for local delivery and feed [proto::Connection].
//! When reparsing owned output from [rama_net::ip::fragment::Reassembler::push],
//! apply [rama_net::ip::IpPacket::mark_reassembled] before dispatch.
//! The connection owns no device, random generator or runtime timer.
//!
//! [Driver::with_ip_reassembly] accepts fragmented traffic from peers.
//! Transmit still uses MSS and path MTU and keeps IPv4 DF set.

pub mod capture;
mod driver;
#[cfg(test)]
pub(crate) mod fixtures;
mod policy;
pub mod profile;
pub mod proto;
mod receive;
mod recovery;
mod stream;
pub mod wire;

#[cfg(test)]
mod tests;

pub use driver::{
    Connector, Counters, Driver, HistoryUsage, Listener, Stack, StackLimits, TimeWait,
};
pub use policy::{
    Controller, Direction, Handshake, Ipv4Evidence, Layout, Negotiated, Observation, Offer,
    PacketPolicy, Policy, Role,
};

pub use stream::Stream;
