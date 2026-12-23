//! Userspace TCP over complete IP packets.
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
//! The driver assumes dedicated local IP delivery. A forwarding proxy can
//! instead call [rama_net::ip::dispatch::Dispatcher::dispatch_packet] on
//! packets selected for local delivery and feed [proto::Connection].
//! That layer owns no device, random generator or runtime timer.
//!
//! [Driver::with_ip_reassembly] accepts fragmented traffic from peers.
//! Transmit still uses MSS and path MTU and keeps IPv4 DF set.
//!
//! See the `userspace_tcp` example for two layouts and a lossy memory link.
//! This implementation is experimental. Linux raw sockets share delivery
//! with kernel TCP. Disable reset_unknown on shared links. Even then the
//! kernel can reset a userspace flow. See [rama_net::ip::io::raw].

pub mod capture;
mod driver;
mod policy;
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
