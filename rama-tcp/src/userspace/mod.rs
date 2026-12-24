//! Userspace TCP over complete IP packets.
//!
//! This experimental stack needs exclusive delivery of its TCP flows.
//! With a [raw socket](rama_net::ip::io::raw), Linux also passes incoming
//! packets to kernel TCP. It can reset a connection before [Listener::accept]
//! returns or just as [Stack::connect] reports success. In shared-link
//! experiments, set [Policy::reset_unknown] to `false` so Rama does not
//! reset unrelated kernel connections. Kernel resets remain possible.
//!
//! Use [crate::server::TcpListener] for a host service. For SYN options
//! on a kernel connection, see [capture]. The `userspace_tcp` example
//! runs both ends on a private memory link without device privileges.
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
//! That layer owns no device, random generator or runtime timer.
//!
//! [Driver::with_ip_reassembly] accepts fragmented traffic from peers.
//! Transmit still uses MSS and path MTU and keeps IPv4 DF set.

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
