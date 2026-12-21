//! Protocol-neutral UDP module for Rama.
//!
//! Applications use the reexported Tokio [`UdpSocket`] and the simple bind
//! helpers. Packet-oriented protocols use the runtime-neutral
//! [`DatagramSocket`] and [`DatagramSender`] traits, with [`UdpPacketSocket`]
//! as the Tokio-backed implementation. [`userspace`] runs those traits
//! over complete IP packets. [`DatagramSocketOwned`] and
//! [`DatagramSenderOwned`] adapt borrowed backends to owned buffers.
//! The optional test utilities include a deterministic in-memory backend.
//!
//! Congestion control and retransmission belong to the application or its
//! upper transport protocol.
//!
//! # Rama
//!
//! Crate used by the end-user `rama` crate and `rama` crate authors alike.
//!
//! Learn more about `rama`:
//!
//! - Github: <https://github.com/plabayo/rama>
//! - Book: <https://ramaproxy.org/book/>

#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(test, allow(clippy::float_cmp))]

mod group;
pub use group::{
    DatagramGroup, DatagramGroupAttachment, DatagramGroupSender, DatagramSocketGroup,
    DatagramSocketGroupConfig,
};

mod batch;
mod connected;
mod idle;
pub use batch::{DatagramSender, DatagramSenderExt, DatagramSocket, DatagramSocketExt};
pub use connected::{
    BoxedConnectedDatagrams, ConnectedDatagramSender, ConnectedDatagrams, DatagramTransport,
    PrefixedConnectedDatagrams,
};
pub use idle::{DatagramActivity, DatagramIdleTimeout, IdleDatagramSender, IdleDatagramSocket};

mod owned;
pub use owned::{
    DatagramSenderOwned, DatagramSenderOwnedExt, DatagramSocketOwned, DatagramSocketOwnedExt,
    OwnedSendDatagram,
};

mod meta;
pub use meta::{
    DatagramCapabilities, DatagramError, DatagramFeature, DatagramInterfaceZoneConflict,
    DatagramMetadata, EcnCodepoint, InvalidDatagramMetadata, MAX_UDP_PAYLOAD_IPV4,
    MAX_UDP_PAYLOAD_IPV6, ReceiveTimestamp, SendFailure, copy_datagram_payload,
    is_datagram_too_large,
};

#[cfg(any(test, feature = "test-utils"))]
#[cfg_attr(docsrs, doc(cfg(feature = "test-utils")))]
pub mod test_utils;

pub mod proxy;

mod channel;
pub use channel::{
    DatagramChannelConfig, DatagramChannelSocket, DatagramIngress, DatagramIngressError,
    QueueBudgetReservation, SharedQueueBudget,
};

mod demux;
pub use demux::{
    DatagramDemux, DemuxBytes, DemuxConfig, DemuxDropCounts, DemuxDrops, DemuxedSender,
    DemuxedSocket, InvalidDemuxBytes,
};

mod peek;
pub use peek::{DatagramPeekInput, PrefixedDatagramSocket, RetainedDatagram};

mod packet;
pub use packet::{SendDatagram, SendDatagramOptions};

mod maybe_proxied;

mod packet_socket;
pub use packet_socket::{UdpPacketSender, UdpPacketSocket};

mod icmp;
pub use icmp::IcmpErrorReceiver;

mod service;
pub use service::{UdpSocketConfig, UdpSocketFactory};

mod sys;

mod log {
    #[cfg(any(target_vendor = "apple", windows))]
    pub(crate) use rama_core::telemetry::tracing::debug;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) use rama_core::telemetry::tracing::{debug, info, warn};
}

mod connected_framed;
pub use connected_framed::ConnectedUdpFramed;

mod socket;
pub use socket::{
    UdpSocket, bind_udp_socket_with_connect, bind_udp_with_address, bind_udp_with_socket,
};

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
)]
pub use socket::bind_udp_with_device;

#[doc(inline)]
pub use tokio_util::udp::UdpFramed;

pub mod userspace;
