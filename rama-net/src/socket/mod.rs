pub use socket2 as core;

mod shared_port;

#[cfg(any(unix, windows))]
pub mod handoff;
#[doc(inline)]
pub use shared_port::bind_shared_port;

mod as_socket_ref;
#[doc(inline)]
pub use as_socket_ref::AsSocketRef;

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
mod device_name;

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
)]
#[doc(inline)]
pub use device_name::DeviceName;

pub mod interfaces;
#[doc(inline)]
pub use interfaces::{
    HardwareAddress, Interface, InterfaceAddress, InterfaceFlags, interface_index_by_name,
    interfaces, local_addresses, route_source_address,
};

pub mod opts;
#[doc(inline)]
pub use opts::SocketOptions;

mod svc;
#[doc(inline)]
pub use svc::SocketService;

pub mod tcp;
#[doc(inline)]
pub use tcp::TcpInfo;

#[cfg(target_os = "linux")]
#[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
pub mod linux;

#[cfg(unix)]
#[cfg_attr(docsrs, doc(cfg(unix)))]
pub mod unix;

#[cfg(target_os = "windows")]
#[cfg_attr(docsrs, doc(cfg(target_os = "windows")))]
pub mod windows;

#[cfg(any(windows, test))]
mod compartment;
