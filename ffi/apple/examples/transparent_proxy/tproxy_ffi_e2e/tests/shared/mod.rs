use std::net::SocketAddr;

use rama::net::address::SocketAddress;

pub(crate) mod bindings;
pub(crate) mod clients;
pub(crate) mod env;
pub(crate) mod ffi;
pub(crate) mod ingress;
pub(crate) mod servers;
pub(crate) mod types;

pub(super) fn ffi_endpoint_host(address: SocketAddr) -> Box<str> {
    let native = SocketAddress::from(address);
    if native.has_scope() && native.is_scope_dependent() {
        format!("{}%{}", native.ip_addr(), native.scope_id()).into_boxed_str()
    } else {
        native.ip_addr().to_string().into_boxed_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::net::apple::networkextension::ffi::tproxy::TransparentFlowEndpoint;

    #[test]
    fn harness_host_text_decodes_with_its_applicable_zone() {
        for address in [
            "[fe80::1%4]:5353",
            "[ff05::123%7]:5353",
            "[::1]:5353",
            "127.0.0.1:5353",
        ] {
            let address = address.parse::<SocketAddr>().unwrap();
            let host = ffi_endpoint_host(address);
            let ffi = TransparentFlowEndpoint {
                host_utf8: host.as_ptr().cast(),
                host_utf8_len: host.len(),
                port: address.port(),
            };
            // SAFETY: the host string remains alive for this call.
            let (endpoint, zone) = unsafe { ffi.as_optional_endpoint() }.unwrap();
            let decoded = SocketAddress::new(endpoint.host.try_as_ip().unwrap(), endpoint.port)
                .with_ipv6_scope_id(zone.map_or(0, |zone| zone.get()));
            assert!(decoded.eq_exact(&address.into()));
        }
    }
}
