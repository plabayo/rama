use crate::{
    extensions::ExtensionsRef,
    net::client::{ProxyRoute, ProxySelector},
};

/// Selects the inputs whose route names a SOCKS5 proxy.
///
/// A datagram router serves those with UDP ASSOCIATE, and every other input, proxied or
/// not, with CONNECT-UDP.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Socks5Route;

impl Socks5Route {
    pub const fn new() -> Self {
        Self
    }
}

impl<Input: ExtensionsRef> ProxySelector<Input> for Socks5Route {
    fn is_proxied(&self, input: &Input) -> bool {
        matches!(
            input.extensions().get_ref::<ProxyRoute>(),
            Some(ProxyRoute::Proxy(proxy)) if proxy.protocol.is_socks5()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{address::HostWithPort, client::ConnectRequest};

    fn request(route: Option<ProxyRoute>) -> ConnectRequest {
        let input = ConnectRequest::new(HostWithPort::try_from("origin.example:443").unwrap());
        if let Some(route) = route {
            input.extensions.insert(route);
        }
        input
    }

    #[test]
    fn only_a_socks5_route_is_selected() {
        for (route, expected) in [
            (None, false),
            (Some(ProxyRoute::Direct), false),
            (
                Some(ProxyRoute::Proxy(
                    "socks5://proxy.example:1080".parse().unwrap(),
                )),
                true,
            ),
            (
                Some(ProxyRoute::Proxy(
                    "socks5h://proxy.example:1080".parse().unwrap(),
                )),
                true,
            ),
            (
                Some(ProxyRoute::Proxy(
                    "http://proxy.example:8080".parse().unwrap(),
                )),
                false,
            ),
            (
                Some(ProxyRoute::Proxy(
                    "https://proxy.example:8443".parse().unwrap(),
                )),
                false,
            ),
        ] {
            assert_eq!(
                Socks5Route::new().is_proxied(&request(route.clone())),
                expected,
                "{route:?}"
            );
        }
    }
}
