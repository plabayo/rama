//! Keep forwarded address selection inside the native trust policy.

use super::*;
use crate::{
    headers::forwarded::{XForwardedFor, XForwardedProto},
    layer::forwarded::{GetForwardedHeaderLayer, GetForwardedHeadersLayer},
};
use rama_core::error::BoxErrorExt as _;
use rama_net::{address::ip::ipnet::IpNet, forwarded::ForwardedSelectionPolicy};
use rama_roto::Prefix;

rama_roto::types! {
    fn register_types {
        /// Choose forwarded headers and specify the directly connected proxies to trust.
        type Forwarded = Forwarded;
    }
}

#[derive(Clone, Copy, Default)]
struct Forwarded {
    address: bool,
    proto: bool,
}

pub(super) fn register(lib: &mut Library) -> Result<(), BoxError> {
    register_types(lib)?;

    rama_roto::methods!(lib, Forwarded, {
        /// Read X-Forwarded-For.
        fn x_forwarded_for(mut policy) {
            policy.make_mut().address = true;
            policy
        }

        /// Read X-Forwarded-Proto.
        fn x_forwarded_proto(mut policy) {
            policy.make_mut().proto = true;
            policy
        }

        /// Trust only these proxies. The default header is Forwarded.
        #[rust = "rama::net::forwarded::ForwardedSelectionPolicy::with_trusted_proxies"]
        fn trusted_proxies(headers, prefixes: Vec<Prefix>) {
            let nets = prefixes
                .into_iter()
                .map(|p| {
                    let (ip, n) = p.into_parts();
                    IpNet::new(ip, n)
                })
                .collect::<Result<Vec<_>, _>>();
            Object::new(HttpLayer(Box::new(move |_, inner| {
                let nets = nets.as_ref().map_err(|e| e.to_string())?;
                if nets.is_empty() {
                    return Err(BoxError::from_static_str("trusted_proxies requires at least one network"));
                }
                let policy =
                    ForwardedSelectionPolicy::new().with_trusted_proxies(nets.iter().copied());
                macro_rules! apply {
                    ($layer:expr) => {
                        boxed(
                            $layer
                                .with_forwarded_selection_policy(policy)
                                .into_layer(inner),
                        )
                    };
                }
                Ok(match (headers.address, headers.proto) {
                    (false, false) => apply!(GetForwardedHeaderLayer::forwarded()),
                    (true, false) => apply!(GetForwardedHeaderLayer::x_forwarded_for()),
                    (false, true) => apply!(GetForwardedHeaderLayer::x_forwarded_proto()),
                    (true, true) => apply!(GetForwardedHeadersLayer::<(
                        XForwardedFor,
                        XForwardedProto
                    )>::new()),
                })
            })))
        }
    })
}

pub(super) fn functions(m: &mut Library) -> Result<(), BoxError> {
    rama_roto::functions!(m, {
        /// Select trusted forwarded headers. Finish with trusted_proxies.
        fn forwarded() {
            Object::new(Forwarded::default())
        }
    })
}
