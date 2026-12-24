use crate::proxy::backend::BalancePolicy;
use rama_core::error::BoxError;
use rama_roto::{Library, Object};

rama_roto::types! {
    fn register_types {
        /// Select a backend for each assignment. Round robin is the default.
        #[rust = "rama::net::proxy::backend::BalancePolicy"]
        type BalancePolicy = BalancePolicy;
    }
}

/// Register transport-independent selectors without granting filesystem access.
/// Transport bindings can request these independently of the full network module.
pub fn register_balance(lib: &mut Library) -> Result<(), BoxError> {
    if lib.is_registered::<BalancePolicy>() {
        return Ok(());
    }

    register_types(lib)?;
    rama_roto::module!(lib, net, super::NET_DOC, {
        /// Choose the backend with the fewest active assignments. TCP holds one
        /// per connection. The HTTP reverse proxy holds one through the response body.
        #[rust = "rama::net::proxy::backend::LeastConnectionsPicker"]
        fn least_connections() {
            Object::new(BalancePolicy::least_connections())
        }

        /// Keep a client IP on the same backend while the eligible backends
        /// and affinity key stay stable. TCP pools use a random key by default.
        #[rust = "rama::net::proxy::backend::ClientIpHashPicker"]
        fn client_ip_hash() {
            Object::new(BalancePolicy::client_ip_hash())
        }
    })
}
