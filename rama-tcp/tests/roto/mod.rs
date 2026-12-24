#![cfg(feature = "roto")]

use rama_core::error::BoxError;
use rama_roto::Library;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn shared_policies_register_once_in_either_order() -> Result<(), BoxError> {
    for net_first in [None, Some(true), Some(false)] {
        let mut lib = Library::default();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();

        if net_first == Some(true) {
            rama_net::roto::register_snapshot(&mut lib, Default::default())?;
        }

        rama_tcp::roto::register(&mut lib, move |_, _| {
            seen.fetch_add(1, Ordering::Relaxed);
        })?;

        if net_first == Some(false) {
            rama_net::roto::register_snapshot(&mut lib, Default::default())?;
        }

        let api = lib.reference();
        assert_eq!(
            api.has_function("net", "networks_from_file"),
            net_first.is_some()
        );
        assert_eq!(api.modules().filter(|(name, _)| *name == "net").count(), 1);
        assert!(api.has_function("net", "least_connections"));
        assert!(api.has_function("net", "client_ip_hash"));

        lib.compile(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/roto/policies.roto"
        ))?
        .run()?;
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }
    Ok(())
}
