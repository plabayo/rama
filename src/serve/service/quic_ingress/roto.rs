//! Expose a static QUIC ingress to a Rama Roto host.

use super::{BoxError, QuicIngress, SocketAddress};
use crate::error::BoxErrorExt as _;
use crate::net::{
    rate::Bandwidth,
    stream::layer::{ThrottleConfig, ThrottleMode},
};
use crate::roto::{Declaration, Library, Object};

#[derive(Clone)]
struct Listener {
    upload: Option<ThrottleMode>,
    download: Option<ThrottleMode>,
    public: String,
    private: String,
    backends: Vec<(String, String)>,
    declaration: Declaration,
}

crate::roto::types! {
    fn register_types {
        /// A QUIC relay with a public listener and a trusted private socket.
        type QuicListener = Listener;
    }
}

impl Listener {
    fn resolve(&self) -> Result<(SocketAddress, SocketAddress, QuicIngress), BoxError> {
        let public: SocketAddress = self.public.parse()?;
        let private: SocketAddress = self.private.parse()?;
        if public.port() == 0 || !private.is_concrete_endpoint() || public.overlaps(&private) {
            return Err(BoxError::from_static_str(
                "expected distinct fixed QUIC sockets with concrete private address",
            ));
        }
        let mut endpoints = Vec::with_capacity(self.backends.len());
        for (addr, variable) in &self.backends {
            let addr: SocketAddress = addr.parse()?;
            if addr.overlaps(&public)
                || addr.overlaps(&private)
                || addr.is_ipv4() != private.is_ipv4()
            {
                return Err(BoxError::from_static_str(
                    "expected a separate QUIC backend reachable over the private socket",
                ));
            }
            let key = std::env::var(variable)
                .ok()
                .and_then(|value| crate::utils::hex::decode::<[u8; 32]>(value).ok())
                .ok_or_else(|| {
                    format!("expected 64 hex digits in routing key variable {variable}")
                })?;
            endpoints.push((addr, key));
        }
        Ok((
            public,
            private,
            QuicIngress::new(endpoints)?.with_limits(ThrottleConfig::new(
                self.upload.clone(),
                self.download.clone(),
            )),
        ))
    }
}

/// Register declarations and hand validated routes to the host before binding.
pub fn register(
    lib: &mut Library,
    start: impl Fn(SocketAddress, SocketAddress, QuicIngress) + Send + Sync + 'static,
) -> Result<(), BoxError> {
    crate::net::roto::register_traffic(lib)?;
    register_types(lib)?;
    let listeners = lib.diagnostics();
    crate::roto::module!(
        lib,
        quic,
        "Route QUIC by connection ID to private endpoints.",
        {
            /// Static membership without health checks. At most 8192 new Initial IDs are
            /// pinned for 30 seconds. At capacity, new Initial packets are dropped.
            /// Handshakes in progress may need a retry on replacement.
            /// Bind fixed public and private UDP addresses. Restrict private traffic to trusted backends.
            #[rust = QuicIngress]
            fn listen(public: String, private: String) {
                let declaration =
                    listeners.declaration(format!("QUIC listener {public} requires start"));
                Object::new(Listener {
                    public,
                    private,
                    upload: None,
                    download: None,
                    backends: Vec::new(),
                    declaration,
                })
            }
        }
    )?;
    let errors = lib.diagnostics();
    let read = errors.clone();
    let write = errors.clone();
    crate::roto::methods!(lib, Listener, {
        /// Cap aggregate public ingress bytes. Over-budget or larger-than-burst datagrams are dropped whole.
        fn upload(mut l, budget: Object<Bandwidth>) {
            if budget.quantum.is_some() {
                read.error("QUIC relay packets are atomic and do not support quantum");
            }
            l.make_mut().upload = Some(budget.into_inner().mode);
            l
        }

        /// Cap aggregate public egress bytes after removing private framing. Excess packets are dropped.
        fn download(mut l, budget: Object<Bandwidth>) {
            if budget.quantum.is_some() {
                write.error("QUIC relay packets are atomic and do not support quantum");
            }
            l.make_mut().download = Some(budget.into_inner().mode);
            l
        }

        /// Set the secret before both check and serve. Child processes inherit it.
        /// Add a paired PROXY v2 endpoint. Set the named variable to its unique 64-digit hex CID key.
        #[rust = "rama::quic::proxy::backend::RoutedConnectionIdGenerator::from_key"]
        fn backend(mut l, address: String, key_env: String) {
            l.make_mut().backends.push((address, key_env));
            l
        }

        /// Round robin new connections. Keep addresses and keys stable on replacement.
        #[rust = QuicIngress::prepare]
        fn start(l) {
            l.declaration.complete();
            match l.resolve() {
                Ok((public, private, relay)) => start(public, private, relay),
                Err(err) => errors.error(err.to_string()),
            }
        }
    })
}
