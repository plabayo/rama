//! Proxy utilities and types.

pub mod backend;

#[cfg(feature = "dial9")]
#[cfg_attr(docsrs, doc(cfg(feature = "dial9")))]
pub mod dial9;

mod forward;
#[doc(inline)]
pub use crate::conn::LingeringClose;

#[doc(inline)]
pub use forward::{
    BridgeCloseReason, FirstByteTimeoutStart, IoForwardError, IoForwardOutcome, IoForwardService,
};
