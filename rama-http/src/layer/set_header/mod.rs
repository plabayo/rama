//! Middleware for setting headers on requests and responses.
//!
//! See [request] and [response] for more details.

mod edit;
pub use edit::{HeaderEdit, HeaderEditError};

pub mod request;
pub mod response;

#[doc(inline)]
pub use self::{
    request::{SetRequestHeader, SetRequestHeaderLayer},
    response::{SetResponseHeader, SetResponseHeaderLayer},
};
