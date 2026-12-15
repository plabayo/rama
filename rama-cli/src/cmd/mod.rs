//! rama cli subcommands

pub mod inspect;
pub mod pac;
pub mod probe;
pub mod resolve;
pub mod send;
pub mod serve;
pub mod ua;

mod uri;

fn parse_connector_target(
    s: &str,
) -> Result<rama::net::client::ConnectorTarget, rama::error::BoxError> {
    rama::net::client::ConnectorTarget::parse_with_zone_lookup(
        s,
        rama::net::socket::interface_index_by_name,
    )
}

mod http_output;
