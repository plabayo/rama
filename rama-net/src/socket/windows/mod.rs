pub(super) mod compartment;
pub mod handoff;
pub(super) mod interface;

mod tproxy;
pub use self::tproxy::{
    ConnectorTargetFromWfpContext, ConnectorTargetFromWfpContextLayer, WfpContextDecoder,
};

#[cfg(test)]
fn fixture_var<T: std::str::FromStr>(name: &str) -> Option<T> {
    match std::env::var(name) {
        Ok(value) => Some(
            value
                .parse()
                .unwrap_or_else(|_| panic!("invalid Windows fixture setting {name}")),
        ),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => panic!("invalid Windows fixture setting {name}"),
    }
}
