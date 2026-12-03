use rama_core::{
    Service,
    error::BoxError,
    io::BridgeIo,
    layer::{MapErr, MapOutput},
    service::BoxService,
};
use rama_http::io::upgrade::Upgraded;

#[derive(Debug, Clone)]
pub(super) struct UpgradeFallback(
    pub(super) BoxService<BridgeIo<Upgraded, Upgraded>, (), BoxError>,
);

impl UpgradeFallback {
    pub(super) fn new(
        service: impl Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>>,
    ) -> Self {
        Self(MapOutput::new(MapErr::into_box_error(service), drop).boxed())
    }
}
