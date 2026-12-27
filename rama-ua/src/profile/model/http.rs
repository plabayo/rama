//! HTTP/2 settings observed on a request.

use rama_http::proto::h2::ext::ReceivedHeadersPriority;
use rama_http::proto::h2::{PseudoHeaderOrder, frame::EarlyFrameCapture};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
/// The settings for the HTTP/2 profile.
pub struct Http2Settings {
    /// The pseudo headers to be used for the HTTP/2 profile.
    ///
    /// See [`PseudoHeader`] for more details.
    ///
    /// [`PseudoHeader`]: rama_http::proto::h2::PseudoHeader
    pub http_pseudo_headers: Option<PseudoHeaderOrder>,

    /// Frames to be sent at the start of a stream.
    pub early_frames: Option<EarlyFrameCapture>,

    /// Whether this request carried a HEADERS priority prefix.
    pub headers_priority: Option<ReceivedHeadersPriority>,
}

impl Http2Settings {
    pub fn capture(ext: &rama_core::extensions::Extensions) -> Self {
        Self {
            http_pseudo_headers: ext.get_ref::<PseudoHeaderOrder>().cloned(),
            early_frames: ext.get_ref::<EarlyFrameCapture>().cloned(),
            headers_priority: ext.get_ref::<ReceivedHeadersPriority>().copied(),
        }
    }
}
