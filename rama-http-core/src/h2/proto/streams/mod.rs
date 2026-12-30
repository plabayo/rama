mod buffer;
mod counts;
mod flow_control;
mod headers_priority;
mod prioritize;
mod recv;
mod send;
mod state;
mod store;
mod stream;
#[expect(clippy::module_inception)]
mod streams;

pub(crate) use self::counts::LocalStreams;
pub(crate) use self::prioritize::Prioritized;
pub(crate) use self::recv::Open;
pub(crate) use self::send::PollReset;
pub(crate) use self::streams::{
    DynStreams, OpaqueStreamRef, RecvOutcome, ReplayStep, StreamRef, Streams,
};

use self::buffer::Buffer;
use self::counts::Counts;
use self::flow_control::FlowControl;
use self::prioritize::Prioritize;
use self::recv::Recv;
use self::send::Send;
use self::state::State;
use self::store::Store;
use self::stream::Stream;

use crate::h2::proto::*;

use rama_core::bytes::Bytes;
use rama_http::proto::h2::frame::EarlyFrameStreamContext;
use rama_http_types::proto::h2::frame::{StreamId, StreamIdOverflow};
use rama_http_types::proto::{SentHeaderValueWhitespace, h2::PseudoHeaderOrder};
use std::time::Duration;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum BufferStatus {
    Complete,
    CodecFull,
}

#[derive(Debug)]
pub(crate) struct Config {
    /// Initial maximum number of locally initiated streams.
    /// After receiving a Settings frame from the remote peer,
    /// the connection will overwrite this value with the
    /// MAX_CONCURRENT_STREAMS specified in the frame.
    pub initial_max_send_streams: usize,

    /// Max amount of DATA bytes to buffer per stream.
    pub local_max_buffer_size: u32,

    /// The stream ID to start the next local stream with
    pub local_next_stream_id: StreamId,

    /// Initial local SETTINGS_NO_RFC7540_PRIORITIES opt-out.
    pub local_no_rfc7540_priorities: bool,

    /// If the local peer is willing to receive push promises
    pub local_push_enabled: bool,

    /// Reset every received push promise with REFUSED_STREAM.
    pub refuse_push_promises: bool,

    /// Whether sent field values may keep outer SP and HTAB.
    pub sent_header_value_whitespace: SentHeaderValueWhitespace,

    /// If extended connect protocol is enabled.
    pub extended_connect_protocol_enabled: bool,

    /// How long a locally reset stream should ignore frames
    pub local_reset_duration: Duration,

    /// Maximum number of locally reset streams to keep at a time
    pub local_reset_max: usize,

    /// Maximum number of remotely reset "pending accept" streams to keep at a
    /// time. Going over this number results in a connection error.
    pub remote_reset_max: usize,

    /// Initial window size of remote initiated streams
    pub remote_init_window_sz: WindowSize,

    /// Maximum number of remote initiated streams
    pub remote_max_initiated: Option<usize>,

    /// Maximum interim (1xx) responses a client accepts on one stream before
    /// resetting it.
    pub local_max_informational_responses: usize,

    /// Local decoded byte limit for interim responses still queued on a stream.
    pub max_queued_informational_bytes: usize,

    /// Budget of streams refused or reset for what the peer sent. Past it we issue a
    /// GOAWAY. `None` refuses without end.
    pub local_refused_stream_budget: Option<RateBudget>,

    /// Pseudo order of the headers stream
    pub headers_pseudo_order: Option<PseudoHeaderOrder>,

    pub early_frame_ctx: EarlyFrameStreamContext,

    /// Connection-level budget policy for DATA framing overhead.
    pub(crate) data_frame_budget: DataFrameBudget,
}

trait DebugStructExt<'a, 'b> {
    // h2_ prefixes to protect against possible future name collisions
    fn h2_field_if(&mut self, name: &str, val: bool) -> &mut Self;

    fn h2_field_if_then<T: std::fmt::Debug>(
        &mut self,
        name: &str,
        cond: bool,
        val: &T,
    ) -> &mut Self;

    fn h2_field_some<T: std::fmt::Debug>(&mut self, name: &str, val: Option<&T>) -> &mut Self;
}

impl<'a, 'b> DebugStructExt<'a, 'b> for std::fmt::DebugStruct<'a, 'b> {
    fn h2_field_if(&mut self, name: &str, val: bool) -> &mut Self {
        if val { self.field(name, &val) } else { self }
    }

    fn h2_field_if_then<T: std::fmt::Debug>(
        &mut self,
        name: &str,
        cond: bool,
        val: &T,
    ) -> &mut Self {
        if cond { self.field(name, val) } else { self }
    }

    fn h2_field_some<T: std::fmt::Debug>(&mut self, name: &str, val: Option<&T>) -> &mut Self {
        if let Some(val) = val {
            self.field(name, val)
        } else {
            self
        }
    }
}
