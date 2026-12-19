use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
    vec::Vec,
};
use core::{
    fmt::{self, Write},
    mem,
    ops::{Range, RangeInclusive},
};

use rama_core::bytes::{Buf, BufMut, Bytes};
use rama_utils::collections::smallvec::SmallVec;

use crate::{
    Dir, MAX_CID_SIZE, RESET_TOKEN_SIZE, ResetToken, StreamId, TransportError, TransportErrorCode,
    VarInt,
    coding::{self, BufExt, BufMutExt, UnexpectedEnd, bounded_len},
    range_set::ArrayRangeSet,
    shared::{ConnectionId, EcnCodepoint},
};

#[cfg(feature = "fuzz-utils")]
use arbitrary::Arbitrary;

/// A QUIC frame type
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct FrameType(u64);

impl FrameType {
    /// Construct a frame type from a QUIC wire value, including unregistered codes.
    ///
    /// # Errors
    /// Returns [`crate::VarIntBoundsExceeded`] if `value` exceeds 62 bits.
    pub const fn from_u64(value: u64) -> Result<Self, crate::VarIntBoundsExceeded> {
        match VarInt::from_u64(value) {
            Ok(_) => Ok(Self(value)),
            Err(err) => Err(err),
        }
    }

    /// The type's value on the wire, numbered by RFC 9000 §19.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    fn stream(self) -> Option<StreamInfo> {
        if STREAM_TYS.contains(&self.0) {
            Some(StreamInfo(self.0 as u8))
        } else {
            None
        }
    }
    fn datagram(self) -> Option<DatagramInfo> {
        if DATAGRAM_TYS.contains(&self.0) {
            Some(DatagramInfo(self.0 as u8))
        } else {
            None
        }
    }
}

impl TryFrom<u64> for FrameType {
    type Error = crate::VarIntBoundsExceeded;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::from_u64(value)
    }
}

impl coding::Codec for FrameType {
    fn decode<B: Buf>(buf: &mut B) -> coding::Result<Self> {
        Ok(Self(buf.get_var()?))
    }
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.0);
    }
}

pub trait FrameStruct {
    /// Smallest number of bytes this type of frame is guaranteed to fit within.
    const SIZE_BOUND: usize;
}

macro_rules! frame_types {
    {$($name:ident = $val:expr,)*} => {
        impl FrameType {
            $(pub const $name: FrameType = FrameType($val);)*

            /// The registered name of this frame type, if any (RFC 9000 §19).
            #[must_use]
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($val => Some(stringify!($name)),)*
                    x if STREAM_TYS.contains(&x) => Some("STREAM"),
                    x if DATAGRAM_TYS.contains(&x) => Some("DATAGRAM"),
                    _ => None,
                }
            }
        }

        impl fmt::Debug for FrameType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    $($val => f.write_str(stringify!($name)),)*
                    _ => write!(f, "Type({:02x})", self.0)
                }
            }
        }

        impl fmt::Display for FrameType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    $($val => f.write_str(stringify!($name)),)*
                    x if STREAM_TYS.contains(&x) => f.write_str("STREAM"),
                    x if DATAGRAM_TYS.contains(&x) => f.write_str("DATAGRAM"),
                    _ => write!(f, "<unknown {:02x}>", self.0),
                }
            }
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct StreamInfo(u8);

impl StreamInfo {
    fn fin(self) -> bool {
        self.0 & 0x01 != 0
    }
    fn len(self) -> bool {
        self.0 & 0x02 != 0
    }
    fn off(self) -> bool {
        self.0 & 0x04 != 0
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct DatagramInfo(u8);

impl DatagramInfo {
    fn len(self) -> bool {
        self.0 & 0x01 != 0
    }
}

frame_types! {
    PADDING = 0x00,
    PING = 0x01,
    ACK = 0x02,
    ACK_ECN = 0x03,
    RESET_STREAM = 0x04,
    STOP_SENDING = 0x05,
    CRYPTO = 0x06,
    NEW_TOKEN = 0x07,
    // STREAM
    MAX_DATA = 0x10,
    MAX_STREAM_DATA = 0x11,
    MAX_STREAMS_BIDI = 0x12,
    MAX_STREAMS_UNI = 0x13,
    DATA_BLOCKED = 0x14,
    STREAM_DATA_BLOCKED = 0x15,
    STREAMS_BLOCKED_BIDI = 0x16,
    STREAMS_BLOCKED_UNI = 0x17,
    NEW_CONNECTION_ID = 0x18,
    RETIRE_CONNECTION_ID = 0x19,
    PATH_CHALLENGE = 0x1a,
    PATH_RESPONSE = 0x1b,
    CONNECTION_CLOSE = 0x1c,
    APPLICATION_CLOSE = 0x1d,
    HANDSHAKE_DONE = 0x1e,
    // ACK Frequency
    ACK_FREQUENCY = 0xaf,
    IMMEDIATE_ACK = 0x1f,
    // DATAGRAM
}

const STREAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x08, 0x0f);
const DATAGRAM_TYS: RangeInclusive<u64> = RangeInclusive::new(0x30, 0x31);

#[derive(Debug)]
pub enum Frame {
    /// A run of `len` consecutive PADDING frames.
    Padding {
        len: usize,
    },
    Ping,
    Ack(Ack),
    ResetStream(ResetStream),
    StopSending(StopSending),
    Crypto(Crypto),
    NewToken(NewToken),
    Stream(Stream),
    MaxData(VarInt),
    MaxStreamData {
        id: StreamId,
        offset: u64,
    },
    MaxStreams {
        dir: Dir,
        count: u64,
    },
    DataBlocked {
        offset: u64,
    },
    StreamDataBlocked {
        id: StreamId,
        offset: u64,
    },
    StreamsBlocked {
        dir: Dir,
        limit: u64,
    },
    NewConnectionId(NewConnectionId),
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge(u64),
    PathResponse(u64),
    Close(Close),
    Datagram(ArrivedDatagram),
    AckFrequency(AckFrequency),
    ImmediateAck,
    HandshakeDone,
}

impl Frame {
    /// Whether this frame can appear in a 0-RTT packet.
    ///
    /// RFC 9000 section 12.4, Table 3 with erratum 7365 permits both CONNECTION_CLOSE
    /// forms but not RETIRE_CONNECTION_ID in 0-RTT. DATAGRAM is permitted by RFC 9221
    /// section 5. ACK-frequency frames require 1-RTT because their negotiation is not
    /// retained across connections.
    /// Role, stream limits and negotiated extension support are checked separately.
    #[must_use]
    pub fn is_allowed_in_0rtt(&self) -> bool {
        match self {
            Self::Padding { .. }
            | Self::Ping
            | Self::ResetStream(_)
            | Self::StopSending(_)
            | Self::Stream(_)
            | Self::MaxData(_)
            | Self::MaxStreamData { .. }
            | Self::MaxStreams { .. }
            | Self::DataBlocked { .. }
            | Self::StreamDataBlocked { .. }
            | Self::StreamsBlocked { .. }
            | Self::NewConnectionId(_)
            | Self::PathChallenge(_)
            | Self::Close(_)
            | Self::Datagram(_) => true,
            Self::Ack(_)
            | Self::Crypto(_)
            | Self::NewToken(_)
            | Self::RetireConnectionId { .. }
            | Self::PathResponse(_)
            | Self::HandshakeDone
            | Self::AckFrequency(_)
            | Self::ImmediateAck => false,
        }
    }

    /// Representative frame type. Optional wire flags may be lost during decoding.
    /// Use [`Iter::last_type`] for the exact type in a transport error.
    pub fn ty(&self) -> FrameType {
        match *self {
            Self::Padding { .. } => FrameType::PADDING,
            Self::ResetStream(_) => FrameType::RESET_STREAM,
            Self::Close(self::Close::Connection(_)) => FrameType::CONNECTION_CLOSE,
            Self::Close(self::Close::Application(_)) => FrameType::APPLICATION_CLOSE,
            Self::MaxData(_) => FrameType::MAX_DATA,
            Self::MaxStreamData { .. } => FrameType::MAX_STREAM_DATA,
            Self::MaxStreams { dir: Dir::Bi, .. } => FrameType::MAX_STREAMS_BIDI,
            Self::MaxStreams { dir: Dir::Uni, .. } => FrameType::MAX_STREAMS_UNI,
            Self::Ping => FrameType::PING,
            Self::DataBlocked { .. } => FrameType::DATA_BLOCKED,
            Self::StreamDataBlocked { .. } => FrameType::STREAM_DATA_BLOCKED,
            Self::StreamsBlocked { dir: Dir::Bi, .. } => FrameType::STREAMS_BLOCKED_BIDI,
            Self::StreamsBlocked { dir: Dir::Uni, .. } => FrameType::STREAMS_BLOCKED_UNI,
            Self::StopSending { .. } => FrameType::STOP_SENDING,
            Self::RetireConnectionId { .. } => FrameType::RETIRE_CONNECTION_ID,
            Self::Ack(_) => FrameType::ACK,
            Self::Stream(ref x) => {
                let mut ty = *STREAM_TYS.start();
                if x.fin {
                    ty |= 0x01;
                }
                if x.offset != 0 {
                    ty |= 0x04;
                }
                FrameType(ty)
            }
            Self::PathChallenge(_) => FrameType::PATH_CHALLENGE,
            Self::PathResponse(_) => FrameType::PATH_RESPONSE,
            Self::NewConnectionId { .. } => FrameType::NEW_CONNECTION_ID,
            Self::Crypto(_) => FrameType::CRYPTO,
            Self::NewToken(_) => FrameType::NEW_TOKEN,
            Self::Datagram(_) => FrameType(*DATAGRAM_TYS.start()),
            Self::AckFrequency(_) => FrameType::ACK_FREQUENCY,
            Self::ImmediateAck => FrameType::IMMEDIATE_ACK,
            Self::HandshakeDone => FrameType::HANDSHAKE_DONE,
        }
    }

    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(*self, Self::Ack(_) | Self::Padding { .. } | Self::Close(_))
    }
}

#[derive(Clone, Debug)]
pub enum Close {
    Connection(ConnectionClose),
    Application(ApplicationClose),
}

impl Close {
    pub fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        match *self {
            Self::Connection(ref x) => x.encode(out, max_len),
            Self::Application(ref x) => x.encode(out, max_len),
        }
    }

    pub fn is_transport_layer(&self) -> bool {
        matches!(*self, Self::Connection(_))
    }
}

impl From<TransportError> for Close {
    fn from(x: TransportError) -> Self {
        Self::Connection(x.into())
    }
}
impl From<ConnectionClose> for Close {
    fn from(x: ConnectionClose) -> Self {
        Self::Connection(x)
    }
}
impl From<ApplicationClose> for Close {
    fn from(x: ApplicationClose) -> Self {
        Self::Application(x)
    }
}

/// Reason given by the transport for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionClose {
    /// Class of error as encoded in the specification
    pub error_code: TransportErrorCode,
    /// Type of frame that caused the close
    pub frame_type: Option<FrameType>,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl ConnectionClose {
    /// What kind of error ended the connection, as RFC 9000 §20 numbers them.
    #[must_use]
    pub fn error_code(&self) -> TransportErrorCode {
        self.error_code
    }

    /// The frame that caused it, when one did.
    #[must_use]
    pub fn frame_type(&self) -> Option<FrameType> {
        self.frame_type
    }

    /// The reason as it came off the wire, empty when none was given.
    #[must_use]
    pub fn reason(&self) -> &[u8] {
        &self.reason
    }
}

impl fmt::Display for ConnectionClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error_code.fmt(f)?;
        if !self.reason.as_ref().is_empty() {
            f.write_str(": ")?;
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
        }
        Ok(())
    }
}

impl From<TransportError> for ConnectionClose {
    fn from(x: TransportError) -> Self {
        Self {
            error_code: x.code,
            frame_type: x.frame,
            // A borrowed reason lives for the program, so the frame points at it; an owned
            // one moves in.
            reason: match x.reason {
                Cow::Borrowed(reason) => Bytes::from_static(reason.as_bytes()),
                Cow::Owned(reason) => Bytes::from(reason),
            },
        }
    }
}

impl FrameStruct for ConnectionClose {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

impl ConnectionClose {
    pub fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::CONNECTION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        let ty = self.frame_type.map_or(0, |x| x.0);
        out.write_var(ty); // <= 8 bytes
        #[expect(
            clippy::unwrap_used,
            reason = "frame types and reason lengths are below 2^62"
        )]
        let max_len = max_len
            .saturating_sub(1)
            .saturating_sub(VarInt::from_u64(self.error_code.into()).unwrap().size())
            .saturating_sub(VarInt::from_u64(ty).unwrap().size())
            .saturating_sub(VarInt::from_u64(self.reason.len() as u64).unwrap().size());
        let actual_len = self.reason.len().min(max_len);
        out.write_var(actual_len as u64); // <= 8 bytes
        out.put_slice(&self.reason[0..actual_len]); // whatever's left
    }
}

/// Reason given by an application for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClose {
    /// Application-specific reason code
    pub error_code: VarInt,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl ApplicationClose {
    /// The code the application gave, which means whatever the two applications agreed.
    #[must_use]
    pub fn error_code(&self) -> VarInt {
        self.error_code
    }

    /// The reason it gave, as it came off the wire. It is application bytes, not necessarily
    /// text, and is empty when none was given.
    #[must_use]
    pub fn reason(&self) -> &[u8] {
        &self.reason
    }
}

impl fmt::Display for ApplicationClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.reason.as_ref().is_empty() {
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
            f.write_str(" (code ")?;
            self.error_code.fmt(f)?;
            f.write_str(")")?;
        } else {
            self.error_code.fmt(f)?;
        }
        Ok(())
    }
}

impl FrameStruct for ApplicationClose {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl ApplicationClose {
    pub fn encode<W: BufMut>(&self, out: &mut W, max_len: usize) {
        out.write(FrameType::APPLICATION_CLOSE); // 1 byte
        out.write(self.error_code); // <= 8 bytes
        #[expect(clippy::unwrap_used, reason = "reason lengths are below 2^62")]
        let max_len = max_len
            .saturating_sub(1)
            .saturating_sub(self.error_code.size())
            .saturating_sub(VarInt::from_u64(self.reason.len() as u64).unwrap().size());
        let actual_len = self.reason.len().min(max_len);
        out.write_var(actual_len as u64); // <= 8 bytes
        out.put_slice(&self.reason[0..actual_len]); // whatever's left
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct Ack {
    pub largest: u64,
    pub delay: u64,
    /// The raw range bytes (first-range size, then gap/size pairs); private so every `Ack` is
    /// either decoded (and validated) or built from a range set via [`Ack::from_ranges`], never
    /// hand-assembled with bytes that could desync from `largest` and panic on iteration.
    additional: Bytes,
    pub ecn: Option<EcnCounts>,
}

impl fmt::Debug for Ack {
    #[expect(clippy::unwrap_used, reason = "`write!` into a `String` cannot fail")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ranges = "[".to_owned();
        let mut first = true;
        for range in self.iter() {
            if !first {
                ranges.push(',');
            }
            write!(ranges, "{range:?}").unwrap();
            first = false;
        }
        ranges.push(']');

        f.debug_struct("Ack")
            .field("largest", &self.largest)
            .field("delay", &self.delay)
            .field("ecn", &self.ecn)
            .field("ranges", &ranges)
            .finish()
    }
}

impl<'a> IntoIterator for &'a Ack {
    type Item = RangeInclusive<u64>;
    type IntoIter = AckIter<'a>;

    fn into_iter(self) -> AckIter<'a> {
        AckIter::new(self.largest, &self.additional[..])
    }
}

impl Ack {
    /// Build an ACK from a range set, laid out as it will be iterated and encoded, or `None` when
    /// the set is empty (there is nothing to acknowledge). This is the only way to construct an
    /// `Ack` outside decoding, so a hand-built one can never carry inconsistent range bytes.
    pub fn from_ranges(delay: u64, ranges: &ArrayRangeSet, ecn: Option<EcnCounts>) -> Option<Self> {
        let largest = ranges.max()?;
        let mut additional = Vec::new();
        Self::write_ranges(ranges, &mut additional);
        Some(Self {
            largest,
            delay,
            additional: additional.into(),
            ecn,
        })
    }

    /// The range bytes an ACK carries for `ranges`: the first range's size, then gap/size pairs.
    fn write_ranges<W: BufMut>(ranges: &ArrayRangeSet, buf: &mut W) {
        let mut rest = ranges.iter().rev();
        let Some(first) = rest.next() else {
            return;
        };
        buf.write_var(first.end - first.start - 1);
        let mut prev = first.start;
        for block in rest {
            buf.write_var(prev - block.end - 1);
            buf.write_var(block.end - block.start - 1);
            prev = block.start;
        }
    }

    pub fn encode<W: BufMut>(
        delay: u64,
        ranges: &ArrayRangeSet,
        ecn: Option<&EcnCounts>,
        buf: &mut W,
    ) {
        // A caller only encodes a non-empty ACK (`PendingAcks` gates on `can_send`); an empty
        // range set writes no frame rather than panicking.
        let Some(largest) = ranges.max() else {
            return;
        };
        buf.write(if ecn.is_some() {
            FrameType::ACK_ECN
        } else {
            FrameType::ACK
        });
        buf.write_var(largest);
        buf.write_var(delay);
        buf.write_var(ranges.len() as u64 - 1);
        Self::write_ranges(ranges, buf);
        if let Some(x) = ecn {
            x.encode(buf)
        }
    }

    pub fn iter(&self) -> AckIter<'_> {
        self.into_iter()
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

impl core::ops::AddAssign<EcnCodepoint> for EcnCounts {
    fn add_assign(&mut self, rhs: EcnCodepoint) {
        match rhs {
            EcnCodepoint::Ect0 => {
                self.ect0 += 1;
            }
            EcnCodepoint::Ect1 => {
                self.ect1 += 1;
            }
            EcnCodepoint::Ce => {
                self.ce += 1;
            }
        }
    }
}

impl EcnCounts {
    pub const ZERO: Self = Self {
        ect0: 0,
        ect1: 0,
        ce: 0,
    };

    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write_var(self.ect0);
        out.write_var(self.ect1);
        out.write_var(self.ce);
    }
}

#[derive(Debug, Clone)]
pub struct Stream {
    pub id: StreamId,
    pub offset: u64,
    pub fin: bool,
    pub data: Bytes,
}

impl FrameStruct for Stream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

/// Metadata from a stream frame
#[derive(Debug, Clone)]
pub struct StreamMeta {
    pub id: StreamId,
    pub offsets: Range<u64>,
    pub fin: bool,
}

// This manual implementation exists because `Default` is not implemented for `StreamId`
impl Default for StreamMeta {
    fn default() -> Self {
        Self {
            id: StreamId(0),
            offsets: 0..0,
            fin: false,
        }
    }
}

impl StreamMeta {
    pub fn encode<W: BufMut>(&self, length: bool, out: &mut W) {
        let mut ty = *STREAM_TYS.start();
        if self.offsets.start != 0 {
            ty |= 0x04;
        }
        if length {
            ty |= 0x02;
        }
        if self.fin {
            ty |= 0x01;
        }
        out.write_var(ty); // 1 byte
        out.write(self.id); // <=8 bytes
        if self.offsets.start != 0 {
            out.write_var(self.offsets.start); // <=8 bytes
        }
        if length {
            out.write_var(self.offsets.end - self.offsets.start); // <=8 bytes
        }
    }
}

/// A vector of [`StreamMeta`] with optimization for the single element case
/// STREAM frame metadata of one packet; one frame per packet is the common case
pub type StreamMetaVec = SmallVec<[StreamMeta; 1]>;

#[derive(Debug, Clone)]
pub struct Crypto {
    pub offset: u64,
    pub data: Bytes,
}

impl Crypto {
    pub const SIZE_BOUND: usize = 17;

    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::CRYPTO);
        out.write_var(self.offset);
        out.write_var(self.data.len() as u64);
        out.put_slice(&self.data);
    }
}

#[derive(Debug, Clone)]
pub struct NewToken {
    pub token: Bytes,
}

impl NewToken {
    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::NEW_TOKEN);
        out.write_var(self.token.len() as u64);
        out.put_slice(&self.token);
    }

    #[expect(clippy::unwrap_used, reason = "token lengths are below 2^62")]
    pub fn size(&self) -> usize {
        1 + VarInt::from_u64(self.token.len() as u64).unwrap().size() + self.token.len()
    }
}

pub struct Iter {
    bytes: Bytes,
    last_ty: Option<FrameType>,
}

impl Iter {
    pub fn new(payload: Bytes) -> Result<Self, TransportError> {
        if payload.is_empty() {
            // "An endpoint MUST treat receipt of a packet containing no frames as a
            // connection error of type PROTOCOL_VIOLATION."
            // https://www.rfc-editor.org/rfc/rfc9000.html#name-frames-and-frame-types
            return Err(TransportError::PROTOCOL_VIOLATION(
                "packet payload is empty",
            ));
        }

        Ok(Self {
            bytes: payload,
            last_ty: None,
        })
    }

    /// The most recently decoded type, including all flags as received.
    #[must_use]
    pub fn last_type(&self) -> Option<FrameType> {
        self.last_ty
    }

    fn take_len(&mut self) -> Result<Bytes, UnexpectedEnd> {
        let len = bounded_len(self.bytes.get_var()?, self.bytes.remaining())?;
        Ok(self.bytes.split_to(len))
    }

    fn try_next(&mut self) -> Result<Frame, IterErr> {
        // Measured rather than recomputed, so a legal wider length varint counts for the
        // width it was actually written in.
        let before = self.bytes.remaining();
        let ty = self.bytes.get::<FrameType>()?;
        self.last_ty = Some(ty);
        Ok(match ty {
            FrameType::PADDING => {
                // Padding fills whole datagrams, so the run is taken as one frame.
                let run = zero_run(&self.bytes);
                self.bytes.advance(run);
                Frame::Padding { len: run + 1 }
            }
            FrameType::RESET_STREAM => Frame::ResetStream(ResetStream {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
                final_offset: self.bytes.get()?,
            }),
            FrameType::CONNECTION_CLOSE => Frame::Close(Close::Connection(ConnectionClose {
                error_code: self.bytes.get()?,
                frame_type: {
                    let x = self.bytes.get_var()?;
                    if x == 0 { None } else { Some(FrameType(x)) }
                },
                reason: self.take_len()?,
            })),
            FrameType::APPLICATION_CLOSE => Frame::Close(Close::Application(ApplicationClose {
                error_code: self.bytes.get()?,
                reason: self.take_len()?,
            })),
            FrameType::MAX_DATA => Frame::MaxData(self.bytes.get()?),
            FrameType::MAX_STREAM_DATA => Frame::MaxStreamData {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_BIDI => Frame::MaxStreams {
                dir: Dir::Bi,
                count: self.bytes.get_var()?,
            },
            FrameType::MAX_STREAMS_UNI => Frame::MaxStreams {
                dir: Dir::Uni,
                count: self.bytes.get_var()?,
            },
            FrameType::PING => Frame::Ping,
            FrameType::DATA_BLOCKED => Frame::DataBlocked {
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_BIDI => Frame::StreamsBlocked {
                dir: Dir::Bi,
                limit: self.bytes.get_var()?,
            },
            FrameType::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
                dir: Dir::Uni,
                limit: self.bytes.get_var()?,
            },
            FrameType::STOP_SENDING => Frame::StopSending(StopSending {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
            }),
            FrameType::RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
                sequence: self.bytes.get_var()?,
            },
            FrameType::ACK | FrameType::ACK_ECN => {
                let largest = self.bytes.get_var()?;
                let delay = self.bytes.get_var()?;
                let extra_blocks = self.bytes.get_var()?;
                let n = scan_ack_blocks(&self.bytes, largest, extra_blocks)?;
                Frame::Ack(Ack {
                    delay,
                    largest,
                    additional: self.bytes.split_to(n),
                    ecn: if ty != FrameType::ACK_ECN {
                        None
                    } else {
                        Some(EcnCounts {
                            ect0: self.bytes.get_var()?,
                            ect1: self.bytes.get_var()?,
                            ce: self.bytes.get_var()?,
                        })
                    },
                })
            }
            FrameType::PATH_CHALLENGE => Frame::PathChallenge(self.bytes.get()?),
            FrameType::PATH_RESPONSE => Frame::PathResponse(self.bytes.get()?),
            FrameType::NEW_CONNECTION_ID => {
                let sequence = self.bytes.get_var()?;
                let retire_prior_to = self.bytes.get_var()?;
                if retire_prior_to > sequence {
                    return Err(IterErr::Malformed);
                }
                let length = self.bytes.get::<u8>()? as usize;
                if length > MAX_CID_SIZE || length == 0 {
                    return Err(IterErr::Malformed);
                }
                if length > self.bytes.remaining() {
                    return Err(IterErr::UnexpectedEnd);
                }
                let mut stage = [0; MAX_CID_SIZE];
                self.bytes.copy_to_slice(&mut stage[0..length]);
                let id = ConnectionId::new(&stage[..length]);
                if self.bytes.remaining() < 16 {
                    return Err(IterErr::UnexpectedEnd);
                }
                let mut reset_token = [0; RESET_TOKEN_SIZE];
                self.bytes.copy_to_slice(&mut reset_token);
                Frame::NewConnectionId(NewConnectionId {
                    sequence,
                    retire_prior_to,
                    id,
                    reset_token: reset_token.into(),
                })
            }
            FrameType::CRYPTO => Frame::Crypto(Crypto {
                offset: self.bytes.get_var()?,
                data: self.take_len()?,
            }),
            FrameType::NEW_TOKEN => Frame::NewToken(NewToken {
                token: self.take_len()?,
            }),
            FrameType::HANDSHAKE_DONE => Frame::HandshakeDone,
            FrameType::ACK_FREQUENCY => Frame::AckFrequency(AckFrequency {
                sequence: self.bytes.get()?,
                ack_eliciting_threshold: self.bytes.get()?,
                request_max_ack_delay: self.bytes.get()?,
                reordering_threshold: self.bytes.get()?,
            }),
            FrameType::IMMEDIATE_ACK => Frame::ImmediateAck,
            _ => {
                if let Some(s) = ty.stream() {
                    Frame::Stream(Stream {
                        id: self.bytes.get()?,
                        offset: if s.off() { self.bytes.get_var()? } else { 0 },
                        fin: s.fin(),
                        data: if s.len() {
                            self.take_len()?
                        } else {
                            self.take_remaining()
                        },
                    })
                } else if let Some(d) = ty.datagram() {
                    let data = if d.len() {
                        self.take_len()?
                    } else {
                        self.take_remaining()
                    };
                    Frame::Datagram(ArrivedDatagram {
                        datagram: Datagram { data },
                        encoded: before - self.bytes.remaining(),
                    })
                } else {
                    return Err(IterErr::InvalidFrameId);
                }
            }
        })
    }

    fn take_remaining(&mut self) -> Bytes {
        mem::take(&mut self.bytes)
    }
}

/// Length of the run of zero bytes `bytes` starts with.
fn zero_run(bytes: &[u8]) -> usize {
    const BLOCK: usize = 16;
    let whole = bytes
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .take_while(|block| block.iter().all(|&b| b == 0))
        .count()
        * BLOCK;
    whole + bytes[whole..].iter().take_while(|&&b| b == 0).count()
}

impl Iterator for Iter {
    type Item = Result<Frame, InvalidFrame>;
    fn next(&mut self) -> Option<Self::Item> {
        if !self.bytes.has_remaining() {
            return None;
        }
        self.last_ty = None;
        match self.try_next() {
            Ok(x) => Some(Ok(x)),
            Err(e) => {
                // Corrupt frame, skip it and everything that follows
                self.bytes.clear();
                Some(Err(InvalidFrame {
                    ty: self.last_ty,
                    reason: e.reason(),
                }))
            }
        }
    }
}

#[derive(Debug)]
pub struct InvalidFrame {
    pub ty: Option<FrameType>,
    pub reason: &'static str,
}

impl From<InvalidFrame> for TransportError {
    fn from(err: InvalidFrame) -> Self {
        let mut te = Self::FRAME_ENCODING_ERROR(err.reason);
        te.frame = err.ty;
        te
    }
}

/// Validate exactly `n` ACK ranges in `buf` and return the number of bytes they cover
fn scan_ack_blocks(mut buf: &[u8], largest: u64, n: u64) -> Result<usize, IterErr> {
    let total_len = buf.remaining();
    let first_block = buf.get_var()?;
    let mut smallest = largest.checked_sub(first_block).ok_or(IterErr::Malformed)?;
    let n = bounded_len(n, buf.remaining() / 2).map_err(|_error| IterErr::Malformed)?;
    for _ in 0..n {
        let gap = buf.get_var()?;
        smallest = smallest.checked_sub(gap + 2).ok_or(IterErr::Malformed)?;
        let block = buf.get_var()?;
        smallest = smallest.checked_sub(block).ok_or(IterErr::Malformed)?;
    }
    Ok(total_len - buf.remaining())
}

enum IterErr {
    UnexpectedEnd,
    InvalidFrameId,
    Malformed,
}

impl IterErr {
    fn reason(&self) -> &'static str {
        match *self {
            Self::UnexpectedEnd => "unexpected end",
            Self::InvalidFrameId => "invalid frame ID",
            Self::Malformed => "malformed",
        }
    }
}

impl From<UnexpectedEnd> for IterErr {
    fn from(_: UnexpectedEnd) -> Self {
        Self::UnexpectedEnd
    }
}

#[derive(Debug, Clone)]
pub struct AckIter<'a> {
    largest: u64,
    data: &'a [u8],
}

impl<'a> AckIter<'a> {
    fn new(largest: u64, data: &'a [u8]) -> Self {
        Self { largest, data }
    }
}

impl Iterator for AckIter<'_> {
    type Item = RangeInclusive<u64>;
    fn next(&mut self) -> Option<RangeInclusive<u64>> {
        if !self.data.has_remaining() {
            return None;
        }
        #[expect(
            clippy::unwrap_used,
            reason = "`AckIter` is built from a frame whose ranges `Iter::try_next` already decoded once via `scan_ack_blocks`"
        )]
        let block = self.data.get_var().unwrap();
        let largest = self.largest;
        if let Ok(gap) = self.data.get_var() {
            self.largest -= block + gap + 2;
        }
        Some(largest - block..=largest)
    }
}

#[cfg_attr(feature = "fuzz-utils", derive(Arbitrary))]
#[derive(Debug, Copy, Clone)]
pub struct ResetStream {
    pub id: StreamId,
    pub error_code: VarInt,
    pub final_offset: VarInt,
}

impl FrameStruct for ResetStream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

impl ResetStream {
    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::RESET_STREAM); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code); // <= 8 bytes
        out.write(self.final_offset); // <= 8 bytes
    }
}

#[derive(Debug, Copy, Clone)]
pub struct StopSending {
    pub id: StreamId,
    pub error_code: VarInt,
}

impl FrameStruct for StopSending {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl StopSending {
    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::STOP_SENDING); // 1 byte
        out.write(self.id); // <= 8 bytes
        out.write(self.error_code) // <= 8 bytes
    }
}

#[derive(Debug, Copy, Clone)]
pub struct NewConnectionId {
    pub sequence: u64,
    pub retire_prior_to: u64,
    pub id: ConnectionId,
    pub reset_token: ResetToken,
}

impl NewConnectionId {
    pub fn encode<W: BufMut>(&self, out: &mut W) {
        out.write(FrameType::NEW_CONNECTION_ID);
        out.write_var(self.sequence);
        out.write_var(self.retire_prior_to);
        out.write(self.id.len() as u8);
        out.put_slice(&self.id);
        out.put_slice(&self.reset_token);
    }
}

impl FrameStruct for NewConnectionId {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 1 + MAX_CID_SIZE + RESET_TOKEN_SIZE;
}

/// Smallest number of bytes this type of frame is guaranteed to fit within.
pub const RETIRE_CONNECTION_ID_SIZE_BOUND: usize = 9;

/// An unreliable datagram
#[derive(Debug, Clone)]
pub struct Datagram {
    /// Payload
    pub data: Bytes,
}

/// A datagram as it arrived, with the bytes it occupied on the wire: the type, the length
/// where the frame carries one, and the payload. Measured while parsing, so a legal but
/// wider length varint counts for the width it was written in.
///
/// The measurement belongs to the arrival, not to the datagram, and is dropped once the
/// frame has been checked against what this side advertised.
#[derive(Debug, Clone)]
pub struct ArrivedDatagram {
    pub datagram: Datagram,
    pub encoded: usize,
}

impl FrameStruct for Datagram {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Datagram {
    pub fn encode(&self, length: bool, out: &mut Vec<u8>) {
        out.write(FrameType(*DATAGRAM_TYS.start() | u64::from(length))); // 1 byte
        if length {
            // Safe to unwrap because we check length sanity before queueing datagrams
            #[expect(
                clippy::unwrap_used,
                reason = "datagram payloads are bounded by the negotiated frame size, far below 2^62"
            )]
            out.write(VarInt::from_u64(self.data.len() as u64).unwrap()); // <= 8 bytes
        }
        out.extend_from_slice(&self.data);
    }

    #[expect(
        clippy::unwrap_used,
        reason = "datagram payloads are bounded by the negotiated frame size, far below 2^62"
    )]
    pub fn size(&self, length: bool) -> usize {
        1 + if length {
            VarInt::from_u64(self.data.len() as u64).unwrap().size()
        } else {
            0
        } + self.data.len()
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AckFrequency {
    pub sequence: VarInt,
    pub ack_eliciting_threshold: VarInt,
    pub request_max_ack_delay: VarInt,
    pub reordering_threshold: VarInt,
}

impl AckFrequency {
    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        buf.write(FrameType::ACK_FREQUENCY);
        buf.write(self.sequence);
        buf.write(self.ack_eliciting_threshold);
        buf.write(self.request_max_ack_delay);
        buf.write(self.reordering_threshold);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn zero_rtt_frame_permissions_match_protocol_table() {
        let mut new_cid = vec![1, 0, 1, 42];
        new_cid.extend_from_slice(&[0; RESET_TOKEN_SIZE]);
        // Values are minimal valid wire payloads, independent of the connection
        // state needed to use them. STREAM and DATAGRAM cover their type ranges.
        let mut cases = vec![
            (FrameType::PADDING, vec![], true),
            (FrameType::PING, vec![], true),
            (FrameType::ACK, vec![0; 4], false),
            (FrameType::ACK_ECN, vec![0; 7], false),
            (FrameType::RESET_STREAM, vec![0; 3], true),
            (FrameType::STOP_SENDING, vec![0; 2], true),
            (FrameType::CRYPTO, vec![0; 2], false),
            (FrameType::NEW_TOKEN, vec![1, 42], false),
            (FrameType::MAX_DATA, vec![0], true),
            (FrameType::MAX_STREAM_DATA, vec![0; 2], true),
            (FrameType::MAX_STREAMS_BIDI, vec![0], true),
            (FrameType::MAX_STREAMS_UNI, vec![0], true),
            (FrameType::DATA_BLOCKED, vec![0], true),
            (FrameType::STREAM_DATA_BLOCKED, vec![0; 2], true),
            (FrameType::STREAMS_BLOCKED_BIDI, vec![0], true),
            (FrameType::STREAMS_BLOCKED_UNI, vec![0], true),
            (FrameType::NEW_CONNECTION_ID, new_cid, true),
            (FrameType::RETIRE_CONNECTION_ID, vec![1], false),
            (FrameType::PATH_CHALLENGE, vec![0; 8], true),
            (FrameType::PATH_RESPONSE, vec![0; 8], false),
            (FrameType::CONNECTION_CLOSE, vec![0; 3], true),
            (FrameType::APPLICATION_CLOSE, vec![0; 2], true),
            (FrameType::HANDSHAKE_DONE, vec![], false),
            (FrameType::ACK_FREQUENCY, vec![0, 1, 0, 1], false),
            (FrameType::IMMEDIATE_ACK, vec![], false),
        ];
        for ty in STREAM_TYS {
            let fields = 1 + usize::from(ty & 2 != 0) + usize::from(ty & 4 != 0);
            cases.push((FrameType(ty), vec![0; fields], true));
        }
        for ty in DATAGRAM_TYS {
            cases.push((
                FrameType(ty),
                if ty & 1 == 0 { vec![] } else { vec![0] },
                true,
            ));
        }
        for (ty, payload, allowed) in cases {
            let mut wire = Vec::new();
            wire.write(ty);
            wire.extend_from_slice(&payload);
            let mut frames = Iter::new(Bytes::from(wire)).unwrap();
            let frame = frames.next().unwrap().unwrap();
            assert_eq!(frame.is_allowed_in_0rtt(), allowed, "{ty}");
            assert!(frames.next().is_none(), "{ty}");
        }
    }

    use crate::coding::Codec;
    use std::assert_matches;

    #[test]
    fn padding_runs_are_one_frame_of_their_length() {
        for run in (1..70).chain([1162, 1200]) {
            // PING, the run, PING, then a run ending the packet.
            let mut wire = vec![1];
            wire.resize(1 + run, 0);
            wire.push(1);
            wire.resize(2 + 2 * run, 0);
            let lens: Vec<Option<usize>> = frames(wire)
                .iter()
                .map(|frame| match frame {
                    Frame::Padding { len } => Some(*len),
                    Frame::Ping => None,
                    other => panic!("unexpected frame: {other:?}"),
                })
                .collect();
            assert_eq!(lens, [None, Some(run), None, Some(run)], "run={run}");
        }
    }

    #[test]
    fn padding_run_stops_at_the_next_frame_type() {
        // A PADDING type in a 2-byte varint is one frame, as is each zero byte after it.
        let decoded = frames(vec![0x40, 0x00, 0, 0, 1, 0]);
        assert_matches!(
            decoded.as_slice(),
            [
                Frame::Padding { len: 3 },
                Frame::Ping,
                Frame::Padding { len: 1 }
            ]
        );
    }

    #[test]
    fn original_frame_type_keeps_optional_wire_flags() {
        // STREAM with explicit zero offset and length, followed by DATAGRAM with length.
        let mut frames = Iter::new(Bytes::from_static(&[0x0e, 0, 0, 0, 0x31, 0])).unwrap();
        for ty in [0x0e, 0x31] {
            frames.next().unwrap().unwrap();
            assert_eq!(frames.last_type(), Some(FrameType::from_u64(ty).unwrap()));
        }
    }

    fn frames(buf: Vec<u8>) -> Vec<Frame> {
        Iter::new(Bytes::from(buf))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn ack_counts_are_bounded_before_narrowing() {
        for ty in [FrameType::ACK, FrameType::ACK_ECN] {
            for count in [1u64 << 32, (1u64 << 32) + 1, VarInt::MAX.into_inner()] {
                let mut bytes = Vec::new();
                bytes.write(ty);
                bytes.write_var(0);
                bytes.write_var(0);
                bytes.write_var(count);
                bytes.write_var(0);
                if ty == FrameType::ACK_ECN {
                    bytes.extend_from_slice(&[0, 0, 0]);
                }
                Iter::new(bytes.into())
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap_err();
            }
        }
    }

    /// RFC 9000 §19.3.1: a range reaching below packet number zero is a FRAME_ENCODING_ERROR,
    /// in the first range as in a later one.
    #[test]
    fn ack_ranges_below_packet_number_zero_are_a_frame_encoding_error() {
        for fields in [
            &[1u64, 0, 0, 5][..],
            &[9, 0, 1, 2, 3, 4],
            &[9, 0, 1, 2, 6, 0],
        ] {
            let mut bytes = Vec::new();
            bytes.write(FrameType::ACK);
            for field in fields {
                bytes.write_var(*field);
            }
            let error = Iter::new(bytes.into())
                .unwrap()
                .next()
                .unwrap()
                .unwrap_err();
            assert_eq!(
                TransportError::from(error).code,
                TransportErrorCode::FRAME_ENCODING_ERROR,
                "{fields:?}"
            );
        }
    }

    /// RFC 9000 §19.15: a NEW_CONNECTION_ID that retires identifiers the peer never issued is a
    /// FRAME_ENCODING_ERROR. The decoder refuses it, so the frame never reaches the connection.
    #[test]
    fn a_new_connection_id_retiring_unissued_identifiers_is_a_frame_encoding_error() {
        let mut buf = Vec::new();
        NewConnectionId {
            sequence: 2,
            retire_prior_to: 3,
            id: ConnectionId::new(&[0xAB; 8]),
            reset_token: ResetToken::from([0xCD; RESET_TOKEN_SIZE]),
        }
        .encode(&mut buf);
        let invalid = Iter::new(Bytes::from(buf))
            .unwrap()
            .next()
            .expect("one frame")
            .expect_err("the frame is refused");
        assert_eq!(invalid.ty, Some(FrameType::NEW_CONNECTION_ID));
        let error = crate::TransportError::from(invalid);
        assert_eq!(error.code, crate::TransportErrorCode::FRAME_ENCODING_ERROR);
        assert_eq!(error.frame, Some(FrameType::NEW_CONNECTION_ID));
    }

    /// RFC 9000 §12.4: a frame type this endpoint does not know is a FRAME_ENCODING_ERROR. The
    /// decoder reports it and stops; nothing after it is decoded and nothing panics.
    #[test]
    fn an_unknown_frame_type_is_a_frame_encoding_error_and_ends_decoding() {
        for ty in [0x20u64, 0x21, 0x2f, 0x32, 0x4000, 0x3fff_ffff_ffff_ffff] {
            let mut buf = Vec::new();
            buf.write(FrameType::PING);
            buf.write_var(ty);
            buf.write(FrameType::PING);
            let mut iter = Iter::new(Bytes::from(buf)).unwrap();
            assert_matches!(iter.next(), Some(Ok(Frame::Ping)));
            let invalid = iter
                .next()
                .expect("the unknown frame is reported")
                .expect_err("as invalid");
            assert_eq!(invalid.ty, Some(FrameType(ty)));
            assert_eq!(invalid.reason, "invalid frame ID");
            let error = crate::TransportError::from(invalid);
            assert_eq!(error.code, crate::TransportErrorCode::FRAME_ENCODING_ERROR);
            assert!(iter.next().is_none(), "nothing after it is decoded");
        }
    }

    #[test]
    fn application_close_respects_budget_for_every_error_code_width() {
        for code in [
            0,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            VarInt::MAX.into_inner(),
        ] {
            let close = ApplicationClose {
                error_code: VarInt::from_u64(code).unwrap(),
                reason: Bytes::from(vec![b'x'; 100]),
            };
            let mut encoded = Vec::new();
            close.encode(&mut encoded, 25);
            assert!(
                encoded.len() <= 25,
                "code {code} wrote {} bytes",
                encoded.len()
            );
            let decoded = frames(encoded);
            let Frame::Close(Close::Application(decoded)) = &decoded[0] else {
                panic!("expected application close");
            };
            assert_eq!(decoded.error_code, close.error_code);
            assert!(!decoded.reason.is_empty());
        }
    }

    #[test]
    fn transport_close_respects_budget_for_every_error_code_width() {
        FrameType::from_u64(1 << 62).unwrap_err();
        FrameType::try_from(u64::MAX).unwrap_err();
        let max_type = FrameType::from_u64(VarInt::MAX.into_inner()).unwrap();
        assert_eq!(max_type.as_u64(), VarInt::MAX.into_inner());
        for code in [0, 0x100, 16_384, 1 << 30] {
            let mut code_bytes = Vec::new();
            code_bytes.write_var(code);
            let close = ConnectionClose {
                error_code: coding::Codec::decode(&mut code_bytes.as_slice()).unwrap(),
                frame_type: Some(max_type),
                reason: Bytes::from(vec![b'x'; 60]),
            };
            let mut encoded = Vec::new();
            close.encode(&mut encoded, 25);
            assert_eq!(encoded.len(), 25, "error code {code}");

            let decoded = frames(encoded);
            assert_eq!(decoded.len(), 1);
            let Frame::Close(Close::Connection(decoded)) = &decoded[0] else {
                panic!("expected transport close");
            };
            assert_eq!(decoded.error_code, close.error_code);
            assert_eq!(decoded.frame_type, close.frame_type);
            assert!(!decoded.reason.is_empty());
            assert!(decoded.reason.len() < close.reason.len());
            assert!(close.reason.starts_with(&decoded.reason));
        }
    }

    #[test]
    fn ack_coding() {
        const PACKETS: &[u64] = &[1, 2, 3, 5, 10, 11, 14];
        let mut ranges = ArrayRangeSet::new();
        for &packet in PACKETS {
            ranges.insert(packet..packet + 1);
        }
        let mut buf = Vec::new();
        const ECN: EcnCounts = EcnCounts {
            ect0: 42,
            ect1: 24,
            ce: 12,
        };
        Ack::encode(42, &ranges, Some(&ECN), &mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match frames[0] {
            Frame::Ack(ref ack) => {
                let mut packets = ack.iter().flatten().collect::<Vec<_>>();
                packets.sort_unstable();
                assert_eq!(&packets[..], PACKETS);
                assert_eq!(ack.ecn, Some(ECN));
            }
            ref x => panic!("incorrect frame {x:?}"),
        }
    }

    #[test]
    fn ack_frequency_coding() {
        let mut buf = Vec::new();
        let original = AckFrequency {
            sequence: VarInt::from_u32(42),
            ack_eliciting_threshold: VarInt::from_u32(20),
            request_max_ack_delay: VarInt::from_u32(50_000),
            reordering_threshold: VarInt::from_u32(1),
        };
        original.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            Frame::AckFrequency(decoded) => assert_eq!(decoded, &original),
            x => panic!("incorrect frame {x:?}"),
        }
    }

    #[test]
    fn immediate_ack_coding() {
        let mut buf = Vec::new();
        FrameType::IMMEDIATE_ACK.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            Frame::ImmediateAck => {}
            other => panic!("assertion failed: `{other:?}` does not match `Frame::ImmediateAck`"),
        }
    }
}
