//! Utilities to work with raw WebSocket frames.

use crate::protocol::{error::ProtocolError, frame::mask::apply_mask, message::Message};
use rama_core::{
    bytes::{Buf, Bytes, BytesMut},
    telemetry::tracing::trace,
};
use rama_utils::octets::{RETAINED_BUFFER_LEN, kib};
use std::io::{self, Error as IoError, ErrorKind as IoErrorKind, IoSlice, Read, Write};

pub mod coding;

mod mask;
mod types;
mod utf8;

pub use self::{
    types::{CloseFrame, Frame, FrameHeader},
    utf8::Utf8Bytes,
};

/// Read buffer size used for `FrameSocket`.
const READ_BUF_LEN: usize = kib(4);

/// Upper bound of one read; the buffer only grows to it as data arrives.
const MAX_READ_LEN: usize = kib(128);

/// Payloads up to this size are copied out, so a kept message never pins the read buffer.
const COPIED_PAYLOAD_MAX_LEN: usize = kib(4);

/// Payloads from this size on are written from their own storage instead of through `out_buffer`.
const DIRECT_PAYLOAD_MIN_LEN: usize = kib(64);

/// Step in which a shared payload is masked into `out_buffer`; a multiple of the mask length.
const MASKED_CHUNK_LEN: usize = kib(64);

/// How a read frame's masking is handled.
#[derive(Debug, Clone, Copy)]
pub(super) enum FrameMasking {
    /// Payloads are returned as received.
    AsIs,
    /// Every frame must be masked and is unmasked (RFC 6455 §5.1, frames sent by a client).
    RequireMask,
    /// Masked frames are unmasked and unmasked frames accepted, against RFC 6455.
    UnmaskIfMasked,
}

/// A reader and writer for WebSocket frames.
#[derive(Debug)]
pub struct FrameSocket<Stream> {
    /// The underlying network stream.
    stream: Stream,
    /// Codec for reading/writing frames.
    codec: FrameCodec,
}

impl<Stream> FrameSocket<Stream> {
    /// Create a new frame socket.
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            codec: FrameCodec::new(READ_BUF_LEN),
        }
    }

    /// Create a new frame socket from partially read data.
    pub fn from_partially_read(stream: Stream, part: Vec<u8>) -> Self {
        Self {
            stream,
            codec: FrameCodec::from_partially_read(part, READ_BUF_LEN),
        }
    }

    /// Extract a stream from the socket.
    pub fn into_inner(mut self) -> (Stream, BytesMut) {
        self.codec.in_buffer.truncate(self.codec.filled);
        (self.stream, self.codec.in_buffer)
    }

    /// Returns a shared reference to the inner stream.
    pub fn get_ref(&self) -> &Stream {
        &self.stream
    }

    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Read,
{
    /// Read a frame from stream.
    pub fn read(&mut self, max_size: Option<usize>) -> Result<Option<Frame>, ProtocolError> {
        loop {
            if let Some(frame) = self.codec.read_frame(max_size, FrameMasking::AsIs)? {
                return Ok(Some(frame));
            }
            let read = self.stream.read(self.codec.read_buf())?;
            if read == 0 {
                trace!("no frame received");
                return Ok(None);
            }
            self.codec.filled(read);
        }
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Write,
{
    /// Writes and immediately flushes a frame.
    /// Equivalent to calling [`write`](Self::write) then [`flush`](Self::flush).
    pub fn send(&mut self, frame: Frame) -> Result<(), ProtocolError> {
        self.write(frame)?;
        self.flush()
    }

    /// Write a frame to stream.
    ///
    /// A subsequent call should be made to [`flush`](Self::flush) to flush writes.
    ///
    /// This function guarantees that the frame is queued unless [`ProtocolError::WriteBufferFull`]
    /// is returned.
    /// In order to handle WouldBlock or Incomplete, call [`flush`](Self::flush) afterwards.
    pub fn write(&mut self, frame: Frame) -> Result<(), ProtocolError> {
        if self.codec.buffer_frame(frame)? {
            write_out(&mut self.codec, &mut self.stream)?;
        }
        Ok(())
    }

    /// Flush writes.
    pub fn flush(&mut self) -> Result<(), ProtocolError> {
        write_out(&mut self.codec, &mut self.stream)?;
        Ok(self.stream.flush()?)
    }
}

/// Writes all bytes `codec` queued to a blocking `stream`.
pub(super) fn write_out(
    codec: &mut FrameCodec,
    stream: &mut impl Write,
) -> Result<(), ProtocolError> {
    while let Some(chunk) = codec.out_chunk() {
        let written = chunk.write_to(stream)?;
        codec.advance_out(written)?;
    }
    Ok(())
}

/// Queued bytes for the transport: the buffered ones, then a payload going out from its own
/// storage.
#[derive(Debug, Clone, Copy)]
pub struct OutChunk<'a> {
    /// Bytes of `out_buffer` not yet written.
    pub buffered: &'a [u8],
    /// Payload written right after `buffered`, without a copy.
    pub payload: Option<&'a [u8]>,
}

impl OutChunk<'_> {
    /// Writes as much of the chunk as `stream` takes in one call.
    pub fn write_to(self, stream: &mut impl Write) -> io::Result<usize> {
        match self.payload {
            None => stream.write(self.buffered),
            Some(payload) if self.buffered.is_empty() => stream.write(payload),
            Some(payload) => {
                stream.write_vectored(&[IoSlice::new(self.buffered), IoSlice::new(payload)])
            }
        }
    }
}

/// A codec for WebSocket frames.
#[derive(Debug)]
pub(super) struct FrameCodec {
    /// Buffer to read data from the stream: received bytes up to `filled`, then spare room
    /// that is zeroed once per allocation.
    in_buffer: BytesMut,
    filled: usize,
    /// Smallest room offered to a read.
    min_read_len: usize,
    /// Room offered to the next read; it follows what the reads return.
    read_len: usize,
    /// Buffer to send packets to the network.
    out_buffer: BytesMut,
    /// Bytes at the start of `out_buffer` already written.
    out_pos: usize,
    /// Payload of the last buffered frame, written right after `out_buffer` without a copy.
    out_payload: Option<Bytes>,
    /// Mask `out_payload` still needs: it then goes through `out_buffer` in masked chunks.
    out_payload_mask: Option<[u8; 4]>,
    /// Limit for the bytes waiting in `out_buffer` and `out_payload` together.
    max_out_buffer_len: usize,
    /// Buffer target length to reach before writing to the stream
    /// on calls to `buffer_frame`.
    ///
    /// Setting this to non-zero will buffer small writes from hitting
    /// the stream.
    out_buffer_write_len: usize,
    /// Header and remaining size of the incoming packet being processed.
    header: Option<(FrameHeader, u64)>,
}

impl FrameCodec {
    /// Create a new frame codec.
    pub(super) fn new(in_buf_len: usize) -> Self {
        Self {
            in_buffer: BytesMut::new(),
            filled: 0,
            min_read_len: in_buf_len.max(FrameHeader::MAX_SIZE),
            read_len: in_buf_len.max(FrameHeader::MAX_SIZE),
            out_buffer: <_>::default(),
            out_pos: 0,
            out_payload: None,
            out_payload_mask: None,
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Create a new frame codec from partially read data.
    pub(super) fn from_partially_read(part: Vec<u8>, min_in_buf_len: usize) -> Self {
        Self {
            filled: part.len(),
            in_buffer: BytesMut::from(Bytes::from(part)),
            min_read_len: min_in_buf_len.max(FrameHeader::MAX_SIZE),
            read_len: min_in_buf_len.max(FrameHeader::MAX_SIZE),
            out_buffer: <_>::default(),
            out_pos: 0,
            out_payload: None,
            out_payload_mask: None,
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Sets a maximum size for the out buffer.
    pub(super) fn set_max_out_buffer_len(&mut self, max: usize) {
        self.max_out_buffer_len = max;
    }

    /// Sets [`Self::buffer_frame`] buffer target length to reach before
    /// writing to the stream.
    pub(super) fn set_out_buffer_write_len(&mut self, len: usize) {
        self.out_buffer_write_len = len;
    }

    /// Decodes a frame from the received bytes; `None` until enough of them arrived.
    #[inline]
    pub(super) fn read_frame(
        &mut self,
        max_size: Option<usize>,
        masking: FrameMasking,
    ) -> Result<Option<Frame>, ProtocolError> {
        let max_size = max_size.unwrap_or(usize::MAX);

        let (mut header, len) = if let Some(parsed) = self.header.take() {
            parsed
        } else {
            let Some((header, len, advanced)) =
                FrameHeader::parse_slice(&self.in_buffer[..self.filled])?
            else {
                return Ok(None);
            };
            self.in_buffer.advance(advanced);
            self.filled -= advanced;
            // Enforce frame size limit early. Compare in u64 before
            // narrowing so a length above usize::MAX can't wrap on
            // 32-bit/wasm32 targets and slip past the check.
            if len > max_size as u64 {
                return Err(ProtocolError::MessageTooLong {
                    size: len as usize,
                    max_size,
                });
            }
            (header, len)
        };
        // Within `max_size`, so it fits a usize.
        let len_bytes = len as usize;
        if len_bytes > self.filled {
            // Not enough data in buffer.
            self.header = Some((header, len));
            return Ok(None);
        }
        let len = len_bytes;

        let mask = match masking {
            FrameMasking::AsIs => None,
            FrameMasking::UnmaskIfMasked => header.mask.take(),
            FrameMasking::RequireMask => {
                // The server MUST close the connection upon receiving a
                // frame that is not masked. (RFC 6455)
                let mask = header.mask.take();
                if mask.is_none() {
                    return Err(ProtocolError::UnmaskedFrameFromClient);
                }
                mask
            }
        };

        let payload = if len <= COPIED_PAYLOAD_MAX_LEN {
            let mut payload = self.in_buffer[..len].to_vec();
            self.in_buffer.advance(len);
            if let Some(mask) = mask {
                apply_mask(&mut payload, mask);
            }
            Bytes::from(payload)
        } else {
            let mut payload = self.in_buffer.split_to(len);
            if let Some(mask) = mask {
                // A server MUST remove masking for data frames received from a client
                // as described in Section 5.3. (RFC 6455)
                apply_mask(&mut payload, mask);
            }
            payload.freeze()
        };
        self.filled -= len;
        // A drained buffer one large frame grew is released instead of held while idle.
        if self.filled == 0 && self.in_buffer.capacity() > RETAINED_BUFFER_LEN {
            self.in_buffer = BytesMut::new();
        }

        let frame = Frame::from_payload(header, payload);
        trace!("received frame {frame}");
        Ok(Some(frame))
    }

    /// Room to read received bytes into, added first when it ran out; report them with
    /// [`Self::filled`].
    pub(super) fn read_buf(&mut self) -> &mut [u8] {
        if self.filled == self.in_buffer.len() {
            if self.in_buffer.capacity() == self.filled {
                // Doubles with what arrived: a declared frame length alone never sizes it.
                self.in_buffer.reserve(self.filled.max(self.read_len));
            }
            let len = self.in_buffer.capacity().min(self.filled + self.read_len);
            self.in_buffer.resize(len, 0);
        }
        &mut self.in_buffer[self.filled..]
    }

    /// Takes in `size` bytes read into [`Self::read_buf`].
    pub(super) fn filled(&mut self, size: usize) {
        let room = self.in_buffer.len() - self.filled;
        debug_assert!(size <= room);
        self.filled += size.min(room);
        // A full read doubles the room, a short one halves it.
        if size >= room {
            self.read_len = (self.read_len * 2).min(MAX_READ_LEN.max(self.min_read_len));
        } else if size < room / 4 {
            self.read_len = (self.read_len / 2).max(self.min_read_len);
        }
    }

    /// Bytes queued for the stream.
    fn out_len(&self) -> usize {
        self.out_buffer.len() - self.out_pos + self.out_payload.as_ref().map_or(0, Bytes::len)
    }

    /// Tells if bytes are queued for the stream.
    pub(super) fn out_pending(&self) -> bool {
        self.out_pos < self.out_buffer.len() || self.out_payload.is_some()
    }

    /// Empties the drained `out_buffer`, giving back storage that one outsized frame grew.
    #[inline]
    fn reset_out_buffer(&mut self) {
        // A large write length keeps twice its size, so steady large writes reuse the buffer.
        let retained = RETAINED_BUFFER_LEN.max(self.out_buffer_write_len.saturating_mul(2));
        if self.out_buffer.capacity() > retained {
            self.out_buffer = BytesMut::new();
        } else {
            self.out_buffer.clear();
        }
        self.out_pos = 0;
    }

    /// Queues a frame for the stream.
    ///
    /// Returns `true` once the queued size is over the `out_buffer_write_len`, or the frame
    /// carries a payload large enough to be written from its own storage: the queue is then
    /// due to be written out.
    #[inline]
    pub(super) fn buffer_frame(&mut self, frame: Frame) -> Result<bool, ProtocolError> {
        if frame.len() + self.out_len() > self.max_out_buffer_len {
            return Err(ProtocolError::WriteBufferFull(Message::Frame(frame)));
        }

        trace!("writing frame {frame}");

        if frame.payload_len() >= DIRECT_PAYLOAD_MIN_LEN || self.out_payload.is_some() {
            return Ok(self.buffer_frame_around_payload(frame));
        }

        self.out_buffer.reserve(frame.len());
        frame.format_into_buf(&mut self.out_buffer);
        Ok(self.out_buffer.len() - self.out_pos > self.out_buffer_write_len)
    }

    /// [`Self::buffer_frame`] for a frame that follows a queued payload or brings a large one.
    fn buffer_frame_around_payload(&mut self, frame: Frame) -> bool {
        // a payload the stream did not take yet goes on the wire before this frame
        self.stage_out_payload(usize::MAX);

        if frame.payload_len() >= DIRECT_PAYLOAD_MIN_LEN {
            let (payload, mask) = frame.format_header_into_buf(&mut self.out_buffer);
            self.out_payload = Some(payload);
            self.out_payload_mask = mask;
            return true;
        }

        self.out_buffer.reserve(frame.len());
        frame.format_into_buf(&mut self.out_buffer);
        self.out_buffer.len() - self.out_pos > self.out_buffer_write_len
    }

    /// The queued bytes to write next, or `None` once all are written. Report what the
    /// stream took with [`Self::advance_out`].
    pub(super) fn out_chunk(&mut self) -> Option<OutChunk<'_>> {
        if self.out_payload_mask.is_some()
            && self.out_buffer.len() - self.out_pos < MASKED_CHUNK_LEN
        {
            self.out_buffer.advance(self.out_pos);
            self.out_pos = 0;
            self.stage_out_payload(MASKED_CHUNK_LEN);
        }
        // A masked payload goes out through `out_buffer`, any other one from its own storage.
        let direct = self.out_payload_mask.is_none() && self.out_payload.is_some();
        if self.out_pos == self.out_buffer.len() && !direct {
            if self.out_pos != 0 {
                self.reset_out_buffer();
            }
            return None;
        }
        Some(OutChunk {
            buffered: &self.out_buffer[self.out_pos..],
            payload: if direct {
                self.out_payload.as_deref()
            } else {
                None
            },
        })
    }

    /// Drops the `written` bytes of the last [`Self::out_chunk`] from the queue.
    pub(super) fn advance_out(&mut self, written: usize) -> Result<(), ProtocolError> {
        if written == 0 {
            return Err(IoError::new(
                IoErrorKind::ConnectionReset,
                "Connection reset while sending",
            )
            .into());
        }
        let buffered = self.out_buffer.len() - self.out_pos;
        if written <= buffered {
            self.out_pos += written;
        } else {
            self.out_pos = self.out_buffer.len();
            if let Some(payload) = &mut self.out_payload {
                payload.advance((written - buffered).min(payload.len()));
                if payload.is_empty() {
                    self.out_payload = None;
                }
            }
        }
        if self.out_pos == self.out_buffer.len() {
            self.reset_out_buffer();
        } else if self.out_pos >= self.out_buffer.len() - self.out_pos {
            // Written bytes leave the buffer, so a stream that always leaves some
            // unwritten cannot grow it. Moved down, not split off, the buffer keeps
            // its allocation in view; the move is never longer than what was written.
            let len = self.out_buffer.len();
            self.out_buffer.copy_within(self.out_pos..len, 0);
            self.out_buffer.truncate(len - self.out_pos);
            self.out_pos = 0;
        }
        Ok(())
    }

    /// Moves up to `limit` bytes of the queued payload into `out_buffer`, masked when it
    /// still needs to be.
    fn stage_out_payload(&mut self, limit: usize) {
        let Some(payload) = &mut self.out_payload else {
            return;
        };
        let len = payload.len().min(limit);
        let start = self.out_buffer.len();
        self.out_buffer.extend_from_slice(&payload[..len]);
        payload.advance(len);
        if let Some(mask) = self.out_payload_mask {
            apply_mask(&mut self.out_buffer[start..], mask);
        }
        if payload.is_empty() {
            self.out_payload = None;
            self.out_payload_mask = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::protocol::error::ProtocolError;
    use std::assert_matches;

    use super::{
        Bytes, Frame, FrameCodec, FrameMasking, FrameSocket, RETAINED_BUFFER_LEN,
        coding::{OpCode, OpCodeData},
    };

    use rama_utils::octets::mib;
    use std::io::{self, Cursor};

    /// Reads a frame from `stream` through `codec`, as a blocking driver does.
    fn read_frame(
        codec: &mut FrameCodec,
        stream: &mut impl io::Read,
        masking: FrameMasking,
    ) -> Result<Option<Frame>, ProtocolError> {
        loop {
            if let Some(frame) = codec.read_frame(None, masking)? {
                return Ok(Some(frame));
            }
            let read = stream.read(codec.read_buf())?;
            if read == 0 {
                return Ok(None);
            }
            codec.filled(read);
        }
    }

    /// Queues a frame and writes the queue to `stream` once it is due, as a blocking driver does.
    fn buffer_frame(
        codec: &mut FrameCodec,
        stream: &mut impl io::Write,
        frame: Frame,
    ) -> Result<(), ProtocolError> {
        if codec.buffer_frame(frame)? {
            super::write_out(codec, stream)?;
        }
        Ok(())
    }

    #[test]
    fn read_frames() {
        let raw = Cursor::new(vec![
            0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x82, 0x03, 0x03, 0x02, 0x01,
            0x99,
        ]);
        let mut sock = FrameSocket::new(raw);

        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x03, 0x02, 0x01][..]
        );
        assert!(sock.read(None).unwrap().is_none());

        let (_, rest) = sock.into_inner();
        assert_eq!(rest, vec![0x99]);
    }

    #[test]
    fn from_partially_read() {
        let raw = Cursor::new(vec![0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::from_partially_read(raw, vec![0x82, 0x07, 0x01]);
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
    }

    #[test]
    fn write_frames() {
        let mut sock = FrameSocket::new(Vec::new());

        let frame = Frame::ping(vec![0x04, 0x05]);
        sock.send(frame).unwrap();

        let frame = Frame::pong(vec![0x01]);
        sock.send(frame).unwrap();

        let (buf, _) = sock.into_inner();
        assert_eq!(buf, vec![0x89, 0x02, 0x04, 0x05, 0x8a, 0x01, 0x01]);
    }

    #[test]
    fn declared_length_does_not_size_the_read_buffer() {
        // A header announcing 8 MiB, one payload byte, then the peer goes quiet.
        let raw = Cursor::new(vec![
            0x82, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01,
        ]);
        let mut sock = FrameSocket::new(raw);
        assert!(sock.read(None).unwrap().is_none());
        let capacity = sock.codec.in_buffer.capacity();
        assert!(capacity < 1 << 20, "{capacity}");
    }

    /// Hands out at most `step` bytes per read.
    struct TrickleRead {
        wire: Cursor<Vec<u8>>,
        step: usize,
    }

    impl io::Read for TrickleRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(self.step);
            self.wire.read(&mut buf[..len])
        }
    }

    fn masked_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut frame = vec![0x82];
        match payload.len() {
            len if len < 126 => frame.push(0x80 | len as u8),
            len if len <= 0xffff => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        frame
    }

    fn payloads() -> Vec<Vec<u8>> {
        [0, 1, 125, 126, 4095, 4096, 4097, 70_000, 300_000]
            .into_iter()
            .map(|len| (0..len).map(|i| (i % 251) as u8).collect())
            .collect()
    }

    #[test]
    fn masked_frames_survive_any_read_size() {
        let payloads = payloads();
        let wire: Vec<u8> = payloads
            .iter()
            .flat_map(|payload| masked_frame(payload, [0x6d, 0xb6, 0xb2, 0x80]))
            .collect();
        for step in [1, 7, 4096, 1 << 20] {
            let mut stream = TrickleRead {
                wire: Cursor::new(wire.clone()),
                step,
            };
            let mut codec = FrameCodec::new(super::READ_BUF_LEN);
            for payload in &payloads {
                let frame = loop {
                    if let Some(frame) =
                        read_frame(&mut codec, &mut stream, FrameMasking::RequireMask).unwrap()
                    {
                        break frame;
                    }
                };
                assert_eq!(frame.payload(), &payload[..], "step {step}");
            }
            assert!(
                read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn small_payloads_do_not_pin_the_read_buffer() {
        let wire = [
            masked_frame(b"small", [1, 2, 3, 4]),
            masked_frame(&[7; 70_000], [1, 2, 3, 4]),
        ]
        .concat();
        let mut stream = Cursor::new(wire);
        let mut codec = FrameCodec::new(super::READ_BUF_LEN);
        let small = read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
            .unwrap()
            .unwrap();
        let buffer = codec.in_buffer.as_ptr_range();
        assert!(!buffer.contains(&small.payload().as_ptr()));
        assert_eq!(small.payload(), b"small");

        let large = loop {
            if let Some(frame) =
                read_frame(&mut codec, &mut stream, FrameMasking::RequireMask).unwrap()
            {
                break frame;
            }
        };
        // large payloads are handed out without a copy
        assert!(codec.in_buffer.capacity() < 70_000);
        assert_eq!(large.payload(), &[7; 70_000][..]);
    }

    #[test]
    fn retained_frames_survive_alternating_large_and_small_reads() {
        let payloads: Vec<Vec<u8>> = (0..8_u8)
            .flat_map(|byte| [vec![byte; 1024], vec![byte; 256 * 1024]])
            .collect();
        let wire: Vec<u8> = payloads
            .iter()
            .flat_map(|payload| masked_frame(payload, [1, 2, 3, 4]))
            .collect();
        for step in [1024, usize::MAX] {
            let mut stream = TrickleRead {
                wire: Cursor::new(wire.clone()),
                step,
            };
            let mut codec = FrameCodec::new(super::READ_BUF_LEN);
            let mut held = Vec::new();
            for expected in &payloads {
                let frame = read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
                    .unwrap()
                    .unwrap();
                assert_eq!(frame.payload(), expected.as_slice());
                if expected.len() == 1024 {
                    assert!(
                        !codec
                            .in_buffer
                            .as_ptr_range()
                            .contains(&frame.payload().as_ptr())
                    );
                }
                held.push(frame);
            }
            drop(codec);
            for (frame, expected) in held.iter().zip(&payloads) {
                assert_eq!(frame.payload(), expected.as_slice(), "step {step}");
            }
        }
    }

    #[test]
    fn idle_codec_allocates_nothing_and_reads_small() {
        let mut codec = FrameCodec::new(super::READ_BUF_LEN);
        assert_eq!(codec.in_buffer.capacity(), 0);
        let mut stream = Cursor::new(masked_frame(b"hi", [1, 2, 3, 4]));
        assert!(
            read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
                .unwrap()
                .is_some()
        );
        assert!(codec.in_buffer.capacity() <= super::READ_BUF_LEN);
    }

    #[test]
    fn large_frame_storage_is_not_retained_once_read() {
        let mut codec = FrameCodec::new(super::READ_BUF_LEN);
        let payload = vec![0x5a; mib(1)];
        let mut stream = Cursor::new(masked_frame(&payload, [1, 2, 3, 4]));
        let frame = read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_payload().len(), payload.len());
        assert!(
            codec.in_buffer.capacity() <= super::RETAINED_BUFFER_LEN,
            "{}",
            codec.in_buffer.capacity()
        );
    }

    /// Returns at most `max` bytes per read.
    struct Trickle {
        inner: Cursor<Vec<u8>>,
        max: usize,
    }

    impl io::Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(self.max);
            io::Read::read(&mut self.inner, &mut buf[..len])
        }
    }

    #[test]
    fn large_frame_storage_is_not_reclaimed_by_later_small_frames() {
        let mut codec = FrameCodec::new(super::READ_BUF_LEN);
        let payload = vec![0x5a; mib(1)];
        let mut stream = Cursor::new(masked_frame(&payload, [1, 2, 3, 4]));
        let frame = read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
            .unwrap()
            .unwrap();
        drop(frame);

        let small = masked_frame(&[0x11; 100], [5, 6, 7, 8]);
        let count = mib(2) / 100;
        let mut stream = Trickle {
            inner: Cursor::new(small.repeat(count)),
            max: 7,
        };
        for _ in 0..count {
            let frame = read_frame(&mut codec, &mut stream, FrameMasking::RequireMask)
                .unwrap()
                .unwrap();
            drop(frame);
        }
        assert!(
            codec.in_buffer.capacity() <= RETAINED_BUFFER_LEN,
            "{}",
            codec.in_buffer.capacity()
        );
    }

    #[test]
    fn frames_larger_than_the_read_buffer_still_assemble() {
        let payload = vec![0x5a; 3 * super::READ_BUF_LEN + 7];
        let mut raw = vec![0x82, 0x7f];
        raw.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        raw.extend_from_slice(&payload);
        let mut sock = FrameSocket::new(Cursor::new(raw));
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &payload[..]
        );
    }

    /// Accepts at most 7 bytes per write and fails every other write with `WouldBlock`.
    #[derive(Default)]
    struct TrickleWrite {
        wire: Vec<u8>,
        block: bool,
    }

    impl io::Write for TrickleWrite {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.block = !self.block;
            if self.block {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let len = buf.len().min(7);
            self.wire.extend_from_slice(&buf[..len]);
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// `Ok(true)` once done, `Ok(false)` when the writer would block.
    fn done_or_blocked(result: Result<(), ProtocolError>) -> bool {
        match result {
            Ok(()) => true,
            Err(ProtocolError::Io(err)) if err.kind() == io::ErrorKind::WouldBlock => false,
            Err(err) => panic!("unexpected error: {err}"),
        }
    }

    #[test]
    fn write_frames_in_partial_writes() {
        let frames = || {
            (0..4).map(|i| {
                Frame::message(
                    vec![i; 10 + 40 * i as usize],
                    OpCode::Data(OpCodeData::Binary),
                    true,
                )
            })
        };
        let mut expected = Vec::new();
        for frame in frames() {
            frame.format(&mut expected).unwrap();
        }

        // Queue each frame while earlier ones are still partly written.
        let mut sock = FrameSocket::new(TrickleWrite::default());
        for frame in frames() {
            done_or_blocked(sock.write(frame));
            done_or_blocked(sock.flush());
        }
        while !done_or_blocked(sock.flush()) {}

        assert_eq!(sock.into_inner().0.wire, expected);
    }

    /// Accepts at most 50 000 bytes per call, spread over the given slices, and fails every
    /// other call with `WouldBlock`.
    #[derive(Default)]
    struct VectoredTrickleWrite {
        wire: Vec<u8>,
        block: bool,
    }

    impl io::Write for VectoredTrickleWrite {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_vectored(&[io::IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
            self.block = !self.block;
            if self.block {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut room = 50_000;
            for buf in bufs {
                let len = buf.len().min(room);
                self.wire.extend_from_slice(&buf[..len]);
                room -= len;
            }
            Ok(50_000 - room)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Small and large frames, unmasked and masked, the masked ones with an exclusively owned
    /// or a shared payload; returns them with the bytes they put on the wire.
    fn mixed_frames() -> (Vec<Frame>, Vec<Bytes>, Vec<u8>) {
        let mut frames = Vec::new();
        let mut shared = Vec::new();
        let mut expected = Vec::new();
        for (i, len) in [10, 70_000, 200, 150_000, 66_000, 3, 64 * 1024]
            .into_iter()
            .enumerate()
        {
            for (masked, share) in [(false, false), (true, false), (true, true)] {
                let payload: Vec<u8> = (0..len).map(|n| (n + i) as u8).collect();
                let mut frame = Frame::message(payload, OpCode::Data(OpCodeData::Binary), true);
                if masked {
                    frame.set_random_mask();
                }
                frame.clone().format(&mut expected).unwrap();
                if share {
                    shared.push(frame.clone().into_payload());
                }
                frames.push(frame);
            }
        }
        (frames, shared, expected)
    }

    #[test]
    fn write_large_frames_in_partial_writes() {
        // Queue each frame while earlier ones are still partly written.
        let (frames, _shared, expected) = mixed_frames();
        let mut sock = FrameSocket::new(TrickleWrite::default());
        for frame in frames {
            done_or_blocked(sock.write(frame));
            done_or_blocked(sock.flush());
        }
        while !done_or_blocked(sock.flush()) {}
        assert!(sock.into_inner().0.wire == expected);

        let (frames, _shared, expected) = mixed_frames();
        let mut sock = FrameSocket::new(VectoredTrickleWrite::default());
        for frame in frames {
            done_or_blocked(sock.write(frame));
        }
        while !done_or_blocked(sock.flush()) {}
        assert!(sock.into_inner().0.wire == expected);
    }

    /// Never takes a byte.
    struct Blocked;

    impl io::Write for Blocked {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn partly_written_queue_keeps_only_unwritten_bytes() {
        let mut codec = FrameCodec::new(0);
        codec.set_max_out_buffer_len(64);
        for _ in 0..1_000 {
            codec.buffer_frame(Frame::ping(vec![0; 8])).unwrap();
            let queued = codec.out_chunk().unwrap().buffered.len();
            codec.advance_out(queued - 1).unwrap();
        }
        assert!(codec.out_buffer.len() < 64, "{}", codec.out_buffer.len());
    }

    #[test]
    fn large_payload_is_written_without_passing_the_out_buffer() {
        for masked in [false, true] {
            let mut large = Frame::message(vec![7; 70_000], OpCode::Data(OpCodeData::Binary), true);
            if masked {
                large.set_random_mask();
            }
            let mut expected = Vec::new();
            large.clone().format(&mut expected).unwrap();

            let mut codec = FrameCodec::new(0);
            codec.set_max_out_buffer_len(100_000);

            // the queued payload stays in its own storage and counts towards the limit
            assert!(!done_or_blocked(buffer_frame(
                &mut codec,
                &mut Blocked,
                large
            )));
            assert!(codec.out_buffer.capacity() < 70_000);
            assert_matches!(
                buffer_frame(&mut codec, &mut Blocked, Frame::ping(vec![0; 30_000])),
                Err(ProtocolError::WriteBufferFull(_))
            );

            let mut wire = Vec::new();
            super::write_out(&mut codec, &mut wire).unwrap();
            assert!(wire == expected);
        }
    }

    #[test]
    fn shared_masked_payload_goes_out_in_bounded_chunks() {
        let payload = Bytes::from(vec![7; 1024 * 1024]);
        let mut frame = Frame::message(payload.clone(), OpCode::Data(OpCodeData::Binary), true);
        frame.set_random_mask();
        let mut expected = Vec::new();
        frame.clone().format(&mut expected).unwrap();

        let mut codec = FrameCodec::new(0);
        let mut wire = Vec::new();
        buffer_frame(&mut codec, &mut wire, frame).unwrap();
        assert!(wire == expected);
        assert!(codec.out_buffer.capacity() < RETAINED_BUFFER_LEN);
        // the caller's copy is left as it was
        assert!(payload.iter().all(|byte| *byte == 7));
    }

    #[test]
    fn drained_out_buffer_releases_outsized_storage() {
        // a frame queued behind a payload the stream did not take copies that payload
        let large = Frame::message(vec![7; 1024 * 1024], OpCode::Data(OpCodeData::Binary), true);
        let mut codec = FrameCodec::new(0);
        assert!(!done_or_blocked(buffer_frame(
            &mut codec,
            &mut Blocked,
            large
        )));
        assert!(!done_or_blocked(buffer_frame(
            &mut codec,
            &mut Blocked,
            Frame::ping(vec![0; 8])
        )));
        assert!(codec.out_buffer.capacity() >= 1024 * 1024);
        super::write_out(&mut codec, &mut io::sink()).unwrap();
        assert_eq!(codec.out_buffer.capacity(), 0);

        // regular traffic keeps its buffer
        let small = Frame::message(vec![7; 1024], OpCode::Data(OpCodeData::Binary), true);
        buffer_frame(&mut codec, &mut io::sink(), small).unwrap();
        assert!(codec.out_buffer.capacity() >= 1024);
    }

    #[test]
    fn parse_overflow() {
        let raw = Cursor::new(vec![
            0x83, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        ]);
        let mut sock = FrameSocket::new(raw);
        _ = sock.read(None); // should not crash
    }

    #[test]
    fn size_limit_hit() {
        let raw = Cursor::new(vec![0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::new(raw);
        assert_matches!(
            sock.read(Some(5)),
            Err(ProtocolError::MessageTooLong {
                size: 7,
                max_size: 5
            }),
        );
    }

    #[test]
    #[cfg(target_pointer_width = "32")]
    fn length_above_usize_max_rejected() {
        // 64-bit payload length 0x1_0000_0005 does not fit a 32-bit usize; it
        // must be rejected rather than wrapping to 5 when narrowed.
        let raw = Cursor::new(vec![
            0x82, 0x7f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05,
        ]);
        let mut sock = FrameSocket::new(raw);
        assert_matches!(
            sock.read(None),
            Err(ProtocolError::MessageTooLong {
                size: 5,
                max_size: usize::MAX
            }),
        );
    }
}
