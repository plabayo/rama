use async_compression::tokio::bufread::{DeflateDecoder, ZlibDecoder};
use rama_utils::collections::smallvec::SmallVec;
use std::{
    io::{self, Cursor},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt as _, Chain, ReadBuf};

// A zlib header can also start a raw stored block. Keep at most this many
// compressed bytes, including the header, until the first decoded output.
const RETRY_LIMIT: usize = 1000;

// Keep the initial bytes inline, even when the header spans tiny frames.
type Prefix = SmallVec<u8, 8>;
type RawInput<R> = Chain<Cursor<Prefix>, Pin<Box<R>>>;
type ZlibInput<R> = Chain<Cursor<[u8; 2]>, Probe<R>>;

struct Probe<R> {
    reader: Pin<Box<R>>,
    saved: Option<Prefix>,
    consumed: usize,
}

impl<R: AsyncBufRead> AsyncBufRead for Probe<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        let data = match ready!(this.reader.as_mut().poll_fill_buf(cx)) {
            Ok(data) if !data.is_empty() => data,
            other => {
                // Transport errors and a clean source EOF are final. In
                // particular, no retry when zlib simply needs more input.
                this.saved = None;
                return Poll::Ready(other);
            }
        };
        let Some(saved) = &mut this.saved else {
            return Poll::Ready(Ok(data));
        };
        // Only consumed bytes need replay. A decoder error may leave the
        // latest slice wholly or partly unread in the source.
        saved.truncate(this.consumed);

        // RFC 1950 CM=8 implies BFINAL=0, BTYPE=00 in RFC 1951. The next
        // four raw bytes must be LEN and its complement NLEN. Rule this
        // out before allocating or copying on the ordinary zlib path.
        let mut bytes = saved[2..].iter().chain(data).copied();
        let high = bytes.next();
        if bytes.next().is_some_and(|b| b != !saved[1])
            || bytes.next().is_some_and(|b| Some(!b) != high)
        {
            this.saved = None;
            return Poll::Ready(Ok(data));
        }

        // Limit the trial itself, even when the entire body is in one frame.
        let data = &data[..data.len().min(RETRY_LIMIT - this.consumed)];
        saved.extend(data);
        Poll::Ready(Ok(data))
    }

    fn consume(self: Pin<&mut Self>, n: usize) {
        let this = self.get_mut();
        this.reader.as_mut().consume(n);
        if let Some(saved) = &mut this.saved {
            this.consumed += n;
            saved.truncate(this.consumed);
            if this.consumed == RETRY_LIMIT {
                this.saved = None;
            }
        }
    }
}

impl<R: AsyncBufRead> AsyncRead for Probe<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = data.len().min(buf.remaining());
        buf.put_slice(&data[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct HttpDeflateDecoder<R>(State<R>);

enum State<R> {
    Detect {
        reader: Option<Pin<Box<R>>>,
        header: [u8; 2],
        filled: usize,
    },
    Zlib(Option<ZlibDecoder<ZlibInput<R>>>),
    Raw {
        decoder: DeflateDecoder<RawInput<R>>,
        zlib_error: Option<io::Error>,
    },
}

impl<R: AsyncBufRead> HttpDeflateDecoder<R> {
    pub(super) fn new(reader: R) -> Self {
        Self(State::Detect {
            reader: Some(Box::pin(reader)),
            header: [0; 2],
            filled: 0,
        })
    }

    #[expect(
        clippy::expect_used,
        reason = "readers are only taken during immediate state replacement"
    )]
    pub(super) fn get_pin_mut(self: Pin<&mut Self>) -> Pin<&mut R> {
        match &mut self.get_mut().0 {
            State::Detect { reader, .. } => {
                reader.as_mut().expect("reader present during detection")
            }
            State::Zlib(slot) => {
                let decoder = slot.as_mut().expect("active zlib decoder");
                &mut decoder.get_mut().get_mut().1.reader
            }
            State::Raw { decoder, .. } => decoder.get_mut().get_mut().1,
        }
        .as_mut()
    }
}

impl<R: AsyncBufRead> AsyncRead for HttpDeflateDecoder<R> {
    #[expect(
        clippy::expect_used,
        reason = "readers are only taken during immediate state replacement"
    )]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut self.get_mut().0;
        loop {
            match this {
                State::Zlib(slot) => {
                    let decoder = slot.as_mut().expect("active zlib decoder");
                    let result = ready!(Pin::new(&mut *decoder).poll_read(cx, buf));
                    let probe = decoder.get_mut().get_mut().1;
                    let Some(saved) = probe.saved.take() else {
                        return Poll::Ready(result);
                    };
                    // The first successful read commits to zlib, including
                    // a valid empty stream. Only a decoder error can retry.
                    let Err(err) = result else {
                        return Poll::Ready(Ok(()));
                    };
                    let decoder = slot.take().expect("active zlib decoder");
                    let (_, probe) = decoder.into_inner().into_inner();
                    *this = State::Raw {
                        decoder: DeflateDecoder::new(Cursor::new(saved).chain(probe.reader)),
                        zlib_error: Some(err),
                    };
                }
                State::Raw {
                    decoder,
                    zlib_error,
                } => {
                    let result = ready!(Pin::new(decoder).poll_read(cx, buf));
                    // Prefer the original decoder error if both formats fail
                    // before output. Source errors always take precedence.
                    if let Some(original) = zlib_error.take()
                        && let Err(err) = &result
                        && err.raw_os_error().is_none()
                    {
                        return Poll::Ready(Err(original));
                    }
                    return Poll::Ready(result);
                }
                State::Detect {
                    reader,
                    header,
                    filled,
                } => {
                    let input = reader.as_mut().expect("reader present during detection");
                    while *filled < header.len() {
                        let mut prefix = ReadBuf::new(&mut header[*filled..]);
                        ready!(input.as_mut().poll_read(cx, &mut prefix))?;
                        if prefix.filled().is_empty() {
                            return Poll::Ready(if *filled == 0 {
                                Ok(())
                            } else {
                                // Match the flate decoder's incomplete-stream
                                // error so strict mode rejects a partial prefix.
                                Err(io::Error::other("incomplete deflate prefix"))
                            });
                        }
                        *filled += prefix.filled().len();
                    }

                    // RFC 1950 §2.2: DEFLATE, window <= 32 KiB and a valid FCHECK.
                    let [cmf, _] = *header;
                    let wrapped = cmf & 0x0f == 8
                        && cmf >> 4 <= 7
                        && u16::from_be_bytes(*header).is_multiple_of(31);
                    let reader = reader.take().expect("reader present during detection");
                    let prefix = Prefix::from(*header);
                    *this = if wrapped {
                        let probe = Probe {
                            reader,
                            saved: Some(prefix),
                            consumed: 2,
                        };
                        State::Zlib(Some(ZlibDecoder::new(Cursor::new(*header).chain(probe))))
                    } else {
                        State::Raw {
                            decoder: DeflateDecoder::new(Cursor::new(prefix).chain(reader)),
                            zlib_error: None,
                        }
                    };
                }
            }
        }
    }
}
