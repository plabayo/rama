//! Client implementation of the SOCKS5 Protocol [RFC 1928]
//! and username-password protocol extension [RFC 1929].
//!
//! [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
//! [RFC 1929]: https://datatracker.ietf.org/doc/html/rfc1929

use std::net::IpAddr;

use super::{
    Command, ProtocolError, ProtocolVersion, SocksMethod, UsernamePasswordSubnegotiationVersion,
    common::{authority_length, read_authority, write_authority_to_buf},
};
use rama_core::bytes::{BufMut, BytesMut};
use rama_core::error::ErrorExt;
use rama_core::telemetry::tracing;
use rama_net::{address::HostWithPort, user};
use rama_utils::collections::smallvec::SmallVec;
use rama_utils::str::{NonEmptyStr, arcstr::ArcStr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq)]
/// The client connects to the server, and sends a header which
/// contains the protocol version desired and SOCKS methods supported by the client.
///
/// ```plain
/// +-----+----------+----------+
/// | VER | NMETHODS | METHODS  |
/// +-----+----------+----------+
/// |  1  |    1     | 1 to 255 |
/// +-----+----------+----------|
/// ```
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc1928>
pub struct Header {
    pub version: ProtocolVersion,
    pub methods: SmallVec<SocksMethod, 2>,
}

impl Header {
    pub fn new(methods: impl Into<SmallVec<SocksMethod, 2>>) -> Self {
        Self {
            version: ProtocolVersion::Socks5,
            methods: methods.into(),
        }
    }

    /// Read the client [`Header`], decoded from binary format as specified by [RFC 1928] from the reader.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub async fn read_from<R>(r: &mut R) -> Result<Self, ProtocolError>
    where
        R: AsyncRead + Unpin,
    {
        let byte = r.read_u8().await?;
        let version = ProtocolVersion::try_from(byte)
            .map_err(|_unknown| ProtocolError::UnexpectedByte { pos: 0, byte })?;

        let mlen = r.read_u8().await?;
        let methods = match mlen {
            0 => {
                return Err(ProtocolError::UnexpectedByte { pos: 1, byte: mlen });
            }
            1 => {
                let method: SocksMethod = r.read_u8().await?.into();
                SmallVec::from([method])
            }
            2 => {
                let m1: SocksMethod = r.read_u8().await?.into();
                let m2: SocksMethod = r.read_u8().await?.into();
                SmallVec::from([m1, m2])
            }
            n => {
                let mut slice = vec![0; n as usize];
                r.read_exact(&mut slice).await?;
                let mut methods = SmallVec::with_capacity(n as usize);
                for method in slice {
                    methods.push(method.into());
                }
                methods
            }
        };

        Ok(Self { version, methods })
    }

    /// Write the client [`Header`] in binary format as specified by [RFC 1928] into the writer.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub async fn write_to<W>(&self, w: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        let n = self.serialized_len();
        if n == 3 {
            tracing::trace!("write socks5 client header w/ 1 method: on stack (w={n})");
            let mut buf = [0u8; 3];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..]).await
        } else if n == 4 {
            tracing::trace!("write socks5 client header w/ 2 methods: on stack (w={n})");
            let mut buf = [0u8; 4];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..]).await
        } else if n == 5 {
            tracing::trace!("write socks5 client header w/ 3 methods: on stack (w={n})");
            let mut buf = [0u8; 5];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..]).await
        } else {
            tracing::trace!("write socks5 client header w/ > 3 methods: on heap (w={n})",);
            let mut buf = BytesMut::with_capacity(n);
            self.write_to_buf(&mut buf)?;
            w.write_all(&buf).await
        }
    }

    /// Write the client [`Header`] in binary format as specified by [RFC 1928] into the buffer.
    ///
    /// Fails without writing when there are no methods or more than 255 of them.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<(), std::io::Error> {
        let count = u8_length(self.methods.len(), "SOCKS5 header needs 1 to 255 methods")?;
        buf.put_u8(self.version.into());
        buf.put_u8(count);
        for method in self.methods.iter().copied() {
            buf.put_u8(method.into());
        }
        Ok(())
    }

    fn serialized_len(&self) -> usize {
        1 + 1 + self.methods.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// The SOCKS request sent by the client.
///
/// Once the method-dependent subnegotiation has completed, the client
/// sends the request details. If the negotiated method includes
/// encapsulation for purposes of integrity checking and/or
/// confidentiality, these requests MUST be encapsulated in the method-
/// dependent encapsulation.
///
/// The SOCKS request is formed as follows:
///
/// ```plain
/// +----+-----+-------+------+----------+----------+
/// |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
/// +----+-----+-------+------+----------+----------+
/// | 1  |  1  | X'00' |  1   | Variable |    2     |
/// +----+-----+-------+------+----------+----------+
/// ```
///
/// The SOCKS server will typically evaluate the request based on source
/// and destination addresses, and return one or more reply messages, as
/// appropriate for the request type.
pub struct Request {
    pub version: ProtocolVersion,
    pub command: Command,
    pub destination: HostWithPort,
}

impl Request {
    /// Read the client [`Request`], decoded from binary format as specified by [RFC 1928] from the reader.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub async fn read_from<R>(r: &mut R) -> Result<Self, ProtocolError>
    where
        R: AsyncRead + Unpin,
    {
        let byte = r.read_u8().await?;
        let version = ProtocolVersion::try_from(byte)
            .map_err(|_unknown| ProtocolError::UnexpectedByte { pos: 0, byte })?;

        let command: Command = r.read_u8().await?.into();

        let rsv = r.read_u8().await?;
        if rsv != 0 {
            return Err(ProtocolError::UnexpectedByte { pos: 2, byte: rsv });
        }

        let destination = read_authority(r).await?;

        Ok(Self {
            version,
            command,
            destination,
        })
    }

    /// Write the client [`Request`] in binary format as specified by [RFC 1928] into the writer.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub async fn write_to<W>(&self, w: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        let self_ref = RequestRef {
            version: self.version,
            command: self.command,
            destination: &self.destination,
        };
        self_ref.write_to(w).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// The SOCKS request sent by the client.
///
/// Reference (write-only) version of [`Request`],
/// see the latter for more information.
pub struct RequestRef<'a> {
    pub version: ProtocolVersion,
    pub command: Command,
    pub destination: &'a HostWithPort,
}

impl PartialEq<Request> for RequestRef<'_> {
    fn eq(&self, other: &Request) -> bool {
        let Self {
            version,
            command,
            destination,
        } = self;
        let Request {
            version: other_version,
            command: other_command,
            destination: other_destination,
        } = other;
        version == other_version && command == other_command && destination.eq(&other_destination)
    }
}

impl PartialEq<RequestRef<'_>> for Request {
    #[inline]
    fn eq(&self, other: &RequestRef<'_>) -> bool {
        other == self
    }
}

impl<'a> RequestRef<'a> {
    #[must_use]
    pub fn new(command: Command, destination: &'a HostWithPort) -> Self {
        Self {
            version: ProtocolVersion::Socks5,
            command,
            destination,
        }
    }
}

impl RequestRef<'_> {
    /// Write the client [`Request`] in binary format as specified by [RFC 1928] into the writer.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub async fn write_to<W>(&self, w: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        let n = self.serialized_len();

        // Try IP first (cheap path — fixed-size buffer). Fall through
        // to the domain-name path (variable length, sized via `n`).
        // `try_as_ip` / `try_as_domain` bridge `Uninterpreted` for us;
        // hosts that promote to neither error at write time inside
        // `write_authority_to_buf`.
        if let Ok(ip) = self.destination.host.try_as_ip() {
            return match ip {
                IpAddr::V4(_) => {
                    tracing::trace!("write socks5 client request w/ Ipv4 addr: on stack (w={n})");
                    debug_assert_eq!(4 + 4 + 2, n);
                    let mut buf = [0u8; 10];
                    self.write_to_buf(&mut buf.as_mut_slice())?;
                    w.write_all(&buf[..]).await
                }
                IpAddr::V6(_) => {
                    tracing::trace!("write socks5 client request w/ Ipv6 addr: on stack (w={n})");
                    debug_assert_eq!(4 + 16 + 2, n);
                    let mut buf = [0u8; 22];
                    self.write_to_buf(&mut buf.as_mut_slice())?;
                    w.write_all(&buf[..]).await
                }
            };
        }
        // Domain-name path. `n` already accounts for the actual length.
        const SMALL_LEN: usize = 32 + 1 + 6;
        const MED_LEN: usize = 64 + 1 + 6;

        if n <= SMALL_LEN {
            tracing::trace!("write socks5 client request w/ (small) domain name: on stack (w={n})");
            let mut buf = [0u8; SMALL_LEN];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..n]).await
        } else if n <= MED_LEN {
            tracing::trace!(
                "write socks5 client request w/ (medium) domain name: on stack (w={n})",
            );
            let mut buf = [0u8; MED_LEN];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..n]).await
        } else {
            tracing::trace!("write socks5 client request w/ (large) domain name: on heap (w={n})");
            let mut buf = BytesMut::with_capacity(n);
            self.write_to_buf(&mut buf)?;
            w.write_all(&buf).await
        }
    }

    /// Write the client [`Request`] in binary format as specified by [RFC 1928] into the buffer.
    ///
    /// [RFC 1928]: https://datatracker.ietf.org/doc/html/rfc1928
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<(), std::io::Error> {
        buf.put_u8(self.version.into());
        buf.put_u8(self.command.into());
        buf.put_u8(0 /* RSV */);
        write_authority_to_buf(self.destination, buf)
    }

    fn serialized_len(&self) -> usize {
        4 + authority_length(self.destination)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Initial username-password negotiation starts with the client sending this request.
///
/// Once the SOCKS V5 server has started, and the client has selected the
/// Username/Password Authentication protocol, the Username/Password
/// subnegotiation begins.  This begins with the client producing a
/// Username/Password request:
///
/// ```plain
/// +----+------+----------+------+----------+
/// |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
/// +----+------+----------+------+----------+
/// | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
/// +----+------+----------+------+----------+
/// ```
///
/// The VER field contains the current version of the subnegotiation,
/// which is X'01'. The ULEN field contains the length of the UNAME field
/// that follows. The UNAME field contains the username as known to the
/// source operating system. The PLEN field contains the length of the
/// PASSWD field that follows. The PASSWD field contains the password
/// association with the given UNAME.
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc1929#section-2>
///
/// ## Security Considerations
///
/// Since the request carries the
/// password in cleartext, this subnegotiation is not recommended for
/// environments where "sniffing" is possible and practical.
pub struct UsernamePasswordRequest {
    pub version: UsernamePasswordSubnegotiationVersion,
    pub basic: user::Basic,
}

impl UsernamePasswordRequest {
    /// Create a new [`UsernamePasswordRequest`].
    #[must_use]
    pub fn new(basic: user::Basic) -> Self {
        Self {
            version: UsernamePasswordSubnegotiationVersion::One,
            basic,
        }
    }

    /// Read the client [`UsernamePasswordRequest`], decoded from binary format as specified by [RFC 1929] from the reader.
    ///
    /// [RFC 1929]: https://datatracker.ietf.org/doc/html/rfc1929
    pub async fn read_from<R>(r: &mut R) -> Result<Self, ProtocolError>
    where
        R: AsyncRead + Unpin,
    {
        let byte = r.read_u8().await?;
        let version = UsernamePasswordSubnegotiationVersion::try_from(byte)
            .map_err(|_unknown| ProtocolError::UnexpectedByte { pos: 0, byte })?;

        let username_length = r.read_u8().await?;
        if username_length == 0 {
            return Err(ProtocolError::UnexpectedByte {
                pos: 1,
                byte: username_length,
            });
        }
        let username_length = username_length as usize;

        let mut buffer = [0u8; u8::MAX as usize];

        r.read_exact(&mut buffer[..username_length]).await?;

        // Non-empty by the length check above; the checked constructor costs one comparison.
        let username = NonEmptyStr::try_from(ArcStr::try_from(&buffer[..username_length])?)
            .map_err(ErrorExt::into_box_error)?;

        let password_length = r.read_u8().await?;

        let basic = if password_length == 0 {
            user::Basic::new_insecure(username)
        } else {
            let password_length = password_length as usize;
            r.read_exact(&mut buffer[..password_length]).await?;

            // Non-empty: this branch has `password_length != 0`.
            let password = NonEmptyStr::try_from(ArcStr::try_from(&buffer[..password_length])?)
                .map_err(ErrorExt::into_box_error)?;

            user::Basic::new(username, password)
        };

        Ok(Self { version, basic })
    }

    /// Write the client [`UsernamePasswordRequest`] in binary format as specified by [RFC 1929] into the writer.
    ///
    /// [RFC 1929]: https://datatracker.ietf.org/doc/html/rfc1929
    pub async fn write_to<W>(&self, w: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        let self_ref = UsernamePasswordRequestRef {
            version: self.version,
            basic: &self.basic,
        };
        self_ref.write_to(w).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Initial username-password negotiation starts with the client sending this request.
///
/// Reference (write-only) version of [`UsernamePasswordRequest`],
/// see the latter for more information.
pub struct UsernamePasswordRequestRef<'a> {
    pub version: UsernamePasswordSubnegotiationVersion,
    pub basic: &'a user::Basic,
}

impl PartialEq<UsernamePasswordRequest> for UsernamePasswordRequestRef<'_> {
    fn eq(&self, other: &UsernamePasswordRequest) -> bool {
        self.version == other.version
            && self.basic.username() == other.basic.username()
            && self.basic.password() == other.basic.password()
    }
}

impl PartialEq<UsernamePasswordRequestRef<'_>> for UsernamePasswordRequest {
    #[inline]
    fn eq(&self, other: &UsernamePasswordRequestRef<'_>) -> bool {
        other == self
    }
}

impl<'a> UsernamePasswordRequestRef<'a> {
    #[must_use]
    pub fn new(basic: &'a user::Basic) -> Self {
        Self {
            version: UsernamePasswordSubnegotiationVersion::One,
            basic,
        }
    }

    /// Write the client [`UsernamePasswordRequest`] in binary format as specified by [RFC 1929] into the writer.
    ///
    /// [RFC 1929]: https://datatracker.ietf.org/doc/html/rfc1929
    pub async fn write_to<W>(&self, w: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        const SMALL_LEN: usize = 3 + 8 + 8;
        const MED_LEN: usize = 3 + 16 + 16;
        const LARGE_LEN: usize = 3 + 32 + 32;

        let n = self.serialized_len();

        if n <= SMALL_LEN {
            tracing::trace!(
                "write socks5 Username/Password request w/ (small) credentials: on stack (w={n})"
            );
            let mut buf = [0u8; SMALL_LEN];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..n]).await
        } else if n <= MED_LEN {
            tracing::trace!(
                "write socks5 Username/Password request w/ (medium) credentials: on stack (w={n})"
            );
            let mut buf = [0u8; MED_LEN];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..n]).await
        } else if n <= LARGE_LEN {
            tracing::trace!(
                "write socks5 Username/Password request w/ (large) credentials: on stack (w={n})"
            );
            let mut buf = [0u8; LARGE_LEN];
            self.write_to_buf(&mut buf.as_mut_slice())?;
            w.write_all(&buf[..n]).await
        } else {
            tracing::trace!(
                "write socks5 Username/Password request w/ (jumbo) credentials: on heap (w={n})"
            );
            let mut buf = BytesMut::with_capacity(n);
            self.write_to_buf(&mut buf)?;
            w.write_all(&buf).await
        }
    }

    /// Write the client [`UsernamePasswordRequest`] in binary format as specified by [RFC 1929] into the buffer.
    ///
    /// Fails without writing when the username or password is longer than 255 bytes.
    ///
    /// [RFC 1929]: https://datatracker.ietf.org/doc/html/rfc1929
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) -> Result<(), std::io::Error> {
        let username = self.basic.username();
        let username_len = u8_length(username.len(), "SOCKS5 username must be 1 to 255 bytes")?;
        let password = self.basic.password().unwrap_or_default();
        // an absent password is written as length 0
        let password_len = if password.is_empty() {
            0
        } else {
            u8_length(password.len(), "SOCKS5 password must be 1 to 255 bytes")?
        };

        buf.put_u8(self.version.into());
        buf.put_u8(username_len);
        buf.put_slice(username.as_bytes());
        buf.put_u8(password_len);
        buf.put_slice(password.as_bytes());
        Ok(())
    }

    fn serialized_len(&self) -> usize {
        3 + self.basic.username().len() + self.basic.password().map(|p| p.len()).unwrap_or_default()
    }
}

/// A `1..=255` length as its one-byte wire prefix, or `InvalidInput` with `msg`.
fn u8_length(len: usize, msg: &'static str) -> Result<u8, std::io::Error> {
    match u8::try_from(len) {
        Ok(len) if len > 0 => Ok(len),
        _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)),
    }
}

#[cfg(test)]
mod tests {
    use rama_net::user::credentials::basic;
    use rama_utils::str::non_empty_str;

    use crate::proto::test_write_read_eq;

    use super::*;

    fn text_of_len(len: usize) -> NonEmptyStr {
        NonEmptyStr::try_from("u".repeat(len)).unwrap()
    }

    #[tokio::test]
    async fn username_password_lengths_past_255_are_refused() {
        for (len, fits) in [(1, true), (255, true), (256, false), (300, false)] {
            for basic in [
                user::Basic::new_insecure(text_of_len(len)),
                user::Basic::new(non_empty_str!("user"), text_of_len(len)),
            ] {
                let request = UsernamePasswordRequest::new(basic);
                let mut wire = Vec::new();
                let written = request.write_to(&mut wire).await;
                assert_eq!(written.is_ok(), fits, "len {len}");
                if fits {
                    let read = UsernamePasswordRequest::read_from(&mut wire.as_slice())
                        .await
                        .unwrap();
                    assert_eq!(read, request, "len {len}");
                }
            }
        }
    }

    #[tokio::test]
    async fn header_with_more_than_255_methods_is_refused() {
        for (count, fits) in [(255, true), (256, false)] {
            let header = Header::new(vec![SocksMethod::NoAuthenticationRequired; count]);
            let mut wire = Vec::new();
            assert_eq!(header.write_to(&mut wire).await.is_ok(), fits, "{count}");
        }
    }

    #[tokio::test]
    async fn test_header_write_read_eq() {
        test_write_read_eq!(
            Header::new(SmallVec::from([SocksMethod::NoAuthenticationRequired])),
            Header,
        );
        test_write_read_eq!(
            Header::new([SocksMethod::NoAuthenticationRequired, SocksMethod::GSSAPI]),
            Header,
        );
    }

    #[tokio::test]
    async fn test_request_write_read_eq() {
        test_write_read_eq!(
            Request {
                version: ProtocolVersion::Socks5,
                command: Command::Connect,
                destination: HostWithPort::local_ipv4(1234)
            },
            Request,
        );

        test_write_read_eq!(
            Request {
                version: ProtocolVersion::Socks5,
                command: Command::Connect,
                destination: HostWithPort::local_ipv6(1450)
            },
            Request,
        );

        test_write_read_eq!(
            RequestRef {
                version: ProtocolVersion::Socks5,
                command: Command::Bind,
                destination: &HostWithPort::example_domain_with_port(1450),
            },
            Request,
        );
    }

    #[tokio::test]
    async fn test_username_password_request_write_read_eq() {
        test_write_read_eq!(
            UsernamePasswordRequest::new(user::Basic::new(
                non_empty_str!("john"),
                non_empty_str!("secret")
            )),
            UsernamePasswordRequest,
        );

        test_write_read_eq!(
            UsernamePasswordRequestRef {
                version: UsernamePasswordSubnegotiationVersion::One,
                basic: &basic!("a", "b"),
            },
            UsernamePasswordRequest,
        );

        test_write_read_eq!(
            UsernamePasswordRequestRef {
                version: UsernamePasswordSubnegotiationVersion::One,
                basic: &user::Basic::new(
                    non_empty_str!("adasdadadadadsadasdasdasdasddada"),
                    non_empty_str!("bdafasdfdasdadasfsfsfdsasdasdsadsadsad"),
                ),
            },
            UsernamePasswordRequest,
        );

        test_write_read_eq!(
            UsernamePasswordRequestRef {
                version: UsernamePasswordSubnegotiationVersion::One,
                basic: &user::Basic::new_insecure(non_empty_str!("a")),
            },
            UsernamePasswordRequest,
        );
    }

    #[tokio::test]
    async fn unknown_bytes_are_rejected_at_their_position() {
        use std::assert_matches;

        assert_matches!(
            Header::read_from(&mut &[4u8, 1, 0][..]).await,
            Err(ProtocolError::UnexpectedByte { pos: 0, byte: 4 })
        );
        assert_matches!(
            Request::read_from(&mut &[4u8, 1, 0, 1, 127, 0, 0, 1, 0, 80][..]).await,
            Err(ProtocolError::UnexpectedByte { pos: 0, byte: 4 })
        );
        assert_matches!(
            Request::read_from(&mut &[5u8, 1, 0, 2, 127, 0, 0, 1, 0, 80][..]).await,
            Err(ProtocolError::UnexpectedByte { pos: 3, byte: 2 })
        );
        assert_matches!(
            UsernamePasswordRequest::read_from(&mut &[5u8, 1, b'u', 1, b'p'][..]).await,
            Err(ProtocolError::UnexpectedByte { pos: 0, byte: 5 })
        );
    }
}
