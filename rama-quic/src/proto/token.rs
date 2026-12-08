use std::{
    mem::size_of,
    net::{IpAddr, SocketAddr},
};

use rama_core::bytes::{Buf, BufMut, Bytes};
use rama_crypto::hmac::HmacSha2;
use rama_net::address::{SocketAddress, SocketAddressV6};
use rand::{Rng, RngExt};

use crate::proto::{Duration, ServerConfig, SystemTime, UNIX_EPOCH, crypto::HandshakeTokenKey};
use rama_quic_proto::{
    ConnectionId, RESET_TOKEN_SIZE, ResetToken, Version,
    coding::{BufExt, BufMutExt},
    crypto::CryptoError,
    packet::InitialHeader,
};

pub(crate) fn bounded_token(token: &[u8]) -> Option<Bytes> {
    // A token that cannot fit any UDP payload cannot be reused in an Initial.
    (token.len() <= usize::from(crate::proto::MAX_UDP_PAYLOAD))
        .then(|| Bytes::copy_from_slice(token))
}

/// An address-validation token a client keeps for its next connection to the same server,
/// with what it needs to know about the connection that issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredToken {
    pub(crate) token: Bytes,
    /// When the token arrived, by the client's clock.
    pub(crate) received: SystemTime,
    /// Whether the issuing server sent `grease_quic_bit` (RFC 9287 §3.1).
    pub(crate) peer_greases_quic_bit: bool,
}

impl StoredToken {
    /// A token received at `received` from a server that did not grease the QUIC bit.
    #[must_use]
    pub fn new(token: Bytes, received: SystemTime) -> Self {
        Self {
            token,
            received,
            peer_greases_quic_bit: false,
        }
    }

    /// The token as it goes in the next Initial packet.
    #[must_use]
    pub fn token(&self) -> &Bytes {
        &self.token
    }

    /// When the token arrived, by the client's clock.
    #[must_use]
    pub fn received(&self) -> SystemTime {
        self.received
    }

    /// Whether the issuing server sent `grease_quic_bit`.
    #[must_use]
    pub fn peer_greases_quic_bit(&self) -> bool {
        self.peer_greases_quic_bit
    }

    rama_utils::macros::generate_set_and_with! {
        /// Whether the issuing server sent `grease_quic_bit` (RFC 9287 §3.1).
        pub fn peer_greasing_quic_bit(mut self, greases: bool) -> Self {
            self.peer_greases_quic_bit = greases;
            self
        }
    }

    /// RFC 9287 §3.1: a client may clear the QUIC bit before it has the server's parameters
    /// only with a token received less than seven days ago from a server that greased.
    pub(crate) fn allows_early_quic_bit_grease(&self, now: SystemTime) -> bool {
        const WINDOW: Duration = Duration::from_secs(604_800);
        self.peer_greases_quic_bit
            && now
                .duration_since(self.received)
                .is_ok_and(|age| age < WINDOW)
    }
}

/// Responsible for limiting clients' ability to reuse validation tokens
///
/// [_RFC 9000 § 8.1.4:_](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.4)
///
/// > Attackers could replay tokens to use servers as amplifiers in DDoS attacks. To protect
/// > against such attacks, servers MUST ensure that replay of tokens is prevented or limited.
/// > Servers SHOULD ensure that tokens sent in Retry packets are only accepted for a short time,
/// > as they are returned immediately by clients. Tokens that are provided in NEW_TOKEN frames
/// > (Section 19.7) need to be valid for longer but SHOULD NOT be accepted multiple times.
/// > Servers are encouraged to allow tokens to be used only once, if possible; tokens MAY include
/// > additional information about clients to further narrow applicability or reuse.
///
/// `TokenLog` pertains only to tokens provided in NEW_TOKEN frames.
pub trait TokenLog: Send + Sync {
    /// Record that the token was used and, ideally, return a token reuse error if the token may
    /// have been already used previously
    ///
    /// False negatives and false positives are both permissible. Called when a client uses an
    /// address validation token.
    ///
    /// Parameters:
    /// - `nonce`: A server-generated random unique value for the token.
    /// - `issued`: The time the server issued the token.
    /// - `lifetime`: The expiration time of address validation tokens sent via NEW_TOKEN frames,
    ///   as configured by [`ValidationTokenConfig::set_lifetime`][1].
    ///
    /// [1]: crate::proto::ValidationTokenConfig::set_lifetime
    ///
    /// ## Security & Performance
    ///
    /// To the extent that it is possible to repeatedly trigger false negatives (returning `Ok` for
    /// a token which has been reused), an attacker could use the server to perform [amplification
    /// attacks][2]. The QUIC specification requires that this be limited, if not prevented fully.
    ///
    /// A false positive (returning `Err` for a token which has never been used) is not a security
    /// vulnerability; it is permissible for a `TokenLog` to always return `Err`. A false positive
    /// causes the token to be ignored, which may cause the transmission of some 0.5-RTT data to be
    /// delayed until the handshake completes, if a sufficient amount of 0.5-RTT data it sent.
    ///
    /// [2]: https://en.wikipedia.org/wiki/Denial-of-service_attack#Amplification
    fn check_and_insert(
        &self,
        nonce: u128,
        issued: SystemTime,
        lifetime: Duration,
    ) -> Result<(), TokenReuseError>;
}

rama_utils::macros::error::static_str_error! {
    #[doc = "validation token may have been reused"]
    pub struct TokenReuseError;
}

/// Null implementation of [`TokenLog`], which never accepts tokens
pub struct NoneTokenLog;

impl TokenLog for NoneTokenLog {
    fn check_and_insert(&self, _: u128, _: SystemTime, _: Duration) -> Result<(), TokenReuseError> {
        Err(TokenReuseError::new())
    }
}

/// Responsible for storing validation tokens received from servers and retrieving them for use in
/// subsequent connections
pub trait TokenStore: Send + Sync {
    /// Potentially store a token for later one-time use
    ///
    /// Called when a NEW_TOKEN frame is received from the server. `version` is the QUIC
    /// version of the connection that received it: a token is only valid for a connection in
    /// the same version (RFC 9369 §5).
    fn insert(&self, server_name: &str, version: Version, token: StoredToken);

    /// Try to find and take a token that was stored with the given server name and version
    ///
    /// The same token must never be returned from `take` twice, as doing so can be used to
    /// de-anonymize a client's traffic. A token stored under another version must not be
    /// returned either.
    ///
    /// Called when trying to connect to a server. It is always ok for this to return `None`.
    fn take(&self, server_name: &str, version: Version) -> Option<StoredToken>;
}

/// Null implementation of [`TokenStore`], which does not store any tokens
pub struct NoneTokenStore;

impl TokenStore for NoneTokenStore {
    fn insert(&self, _: &str, _: Version, _: StoredToken) {}
    fn take(&self, _: &str, _: Version) -> Option<StoredToken> {
        None
    }
}

/// What an encrypted Retry token proves the peer can receive on. A tunnel
/// binding belongs to one endpoint, even if several share a token key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryBinding {
    Network(SocketAddress),
    Association(u128),
}

impl RetryBinding {
    #[inline]
    fn matches_token(self, address: Self, version: Version, received: Version) -> bool {
        self == address && self.is_resolved() && version == received
    }

    #[inline]
    fn matches_validation_binding(
        self,
        address: SocketAddress,
        version: Version,
        received: Version,
    ) -> bool {
        matches!(self, Self::Network(remote) if validation_address(remote) == address)
            && !address.needs_interface_zone()
            && version == received
    }

    pub(crate) fn is_resolved(self) -> bool {
        match self {
            Self::Network(address) => !super::unresolved_scope(address),
            Self::Association(_) => true,
        }
    }
}

impl From<SocketAddr> for RetryBinding {
    fn from(address: SocketAddr) -> Self {
        Self::Network(address.into())
    }
}

/// State in an `Incoming` determined by a token or lack thereof
#[derive(Debug)]
pub(crate) struct IncomingToken {
    pub(crate) retry_src_cid: Option<ConnectionId>,
    pub(crate) orig_dst_cid: ConnectionId,
    pub(crate) validated: bool,
}

impl IncomingToken {
    /// Construct for an `Incoming` given the first packet header, or error if the connection
    /// cannot be established
    pub(crate) fn from_header(
        header: &InitialHeader,
        server_config: &ServerConfig,
        binding: impl Into<RetryBinding>,
    ) -> Result<Self, InvalidRetryTokenError> {
        let unvalidated = Self {
            retry_src_cid: None,
            orig_dst_cid: header.dst_cid,
            validated: false,
        };

        // Decode token or short-circuit
        let binding = binding.into();
        if header.token.is_empty() {
            return Ok(unvalidated);
        }

        // In cases where a token cannot be decrypted/decoded, we must allow for the possibility
        // that this is caused not by client malfeasance, but by the token having been generated by
        // an incompatible endpoint, e.g. a different version or a neighbor behind the same load
        // balancer. In such cases we proceed as if there was no token.
        //
        // [_RFC 9000 § 8.1.3:_](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3-10)
        //
        // > If the token is invalid, then the server SHOULD proceed as if the client did not have
        // > a validated address, including potentially sending a Retry packet.
        let Some(retry) = Token::decode(&*server_config.token_key, &header.token) else {
            return Ok(unvalidated);
        };

        // Validate token, then convert into Self
        match retry.payload {
            TokenPayload::Retry {
                address,
                orig_dst_cid,
                issued,
                version,
            } => {
                // The Initial carrying a Retry token keeps the Retry's version (RFC 9369 §4.1).
                if !binding.matches_token(address, version, header.version.version()) {
                    return Err(InvalidRetryTokenError);
                }
                // An expiry the clock cannot represent cannot validate the token.
                if issued
                    .checked_add(server_config.retry_token_lifetime)
                    .is_none_or(|expiry| expiry < server_config.time_source.now())
                {
                    return Err(InvalidRetryTokenError);
                }

                Ok(Self {
                    retry_src_cid: Some(header.dst_cid),
                    orig_dst_cid,
                    validated: true,
                })
            }
            TokenPayload::Validation {
                address,
                issued,
                version,
            } => {
                // A token belongs to the version of the connection that issued it
                // (RFC 9369 §5); one from another version leaves the address unvalidated.
                if !binding.matches_validation_binding(address, version, header.version.version()) {
                    return Ok(unvalidated);
                }
                if issued
                    .checked_add(server_config.validation_token.lifetime)
                    .is_none_or(|expiry| expiry < server_config.time_source.now())
                {
                    return Ok(unvalidated);
                }
                if server_config
                    .validation_token
                    .log
                    .check_and_insert(retry.nonce, issued, server_config.validation_token.lifetime)
                    .is_err()
                {
                    return Ok(unvalidated);
                }

                Ok(Self {
                    retry_src_cid: None,
                    orig_dst_cid: header.dst_cid,
                    validated: true,
                })
            }
        }
    }
}

/// Error for a token being unambiguously from a Retry packet, and not valid
///
/// The connection cannot be established.
#[derive(Debug)]
pub(crate) struct InvalidRetryTokenError;

/// Retry or validation token
pub(crate) struct Token {
    /// Content that is encrypted from the client
    pub(crate) payload: TokenPayload,
    /// Randomly generated value, which must be unique, and is visible to the client
    nonce: u128,
}

impl Token {
    /// Construct with newly sampled randomness
    pub(crate) fn new(payload: TokenPayload, rng: &mut impl Rng) -> Self {
        Self {
            nonce: rng.random(),
            payload,
        }
    }

    /// Encode and encrypt
    ///
    /// Fails when the token key's provider cannot derive or seal with the per-token key.
    pub(crate) fn encode(&self, key: &dyn HandshakeTokenKey) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::new();

        // Encode payload
        match self.payload {
            TokenPayload::Retry {
                address,
                orig_dst_cid,
                issued,
                version,
            } => {
                buf.put_u8(TokenType::Retry as u8);
                match address {
                    RetryBinding::Network(address) => encode_addr(&mut buf, address),
                    RetryBinding::Association(id) => {
                        buf.put_u8(2);
                        buf.put_u128(id);
                    }
                }
                orig_dst_cid.encode_long(&mut buf);
                encode_unix_secs(&mut buf, issued);
                buf.put_u32(version.as_u32());
            }
            TokenPayload::Validation {
                address,
                issued,
                version,
            } => {
                buf.put_u8(TokenType::Validation as u8);
                encode_ip(&mut buf, address.ip_addr());
                encode_unix_secs(&mut buf, issued);
                buf.put_u32(version.as_u32());
                if address.has_scope() {
                    buf.put_u32(address.scope_id());
                }
            }
        }

        // Encrypt
        let aead_key = key.aead_from_hkdf(&self.nonce.to_le_bytes())?;
        aead_key.seal(&mut buf, &[])?;
        buf.extend(&self.nonce.to_le_bytes());

        Ok(buf)
    }

    /// Decode and decrypt
    fn decode(key: &dyn HandshakeTokenKey, raw_token_bytes: &[u8]) -> Option<Self> {
        // Decrypt: the nonce is the 16-byte tail; anything shorter is not a token.
        let (sealed_token, nonce_bytes) =
            raw_token_bytes.split_last_chunk::<{ size_of::<u128>() }>()?;
        let nonce = u128::from_le_bytes(*nonce_bytes);

        let aead_key = key.aead_from_hkdf(nonce_bytes).ok()?;
        let mut sealed_token = sealed_token.to_vec();
        let data = aead_key.open(&mut sealed_token, &[]).ok()?;

        // Decode payload
        let mut reader = &data[..];
        let payload = match TokenType::from_byte((&mut reader).get::<u8>().ok()?)? {
            TokenType::Retry => TokenPayload::Retry {
                address: if reader.first() == Some(&2) {
                    reader.advance(1);
                    if reader.remaining() < 16 {
                        return None;
                    }
                    RetryBinding::Association(reader.get_u128())
                } else {
                    RetryBinding::Network(decode_addr(&mut reader)?)
                },
                orig_dst_cid: ConnectionId::decode_long(&mut reader)?,
                issued: decode_unix_secs(&mut reader)?,
                version: decode_version(&mut reader)?,
            },
            TokenType::Validation => {
                let ip = decode_ip(&mut reader)?;
                let issued = decode_unix_secs(&mut reader)?;
                let version = decode_version(&mut reader)?;
                let address = SocketAddress::new(ip, 0);
                let address = if address.is_scope_dependent() && !reader.is_empty() {
                    address.with_ipv6_scope_id((&mut reader).get().ok()?)
                } else {
                    address
                };
                TokenPayload::Validation {
                    address,
                    issued,
                    version,
                }
            }
        };

        if !reader.is_empty() {
            // Consider extra bytes a decoding error (it may be from an incompatible endpoint)
            return None;
        }

        Some(Self { nonce, payload })
    }
}

/// Content of a [`Token`] that is encrypted from the client
pub(crate) enum TokenPayload {
    /// Token originating from a Retry packet
    Retry {
        /// The client's address
        address: RetryBinding,
        /// The destination connection ID set in the very first packet from the client
        orig_dst_cid: ConnectionId,
        /// The time at which this token was issued
        issued: SystemTime,
        /// The version of the Initial the Retry answered (RFC 9369 §4.1)
        version: Version,
    },
    /// Token originating from a NEW_TOKEN frame
    Validation {
        /// The client's IP and zone (its port may change between sessions).
        address: SocketAddress,
        /// The time at which this token was issued
        issued: SystemTime,
        /// The negotiated version of the connection that issued it (RFC 9369 §5)
        version: Version,
    },
}

/// Variant tag for a [`TokenPayload`]
#[derive(Copy, Clone)]
#[repr(u8)]
enum TokenType {
    Retry = 0,
    Validation = 1,
}

impl TokenType {
    fn from_byte(n: u8) -> Option<Self> {
        [Self::Retry, Self::Validation]
            .into_iter()
            .find(|ty| *ty as u8 == n)
    }
}

pub(crate) fn validation_address(address: SocketAddress) -> SocketAddress {
    if let SocketAddress::V6(mut native) = address
        && native.is_scope_dependent()
    {
        native.port = 0;
        native.flow_info = 0;
        native.into()
    } else {
        SocketAddress::new(address.ip_addr(), 0)
    }
}

fn encode_addr(buf: &mut Vec<u8>, address: SocketAddress) {
    if let SocketAddress::V6(address) = address
        && address.identity_scope() != 0
    {
        buf.put_u8(3);
        buf.put_slice(&address.ip.octets());
        buf.put_u16(address.port);
        buf.put_u32(address.scope_id);
    } else {
        encode_ip(buf, address.ip_addr());
        buf.put_u16(address.port());
    }
}

fn decode_addr(buf: &mut &[u8]) -> Option<SocketAddress> {
    if buf.first() == Some(&3) {
        buf.advance(1);
        let ip = buf.get().ok()?;
        let port = buf.get().ok()?;
        let scope_id = buf.get().ok()?;
        return Some(SocketAddressV6::new(ip, port, 0, scope_id).into());
    }
    let ip = decode_ip(buf)?;
    let port = buf.get().ok()?;
    Some(SocketAddress::new(ip, port))
}

fn encode_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(x) => {
            buf.put_u8(0);
            buf.put_slice(&x.octets());
        }
        IpAddr::V6(x) => {
            buf.put_u8(1);
            buf.put_slice(&x.octets());
        }
    }
}

fn decode_ip<B: Buf>(buf: &mut B) -> Option<IpAddr> {
    match buf.get::<u8>().ok()? {
        0 => buf.get().ok().map(IpAddr::V4),
        1 => buf.get().ok().map(IpAddr::V6),
        _ => None,
    }
}

fn decode_version<B: Buf>(buf: &mut B) -> Option<Version> {
    (buf.remaining() >= 4).then(|| Version::from_u32(buf.get_u32()))
}

fn encode_unix_secs(buf: &mut Vec<u8>, time: SystemTime) {
    buf.write::<u64>(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
}

fn decode_unix_secs<B: Buf>(buf: &mut B) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(buf.get::<u64>().ok()?))
}

/// Derive the stateless reset token for `id` from the endpoint's reset key (RFC 9000 §10.3).
pub(crate) fn reset_token(key: &HmacSha2, id: ConnectionId) -> ResetToken {
    let mut signature = vec![0; key.signature_len()];
    key.sign(&id, &mut signature);
    let mut result = [0; RESET_TOKEN_SIZE];
    result.copy_from_slice(&signature[..RESET_TOKEN_SIZE]);
    result.into()
}

#[cfg(test)]
#[cfg(any(feature = "boring", feature = "aws-lc", feature = "ring"))]
mod test {
    use super::*;
    use crate::proto::{
        Duration, UNIX_EPOCH,
        cid_generator::{ConnectionIdGenerator, RandomConnectionIdGenerator},
    };
    use rama_quic_proto::ConnectionId;
    use std::net::Ipv6Addr;

    /// A timestamp is read from a token this endpoint sealed, but a malformed or hostile one must
    /// still not overflow the clock.
    #[test]
    fn an_unrepresentable_issue_time_is_no_time() {
        assert_eq!(decode_unix_secs(&mut &u64::MAX.to_be_bytes()[..]), None);
        assert_eq!(
            decode_unix_secs(&mut &7_u64.to_be_bytes()[..]),
            Some(UNIX_EPOCH + Duration::from_secs(7))
        );
    }

    fn token_round_trip(payload: TokenPayload) -> TokenPayload {
        let rng = &mut rand::rng();
        let token = Token::new(payload, rng);
        let mut master_key = [0; 64];
        rng.fill_bytes(&mut master_key);
        let prk = crate::AddressTokenKey::try_from_bytes(&master_key)
            .unwrap()
            .into_key();
        let encoded = token.encode(&*prk).unwrap();
        let decoded = Token::decode(&*prk, &encoded).expect("token didn't decrypt / decode");
        assert_eq!(token.nonce, decoded.nonce);
        decoded.payload
    }

    /// Known-answer test against an independent HMAC-SHA256 implementation (Python `hmac`):
    /// the reset token is the first 16 bytes of HMAC-SHA256(key, cid).
    #[test]
    fn reset_tokens_are_the_hmac_prefix_and_differ_per_key_and_cid() {
        let key_bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
        let other_key_bytes: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let key = hkdf_free_hmac(&key_bytes);
        let other_key = hkdf_free_hmac(&other_key_bytes);
        let cid = ConnectionId::new(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
        let other_cid = ConnectionId::new(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x03]);

        // Expected values computed with Python's `hmac.new(key, cid, hashlib.sha256)`.
        const KEY_CID: [u8; 16] = [
            0xc2, 0x49, 0x21, 0xe6, 0xfe, 0xbf, 0x88, 0x04, 0x48, 0xcd, 0x52, 0x22, 0x00, 0x27,
            0x98, 0xe6,
        ];
        const KEY_OTHER_CID: [u8; 16] = [
            0x9a, 0x0a, 0x98, 0xc5, 0x5c, 0x52, 0x7a, 0x42, 0xc9, 0xae, 0x39, 0x83, 0x85, 0x23,
            0xf2, 0x38,
        ];
        const OTHER_KEY_CID: [u8; 16] = [
            0xc5, 0xf7, 0x14, 0xcc, 0x23, 0x28, 0x46, 0x1c, 0x20, 0x65, 0x56, 0x9b, 0x9d, 0x5a,
            0x23, 0xa7,
        ];
        let token = reset_token(&key, cid);
        assert_eq!(
            &token[..],
            &KEY_CID[..],
            "independent HMAC-SHA256(key, cid) prefix"
        );
        assert_eq!(&reset_token(&key, other_cid)[..], &KEY_OTHER_CID[..]);
        assert_eq!(&reset_token(&other_key, cid)[..], &OTHER_KEY_CID[..]);
        // Equality follows the bytes, not the identity of the value.
        assert_eq!(token, reset_token(&key, cid));
        assert_ne!(token, reset_token(&key, other_cid));
        assert_ne!(token, reset_token(&other_key, cid));
        let mut flipped = [0u8; RESET_TOKEN_SIZE];
        flipped.copy_from_slice(&token);
        flipped[15] ^= 0x80;
        assert_ne!(token, ResetToken::from(flipped));
        assert_eq!(token.to_string(), "c24921e6febf880448cd5222002798e6");
    }

    fn hkdf_free_hmac(seed: &[u8; 32]) -> HmacSha2 {
        HmacSha2::new_256(seed)
    }

    #[test]
    fn truncated_or_corrupt_tokens_decode_to_none() {
        let rng = &mut rand::rng();
        let mut master_key = [0; 64];
        rng.fill_bytes(&mut master_key);
        let prk = crate::AddressTokenKey::try_from_bytes(&master_key)
            .unwrap()
            .into_key();
        let token = Token::new(
            TokenPayload::Validation {
                address: SocketAddress::local_ipv4(0),
                issued: crate::proto::UNIX_EPOCH,
                version: Version::V1,
            },
            rng,
        );
        let encoded = token.encode(&*prk).unwrap();
        // Shorter than the 16-byte nonce tail, exactly the tail, and every truncation.
        for len in 0..encoded.len() {
            assert!(
                Token::decode(&*prk, &encoded[..len]).is_none(),
                "{len} of {} bytes must not decode",
                encoded.len()
            );
        }
        assert!(Token::decode(&*prk, &[]).is_none());
        // One flipped bit anywhere fails authentication or the nonce derivation.
        for i in 0..encoded.len() {
            let mut corrupt = encoded.clone();
            corrupt[i] ^= 0x01;
            assert!(Token::decode(&*prk, &corrupt).is_none(), "bit flip at {i}");
        }
        // Trailing bytes after a valid token are a decoding error.
        let mut extended = encoded.clone();
        extended.push(0);
        assert!(Token::decode(&*prk, &extended).is_none());
        assert!(Token::decode(&*prk, &encoded).is_some());
    }

    #[test]
    fn retry_token_sanity() {
        let address_1 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 4433);
        let orig_dst_cid_1 = RandomConnectionIdGenerator::of_max_size().generate_cid();
        let issued_1 = UNIX_EPOCH + Duration::from_secs(42); // Fractional seconds would be lost
        let payload_1 = TokenPayload::Retry {
            address: address_1.into(),
            orig_dst_cid: orig_dst_cid_1,
            issued: issued_1,
            version: Version::V2,
        };
        let TokenPayload::Retry {
            address: address_2,
            orig_dst_cid: orig_dst_cid_2,
            issued: issued_2,
            version: version_2,
        } = token_round_trip(payload_1)
        else {
            panic!("token decoded as wrong variant");
        };

        assert_eq!(RetryBinding::from(address_1), address_2);
        assert_eq!(orig_dst_cid_1, orig_dst_cid_2);
        assert_eq!(issued_1, issued_2);
        assert_eq!(version_2, Version::V2);
    }

    #[test]
    fn scoped_retry_round_trip_checks_the_link_and_ignores_flow_information() {
        let ip = "fe80::1".parse().unwrap();
        let original = SocketAddressV6::new(ip, 4433, 7, 3);
        let token = token_round_trip(TokenPayload::Retry {
            address: RetryBinding::Network(original.into()),
            orig_dst_cid: ConnectionId::new(&[1, 2, 3]),
            issued: UNIX_EPOCH + Duration::from_secs(42),
            version: Version::V1,
        });
        let TokenPayload::Retry {
            address: RetryBinding::Network(decoded),
            ..
        } = token
        else {
            panic!("expected a network Retry token");
        };
        let observed = SocketAddressV6 {
            flow_info: 8,
            ..original
        };
        let other_link = SocketAddressV6 {
            scope_id: 4,
            ..observed
        };
        assert_eq!(
            RetryBinding::Network(decoded),
            RetryBinding::Network(observed.into())
        );
        assert_ne!(
            RetryBinding::Network(decoded),
            RetryBinding::Network(other_link.into())
        );
        assert_eq!(decoded.flow_info(), 0);
    }

    #[test]
    fn validation_token_retains_an_explicit_non_interface_zone() {
        let address: SocketAddress = "[ff05::1%4]:4433".parse().unwrap();
        let TokenPayload::Validation {
            address: decoded, ..
        } = token_round_trip(TokenPayload::Validation {
            address: validation_address(address),
            issued: UNIX_EPOCH,
            version: Version::V1,
        })
        else {
            panic!("expected a validation token");
        };
        assert_eq!(decoded, address.with_port(0));
    }

    #[test]
    fn validation_token_sanity() {
        let ip_1 = "[fe80::1%4]:0".parse().unwrap();
        let issued_1 = UNIX_EPOCH + Duration::from_secs(42); // Fractional seconds would be lost

        let payload_1 = TokenPayload::Validation {
            address: ip_1,
            issued: issued_1,
            version: Version::V2,
        };
        let TokenPayload::Validation {
            address: ip_2,
            issued: issued_2,
            version: version_2,
        } = token_round_trip(payload_1)
        else {
            panic!("token decoded as wrong variant");
        };

        assert_eq!(ip_1, ip_2);
        assert_eq!(issued_1, issued_2);
        assert_eq!(version_2, Version::V2);
    }

    #[test]
    fn invalid_token_returns_err() {
        let rng = &mut rand::rng();

        let mut master_key = [0; 64];
        rng.fill_bytes(&mut master_key);

        let prk = crate::AddressTokenKey::try_from_bytes(&master_key)
            .unwrap()
            .into_key();

        let mut invalid_token = Vec::new();

        let mut random_data = [0; 32];
        rand::rng().fill_bytes(&mut random_data);
        invalid_token.put_slice(&random_data);

        // Assert: garbage sealed data returns err
        assert!(Token::decode(&*prk, &invalid_token).is_none());
    }
}
