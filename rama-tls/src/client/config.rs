use std::{
    borrow::Cow,
    hash::{Hash, Hasher},
    sync::Arc,
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use rama_core::{
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    extensions::{Extension, Extensions},
};
use rama_crypto::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use rama_net::{
    address::Domain,
    tls::{AlpnPolicy, ApplicationProtocol, ServerName, TlsAlpn},
};
use rama_utils::{collections::smallvec::SmallVec, macros::generate_set_and_with};

use super::{
    ClientHandshake, DynTlsServerCertChainPolicy, ServerTrustSource, TlsPoolComponent,
    TlsServerTrust, TlsServerTrustAnchors, TlsSessionProfileScope,
};
use crate::{KeyLogIntent, ProtocolVersion, TlsKeyLog, TlsSupportedVersions};

/// A backend agnostic builder for the common TLS configs.
///
/// It holds a set of fine grained config extensions (e.g. [`TlsAlpn`], [`TlsServerVerify`])
/// and exposes typed setters for the settings both TLS backends support.
/// Backend crates add setters for their backend-specific pieces via extension
/// traits (`RustlsClientConfigExt` or `BoringServerConfigExt`).
#[derive(Debug, Default)]
pub struct TlsClientConfig(Extensions);

impl TlsClientConfig {
    generate_set_and_with! {
        /// Configure application protocol agreement for HTTP connections.
        /// Strict mode requires ALPN for HTTP/2 whether selected explicitly or by fallback.
        /// Without an override, explicit HTTP/2 targets may proceed without ALPN;
        /// HTTP/3 requires ALPN. HTTP/1 retains its legacy no-ALPN behavior.
        /// Out-of-band HTTP/3 requires a supporting QUIC TLS backend.
        pub fn alpn_policy(mut self, policy: AlpnPolicy) -> Self {
            self.0.insert(policy);
            self
        }
    }

    generate_set_and_with! {
        /// Select the session offer for new connections. Ticket retention and
        /// reuse of established connections remain independent.
        pub fn client_handshake(mut self, mode: ClientHandshake) -> Self {
            self.0.insert(mode);
            self
        }
    }

    generate_set_and_with! {
        /// Add a stable emulation profile identity to TLS session and connection reuse.
        /// Server identity and the effective security policy remain mandatory.
        pub fn session_profile_scope(mut self, scope: TlsSessionProfileScope) -> Self {
            self.0.insert(scope);
            self
        }
    }

    /// Create an empty config.
    #[must_use]
    pub fn new() -> Self {
        Self(Extensions::new())
    }

    /// Create a default TlsClientConfig that enables:
    /// - ALPN: H2, http1.1
    /// - Keylogger: [`KeyLogIntent::Environment`]
    pub fn default_http() -> Self {
        Self::new()
            .with_alpn_http_auto()
            .with_keylog(KeyLogIntent::Environment)
    }

    /// Transfer this config's pieces onto `extensions` (appending, so they
    /// override existing entries of the same type — newest-wins). Use this to
    /// transfer the tls config to e.g. request extensions
    pub fn write_to(&self, extensions: &Extensions) {
        extensions.extend(&self.0);
    }

    /// Return the configured ALPN offer, if one was set explicitly.
    #[must_use]
    pub fn alpn(&self) -> Option<TlsAlpn> {
        self.0.get_ref::<TlsAlpn>().cloned()
    }

    generate_set_and_with! {
        /// Set the ALPN protocols to offer.
        pub fn alpn(mut self, protocols: SmallVec<ApplicationProtocol, 2>) -> Self {
            self.0.insert(TlsAlpn(protocols));
            self
        }
    }

    generate_set_and_with! {
        /// Offer HTTP/2 and HTTP/1.1 via ALPN.
        pub fn alpn_http_auto(mut self) -> Self {
            self.0.insert(TlsAlpn::http_auto());
            self
        }
    }

    generate_set_and_with! {
        /// Offer HTTP/1.1 only via ALPN.
        pub fn alpn_http_1(mut self) -> Self {
            self.0.insert(TlsAlpn::http_1());
            self
        }
    }

    generate_set_and_with! {
        /// Offer HTTP/2 only via ALPN.
        pub fn alpn_http_2(mut self) -> Self {
            self.0.insert(TlsAlpn::http_2());
            self
        }
    }

    generate_set_and_with! {
        /// Set the server identity used for certificate verification.
        ///
        /// A DNS identity is eligible for SNI. An IP identity is matched against
        /// an `iPAddress` subject alternative name and by default is not sent as SNI.
        /// Overrides the identity the connector would otherwise derive from the
        /// transport authority host, for the connection this configures: the
        /// identity of a connection underneath is never one of its inputs.
        pub fn server_name(mut self, server_name: impl Into<ServerName>) -> Self {
            self.0.insert(server_name.into());
            self
        }
    }

    generate_set_and_with! {
        /// Set which server identities are sent as SNI, independently of certificate verification.
        /// Including IP literals requires the BoringSSL backend.
        pub fn sni_policy(mut self, policy: TlsClientSni) -> Self {
            self.0.insert(policy);
            self
        }
    }

    generate_set_and_with! {
        /// Set how the server certificate is verified.
        pub fn server_verify(mut self, mode: ServerVerifyMode) -> Self {
            self.0.insert(TlsServerVerify(mode));
            self
        }
    }

    generate_set_and_with! {
        /// Require the server leaf certificate to match an applicable pin set.
        ///
        /// With [`ServerVerifyMode::Auto`], normal certificate verification must
        /// also succeed. With [`ServerVerifyMode::Disable`], applicable pins are
        /// the only certificate check.
        pub fn server_cert_pins(mut self, pins: TlsServerCertPins) -> Self {
            self.0.insert(pins);
            self
        }
    }

    generate_set_and_with! {
        /// Reject server certificate chains that `policy` refuses.
        ///
        /// Enforced with every trust source and also with
        /// [`ServerVerifyMode::Disable`]. Without verification the policy only
        /// sees the chain the server chose to present, so it cannot stop an
        /// attacker who presents another. Resumed sessions are re-checked by
        /// the BoringSSL backend only. See [`TlsServerCertChainPolicy`].
        ///
        /// Replaces any previously configured chain policy. To combine checks,
        /// implement a policy that invokes each check and rejects on any error.
        /// With rustls, adding a policy under `Disable` also enables handshake
        /// signature verification using the configured crypto provider.
        pub fn server_cert_chain_policy(
            mut self,
            policy: impl Into<DynTlsServerCertChainPolicy>,
        ) -> Self {
            self.0.insert(policy.into());
            self
        }
    }

    generate_set_and_with! {
        /// Replace the default server trust anchors with `certificates`.
        ///
        /// The certificates are used only with [`ServerVerifyMode::Auto`],
        /// and a backend-specific verifier or store takes precedence.
        pub fn server_trust_anchors(
            mut self,
            certificates: impl IntoIterator<Item = CertificateDer<'static>>,
        ) -> Result<Self, BoxError> {
            self.0.insert(TlsServerTrust::custom(
                TlsServerTrustAnchors::try_new(certificates)?,
            ));
            Ok(self)
        }
    }

    generate_set_and_with! {
        /// Set the complete server trust policy.
        pub fn server_trust(mut self, trust: impl Into<TlsServerTrust>) -> Self {
            self.0.insert(trust.into());
            self
        }
    }

    generate_set_and_with! {
        /// Add `certificates` to the configured server trust roots.
        ///
        /// Without another trust setting, the certificates extend the default
        /// native roots. This composes with [`Self::with_webpki_roots`].
        pub fn extra_server_trust_anchors(
            mut self,
            certificates: impl IntoIterator<Item = CertificateDer<'static>>,
        ) -> Result<Self, BoxError> {
            let trust = self
                .0
                .get_ref::<TlsServerTrust>()
                .cloned()
                .unwrap_or_default()
                .try_with_additional_anchors(certificates)?;
            self.0.insert(trust);
            Ok(self)
        }
    }

    generate_set_and_with! {
        /// Use Rama's bundled Mozilla (CCADB) roots instead of native roots.
        ///
        /// Replaces custom trust anchors; additional trust anchors are retained.
        pub fn webpki_roots(mut self) -> Self {
            let trust = self
                .0
                .get_ref::<TlsServerTrust>()
                .cloned()
                .unwrap_or_default()
                .with_source(ServerTrustSource::WebPki);
            self.0.insert(trust);
            self
        }
    }

    generate_set_and_with! {
        /// Let the operating system verify server certificates.
        ///
        /// Replaces custom trust anchors; additional trust anchors are
        /// retained. See [`ServerTrustSource::Platform`].
        pub fn platform_verifier(mut self) -> Self {
            let trust = self
                .0
                .get_ref::<TlsServerTrust>()
                .cloned()
                .unwrap_or_default()
                .with_source(ServerTrustSource::platform_verifier());
            self.0.insert(trust);
            self
        }
    }

    generate_set_and_with! {
        /// Set the supported protocol versions.
        pub fn supported_versions(mut self, versions: Vec<ProtocolVersion>) -> Self {
            self.0.insert(TlsSupportedVersions(versions));
            self
        }
    }

    generate_set_and_with! {
        /// Set the keylog intent.
        pub fn keylog(mut self, intent: KeyLogIntent) -> Self {
            self.0.insert(TlsKeyLog(intent));
            self
        }
    }

    generate_set_and_with! {
        /// Set the client certificate authentication material (mTLS).
        pub fn client_auth(mut self, client_auth: ClientAuth) -> Self {
            self.0.insert(TlsClientAuth(client_auth));
            self
        }
    }

    generate_set_and_with! {
        /// Set whether the peer certificate chain is captured.
        pub fn store_server_cert_chain(mut self, store: bool) -> Self {
            self.0.insert(TlsStoreServerCertChain(store));
            self
        }
    }

    generate_set_and_with! {
        /// Set whether the server's ServerHello is captured, for server fingerprints such
        /// as [`Ja4S`] and [`Ja3S`]. Backends that cannot observe handshake messages
        /// (rustls) report none.
        ///
        /// [`Ja4S`]: crate::fingerprint::Ja4S
        /// [`Ja3S`]: crate::fingerprint::Ja3S
        pub fn store_server_hello(mut self, store: bool) -> Self {
            self.0.insert(TlsStoreServerHello(store));
            self
        }
    }

    generate_set_and_with! {
        /// Require real ECH acceptance before application data or connection reuse.
        pub fn ech_requirement(mut self, requirement: super::EchRequirement) -> Self {
            self.0.insert(requirement);
            self
        }
    }

    generate_set_and_with! {
        /// Enable or disable Encrypted ClientHello (ECH).
        /// When unspecified, a capable backend uses matching target ECH information.
        /// Explicit `true` also enables GREASE when no real configuration is available.
        /// Sparse configurations retain no explicit intent until this setter is used.
        /// Backends without ECH support ignore optional ECH.
        pub fn encrypted_client_hello(mut self, enabled: bool) -> Self {
            self.0.insert(TlsEncryptedClientHello(enabled));
            self
        }
    }

    generate_set_and_with! {
        /// Layer request-specific TLS extensions over this configuration.
        /// Parent scopes are preserved and subsequent setters remain local to the result.
        pub fn overrides(mut self, overrides: &Extensions) -> Self {
            self.0 = overrides.fork().with_base(&self.0);
            self
        }
    }

    /// Effective extensions for one request: `overrides` resolved over this configuration.
    ///
    /// Inserts on the result stay local to it and never reach `overrides`.
    #[must_use]
    pub fn overlay(&self, overrides: &Extensions) -> Extensions {
        overrides.fork().with_base(&self.0)
    }

    pub fn as_extensions(&self) -> &Extensions {
        &self.0
    }

    /// Set an any config piece (newest-wins override).
    ///
    /// Should be used by backends in their Ext traits
    #[doc(hidden)]
    pub fn insert<T: Extension>(&self, piece: T) {
        self.0.insert(piece);
    }
}

impl Clone for TlsClientConfig {
    fn clone(&self) -> Self {
        let clone = Self::new();
        let mut scopes = Vec::new();
        let mut current = Some(self.as_extensions());
        while let Some(scope) = current {
            scopes.push(scope);
            current = scope.parent();
        }
        for scope in scopes.into_iter().rev() {
            clone.as_extensions().extend(scope);
        }
        clone
    }
}

/// Which server identities are sent in the ClientHello server_name extension.
/// Certificate verification always uses the configured server identity.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Extension)]
#[extension(tags(tls), scope(connection))]
pub enum TlsClientSni {
    /// Send DNS identities only and without a trailing dot, as RFC 6066 section 3 describes.
    #[default]
    Auto,
    /// Also send IP identities as dotted IPv4 or bare IPv6 literals; unsupported by rustls.
    IncludeIp,
    /// Send the identity exactly as configured, a trailing dot and IP literals included;
    /// unsupported by rustls. A name with and without its trailing dot is one server
    /// identity, so a pooled connection or cached session may stem from the other spelling.
    Verbatim,
    /// Omit SNI, including for DNS identities.
    Disabled,
}

impl TlsClientSni {
    /// The policy that names a server the way a peer's ClientHello did.
    #[must_use]
    pub fn mirroring(name: Option<&ServerName>) -> Self {
        match name {
            None => Self::Disabled,
            Some(name) if name.as_ip().is_some() => Self::IncludeIp,
            Some(name) if name.as_domain().is_some_and(Domain::is_fqdn) => Self::Verbatim,
            Some(_) => Self::Auto,
        }
    }

    /// The text this policy sends as SNI for the configured server identity, if any.
    #[must_use]
    pub fn wire_name(self, name: &ServerName) -> Option<Cow<'_, str>> {
        match (self, name.as_domain()) {
            (Self::Disabled, _) => None,
            (Self::Auto, _) => name.as_dns_host().map(|host| Cow::Borrowed(host.as_str())),
            (Self::IncludeIp, Some(domain)) => Some(Cow::Borrowed(domain.as_non_fqdn().as_str())),
            (Self::Verbatim, Some(domain)) => Some(Cow::Borrowed(domain.as_str())),
            (Self::IncludeIp | Self::Verbatim, None) => Some(Cow::Owned(name.to_string())),
        }
    }

    /// Whether this policy sends the canonical identity as SNI.
    #[must_use]
    pub fn sends(self, name: &ServerName) -> bool {
        match self {
            Self::Disabled => false,
            Self::Auto => name.as_dns_host().is_some(),
            Self::IncludeIp | Self::Verbatim => true,
        }
    }
}

impl TlsPoolComponent for TlsClientSni {
    type Identity = Self;

    fn pool_component_identity(&self) -> Self {
        *self
    }
}

#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
/// How the server certificate is verified.
pub struct TlsServerVerify(pub ServerVerifyMode);

/// Server leaf certificate pin sets accepted by a TLS client.
///
/// Pins within a set and applicable sets are alternatives. A set without server
/// names applies globally; otherwise it is considered only when the effective
/// TLS server name matches. Names are configured explicitly rather than inferred
/// from certificate contents.
#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
pub struct TlsServerCertPins {
    sets: Arc<Vec<TlsServerCertPinSet>>,
    digest: super::pool::PolicyDigest,
}

impl PartialEq for TlsServerCertPins {
    fn eq(&self, other: &Self) -> bool {
        self.sets == other.sets
    }
}

impl Eq for TlsServerCertPins {}

impl Hash for TlsServerCertPins {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

/// A single accepted server leaf pin.
///
/// Serialized as `sha256/<base64 digest>` (the industry-standard key-pin
/// format) or `der/<base64 certificate>`, via [`FromStr`] and [`Display`].
/// [`FromStr`] also accepts a PEM certificate, deriving its key pin.
///
/// [`FromStr`]: std::str::FromStr
/// [`Display`]: std::fmt::Display
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TlsServerCertPin {
    /// SHA-256 of the leaf's `SubjectPublicKeyInfo`: the industry standard.
    ///
    /// Survives certificate renewal as long as the key pair is unchanged.
    SpkiSha256([u8; 32]),
    /// The exact DER-encoded leaf certificate.
    ///
    /// Stricter than a key pin: any re-issuance breaks it. Prefer
    /// [`TlsServerCertPin::SpkiSha256`] unless you control the certificate
    /// file itself.
    ExactDer(CertificateDer<'static>),
}

/// One alternative group of server leaf pins, optionally scoped to server names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsServerCertPinSet {
    pins: Vec<TlsServerCertPin>,
    server_names: Vec<ServerName>,
}

/// Result of checking a server certificate against configured pin sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum TlsServerCertPinCheck {
    /// No pin set applies to the server name.
    NotApplicable,
    /// An applicable pin set contains the server certificate.
    Matched,
    /// Pin sets apply, but none contains the server certificate.
    Mismatched,
}

impl TlsServerCertPin {
    /// Compute the key ([`SpkiSha256`]) pin of `certificate`.
    ///
    /// [`SpkiSha256`]: TlsServerCertPin::SpkiSha256
    pub fn spki_sha256_of(certificate: &CertificateDer<'_>) -> Result<Self, BoxError> {
        Ok(Self::SpkiSha256(rama_crypto::cert::spki_sha256(
            certificate,
        )?))
    }
}

impl From<CertificateDer<'static>> for TlsServerCertPin {
    fn from(certificate: CertificateDer<'static>) -> Self {
        Self::ExactDer(certificate)
    }
}

impl std::str::FromStr for TlsServerCertPin {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(digest) = s.strip_prefix("sha256/") {
            let digest: [u8; 32] = BASE64_STANDARD
                .decode(digest)
                .context("decode base64 spki sha256 server pin digest")?
                .as_slice()
                .try_into()
                .context("spki sha256 server pin digest must be 32 bytes")?;
            Ok(Self::SpkiSha256(digest))
        } else if let Some(der) = s.strip_prefix("der/") {
            Ok(Self::ExactDer(
                BASE64_STANDARD
                    .decode(der)
                    .context("decode base64 der server pin certificate")?
                    .into(),
            ))
        } else if s.contains("-----BEGIN CERTIFICATE-----") {
            let certificate = CertificateDer::from_pem_slice(s.as_bytes())
                .context("parse pem server pin certificate")?;
            Self::spki_sha256_of(&certificate)
        } else {
            Err(BoxError::from_static_str(
                "server pin must use the sha256/<base64> or der/<base64> format, or be a pem certificate",
            ))
        }
    }
}

impl std::fmt::Display for TlsServerCertPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpkiSha256(digest) => {
                write!(f, "sha256/{}", BASE64_STANDARD.encode(digest))
            }
            Self::ExactDer(certificate) => {
                write!(f, "der/{}", BASE64_STANDARD.encode(certificate))
            }
        }
    }
}

impl TlsServerCertPinSet {
    /// Create a global pin set containing a single pin.
    pub fn new(pin: impl Into<TlsServerCertPin>) -> Self {
        Self {
            pins: vec![pin.into()],
            server_names: Vec::new(),
        }
    }

    /// Create a global, non-empty pin set of alternative pins.
    pub fn try_new(
        pins: impl IntoIterator<Item: Into<TlsServerCertPin>>,
    ) -> Result<Self, BoxError> {
        let pins: Vec<_> = pins.into_iter().map(Into::into).collect();
        if pins.is_empty() {
            return Err(BoxError::from_static_str("server pin set cannot be empty"));
        }
        Ok(Self {
            pins,
            server_names: Vec::new(),
        })
    }

    generate_set_and_with! {
        /// Add an alternative pin to this set.
        pub fn pin(mut self, pin: impl Into<TlsServerCertPin>) -> Self {
            self.pins.push(pin.into());
            self
        }
    }

    generate_set_and_with! {
        /// Scope this set to `server_name`, added as an alternative to any
        /// previously set server names. Without any the set applies globally.
        pub fn server_name(mut self, server_name: impl Into<ServerName>) -> Self {
            self.server_names.push(server_name.into());
            self
        }
    }

    fn applies_to(&self, server_name: Option<&ServerName>) -> bool {
        self.server_names.is_empty()
            || server_name.is_some_and(|name| self.server_names.contains(name))
    }
}

impl From<TlsServerCertPin> for TlsServerCertPinSet {
    fn from(pin: TlsServerCertPin) -> Self {
        Self::new(pin)
    }
}

impl From<CertificateDer<'static>> for TlsServerCertPinSet {
    fn from(certificate: CertificateDer<'static>) -> Self {
        Self::new(certificate)
    }
}

impl TlsServerCertPins {
    /// Create pins holding a single pin set.
    ///
    /// A single pin or certificate converts into a global single-pin set.
    pub fn new(set: impl Into<TlsServerCertPinSet>) -> Self {
        let sets = Arc::new(vec![set.into()]);
        let digest = super::pool::policy_digest(b"rama.tls.pins.v1", sets.as_ref());
        Self { sets, digest }
    }

    generate_set_and_with! {
        /// Add an alternative pin set.
        pub fn pin_set(mut self, set: impl Into<TlsServerCertPinSet>) -> Self {
            Arc::make_mut(&mut self.sets).push(set.into());
            self.digest = super::pool::policy_digest(b"rama.tls.pins.v1", self.sets.as_ref());
            self
        }
    }

    /// Check the certificate against pin sets applicable to `server_name`.
    #[doc(hidden)]
    pub fn check(
        &self,
        server_name: Option<&ServerName>,
        certificate: &CertificateDer<'_>,
    ) -> TlsServerCertPinCheck {
        // leaf spki digest computed at most once, across all sets;
        // an unparsable leaf simply never matches a key pin
        let mut leaf_spki: Option<Option<[u8; 32]>> = None;
        let mut applicable = false;
        for pin_set in self.sets.iter() {
            if !pin_set.applies_to(server_name) {
                continue;
            }
            applicable = true;
            for pin in &pin_set.pins {
                let matched = match pin {
                    TlsServerCertPin::ExactDer(pinned) => pinned.as_ref() == certificate.as_ref(),
                    TlsServerCertPin::SpkiSha256(digest) => leaf_spki
                        .get_or_insert_with(|| rama_crypto::cert::spki_sha256(certificate).ok())
                        .is_some_and(|leaf| &leaf == digest),
                };
                if matched {
                    return TlsServerCertPinCheck::Matched;
                }
            }
        }
        if applicable {
            TlsServerCertPinCheck::Mismatched
        } else {
            TlsServerCertPinCheck::NotApplicable
        }
    }

    /// Return whether at least one pin set applies to `server_name`.
    #[doc(hidden)]
    pub fn applies_to(&self, server_name: Option<&ServerName>) -> bool {
        self.sets
            .iter()
            .any(|pin_set| pin_set.applies_to(server_name))
    }
}

/// Client certificate authentication material (mTLS).
#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
pub struct TlsClientAuth(pub ClientAuth);

/// Whether to capture the peer certificate chain into `NegotiatedTlsParameters`.
///
/// [`NegotiatedTlsParameters`]: crate::client::NegotiatedTlsParameters
#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
pub struct TlsStoreServerCertChain(pub bool);

/// Whether to capture the server's ServerHello into `NegotiatedTlsParameters`.
///
/// [`NegotiatedTlsParameters`]: crate::client::NegotiatedTlsParameters
#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
pub struct TlsStoreServerHello(pub bool);

/// Whether to offer Encrypted ClientHello (ECH).
///
/// Absence enables opportunistic real ECH with matching target information.
/// Explicit `false` disables it; explicit `true` also enables ECH GREASE.
/// Requiring acceptance is a separate [`super::EchRequirement`] policy.
#[derive(Debug, Clone, Extension)]
#[extension(tags(tls), scope(connection))]
pub struct TlsEncryptedClientHello(pub bool);

#[derive(Debug, Clone)]
/// The kind of client auth to be used.
pub enum ClientAuth {
    /// Request the tls implementation to generate self-signed single data
    SelfSigned,
    /// Single data provided by the configurator
    Single(ClientAuthData),
}

#[derive(Debug)]
/// Raw private key and certificate data to facilitate client authentication.
pub struct ClientAuthData {
    /// private key used by client
    pub private_key: PrivateKeyDer<'static>,
    /// certificate chain as a companion to the private key
    pub cert_chain: Vec<CertificateDer<'static>>,
}

impl Clone for ClientAuthData {
    fn clone(&self) -> Self {
        Self {
            private_key: self.private_key.clone_key(),
            cert_chain: self.cert_chain.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Mode of server verification by a (tls) client
pub enum ServerVerifyMode {
    #[default]
    /// Use the default verification approach as defined
    /// by the implementation of the used (tls) client
    Auto,
    /// Explicitly disable server verification (if possible)
    ///
    /// Applicable server certificate pin sets remain enforced. Any other
    /// verification config (trust anchors, backend-specific verifiers or
    /// stores) is ignored. Optional ECH can still encrypt the ClientHello, but
    /// this mode cannot authenticate ECH recovery or satisfy required ECH.
    Disable,
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        net::{IpAddr, Ipv4Addr},
    };

    use rama_core::extensions::Extensions;
    use rama_net::address::{Domain, Host};
    use rama_utils::collections::smallvec::SmallVec;

    use super::*;

    #[test]
    fn sni_policy_is_explicit_and_preserved_by_config_transfers() {
        assert_eq!(TlsClientSni::default(), TlsClientSni::Auto);
        assert!(
            TlsClientConfig::new()
                .as_extensions()
                .get_ref::<TlsClientSni>()
                .is_none()
        );
        let mut config = TlsClientConfig::new().with_sni_policy(TlsClientSni::IncludeIp);
        let extensions = Extensions::new();
        config.clone().write_to(&extensions);
        assert_eq!(
            extensions.get_ref::<TlsClientSni>(),
            Some(&TlsClientSni::IncludeIp)
        );
        config.set_sni_policy(TlsClientSni::Disabled);
        assert_eq!(
            config.as_extensions().get_ref::<TlsClientSni>(),
            Some(&TlsClientSni::Disabled)
        );
        assert_eq!(
            extensions.get_ref::<TlsClientSni>(),
            Some(&TlsClientSni::IncludeIp)
        );
    }

    #[test]
    fn sni_wire_name_follows_the_policy_for_every_identity_spelling() {
        use TlsClientSni::{Auto, Disabled, IncludeIp, Verbatim};
        for (identity, policy, wire) in [
            ("example.test", Auto, Some("example.test")),
            ("example.test.", Auto, Some("example.test")),
            ("192.0.2.1", Auto, None),
            ("192.0.2.1.", Auto, None),
            ("2001:db8::1", Auto, None),
            ("example.test.", IncludeIp, Some("example.test")),
            ("192.0.2.1", IncludeIp, Some("192.0.2.1")),
            ("192.0.2.1.", IncludeIp, Some("192.0.2.1")),
            ("example.test", Verbatim, Some("example.test")),
            ("example.test.", Verbatim, Some("example.test.")),
            ("192.0.2.1.", Verbatim, Some("192.0.2.1.")),
            ("2001:db8::1", Verbatim, Some("2001:db8::1")),
            ("example.test.", Disabled, None),
        ] {
            let name: ServerName = match identity.parse::<IpAddr>() {
                Ok(ip) => ip.into(),
                Err(_) => Domain::try_from(identity).unwrap().into(),
            };
            let sent = policy.wire_name(&name);
            assert_eq!(sent.as_deref(), wire, "{identity} {policy:?}");
            assert_eq!(policy.sends(&name), wire.is_some(), "{identity} {policy:?}");
        }
    }

    #[test]
    fn sni_mirroring_keeps_the_form_a_peer_named_the_server_in() {
        let name = |text: &str| ServerName::from(Domain::try_from(text).unwrap());
        for (hello, policy, wire) in [
            (
                Some(name("example.test")),
                TlsClientSni::Auto,
                Some("example.test"),
            ),
            (
                Some(name("example.test.")),
                TlsClientSni::Verbatim,
                Some("example.test."),
            ),
            (
                Some(name("192.0.2.1")),
                TlsClientSni::IncludeIp,
                Some("192.0.2.1"),
            ),
            (
                Some(name("192.0.2.1.")),
                TlsClientSni::Verbatim,
                Some("192.0.2.1."),
            ),
            (None, TlsClientSni::Disabled, None),
        ] {
            assert_eq!(TlsClientSni::mirroring(hello.as_ref()), policy);
            let sent = hello.as_ref().and_then(|name| policy.wire_name(name));
            assert_eq!(sent.as_deref(), wire);
        }
    }

    #[test]
    fn pins_scoped_to_an_address_apply_to_its_name_spelling_only() {
        let address = ServerName::from(IpAddr::from([127, 0, 0, 1]));
        let spelled = ServerName::from(Domain::try_from("127.0.0.1").unwrap());
        let pins = |scope: ServerName| {
            TlsServerCertPins::new(
                TlsServerCertPinSet::new(CertificateDer::from(vec![1])).with_server_name(scope),
            )
        };
        assert!(pins(address.clone()).applies_to(Some(&spelled)));
        assert!(pins(spelled).applies_to(Some(&address)));
        for other in [
            ServerName::from(IpAddr::from([127, 0, 0, 2])),
            ServerName::from(IpAddr::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
            ServerName::from(Domain::tld_localhost()),
        ] {
            assert!(!pins(address.clone()).applies_to(Some(&other)), "{other}");
        }
    }

    #[test]
    fn request_override_parents_survive_tls_configuration_clone() {
        let parent = Extensions::new();
        parent.insert(TlsServerVerify(ServerVerifyMode::Disable));
        let request = parent.fork();
        let config = TlsClientConfig::new().with_overrides(&request);
        assert_eq!(
            config
                .as_extensions()
                .get_ref::<TlsServerVerify>()
                .unwrap()
                .0,
            ServerVerifyMode::Disable
        );
        let clone = config.clone();
        assert_eq!(
            clone
                .as_extensions()
                .get_ref::<TlsServerVerify>()
                .unwrap()
                .0,
            ServerVerifyMode::Disable
        );
        clone.insert(TlsServerVerify(ServerVerifyMode::Auto));
        assert_eq!(
            config
                .as_extensions()
                .get_ref::<TlsServerVerify>()
                .unwrap()
                .0,
            ServerVerifyMode::Disable
        );
    }

    #[test]
    fn pin_policy_identity_agrees_with_scope_matching() {
        let certificate = CertificateDer::from(vec![1]);
        let ip = ServerName::from(IpAddr::from([192, 0, 2, 1]));
        let scoped = |domain| {
            TlsServerCertPins::new(
                TlsServerCertPinSet::new(certificate.clone())
                    .with_server_name(Domain::from_static(domain)),
            )
        };
        let dotted = scoped("192.0.2.1.");
        let literal = scoped("192.0.2.1");
        assert!(!dotted.applies_to(Some(&ip)));
        assert!(literal.applies_to(Some(&ip)));
        assert_ne!(dotted, literal);
        assert_ne!(dotted.digest, literal.digest);
        let address =
            TlsServerCertPins::new(TlsServerCertPinSet::new(certificate).with_server_name(ip));
        assert_eq!(literal, address);
        assert_eq!(literal.digest, address.digest);
    }

    #[test]
    fn server_identity_classifies_dns_and_ip_hosts() {
        let dns = Host::try_from("exa%6Dple.com").unwrap();
        let name = ServerName::try_from(&dns).unwrap();
        let domain = name.as_domain().unwrap();
        assert_eq!(domain.as_str(), "example.com");

        let ip = Host::from(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(
            ServerName::try_from(&ip).unwrap(),
            ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );

        let numeric_domain = Host::Name(Domain::from_static("127.0.0.1"));
        assert_eq!(
            ServerName::try_from(&numeric_domain).unwrap(),
            ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn pieces_layer_newest_wins_per_type() {
        let ext = Extensions::new();
        ext.insert(TlsAlpn::http_1());
        ext.insert(TlsStoreServerCertChain(true));
        // a later layer overrides only ALPN
        ext.insert(TlsAlpn::http_auto());

        assert_eq!(
            ext.get_ref::<TlsAlpn>().map(|a| a.0.clone()),
            Some(SmallVec::from([
                ApplicationProtocol::HTTP_2,
                ApplicationProtocol::HTTP_11
            ])),
        );
        assert_eq!(
            ext.get_ref::<TlsStoreServerCertChain>().map(|g| g.0),
            Some(true),
        );
        assert!(ext.get_ref::<TlsServerVerify>().is_none());
    }

    #[test]
    fn alpn_accessor_returns_an_owned_offer() {
        let config = TlsClientConfig::new().with_alpn_http_auto();
        let offer = config.alpn().expect("configured ALPN");

        assert_eq!(offer, TlsAlpn::http_auto());
        assert_eq!(config.alpn(), Some(TlsAlpn::http_auto()));
        assert!(TlsClientConfig::new().alpn().is_none());
    }

    #[test]
    fn config_setters_write_to_bag() {
        let pins = TlsServerCertPins::new(CertificateDer::from(vec![1, 2, 3]));
        let config = TlsClientConfig::new()
            .with_alpn_http_auto()
            .with_server_verify(ServerVerifyMode::Disable)
            .with_server_cert_pins(pins)
            .try_with_server_trust_anchors([CertificateDer::from(vec![4, 5, 6])])
            .unwrap();

        let bag = Extensions::new();
        config.write_to(&bag);

        assert_eq!(
            bag.get_ref::<TlsAlpn>().map(|a| a.0.clone()),
            Some(SmallVec::from([
                ApplicationProtocol::HTTP_2,
                ApplicationProtocol::HTTP_11
            ])),
        );
        assert_eq!(
            bag.get_ref::<TlsServerVerify>().map(|v| v.0),
            Some(ServerVerifyMode::Disable),
        );
        assert_eq!(
            bag.get_ref::<TlsServerCertPins>()
                .unwrap()
                .check(None, &CertificateDer::from(vec![1, 2, 3])),
            TlsServerCertPinCheck::Matched,
        );
        let trust = bag.get_ref::<TlsServerTrust>().unwrap();
        let ServerTrustSource::Custom(anchors) = trust.source() else {
            panic!("expected custom trust roots");
        };
        assert_eq!(
            anchors.certificates(),
            &[CertificateDer::from(vec![4, 5, 6])]
        );
        assert!(trust.additional_anchors().is_none());
    }

    #[test]
    fn server_cert_pin_set_must_not_be_empty() {
        TlsServerCertPinSet::try_new(Vec::<TlsServerCertPin>::new()).unwrap_err();
    }

    #[test]
    fn server_cert_pin_parses_and_displays_standard_formats() {
        let pin: TlsServerCertPin = "sha256/xg6kqyS+uaJikboVvZPxNOYXMD3XPakJAakHSfGau/M="
            .parse()
            .unwrap();
        assert_matches!(pin, TlsServerCertPin::SpkiSha256(_));
        assert_eq!(
            pin.to_string(),
            "sha256/xg6kqyS+uaJikboVvZPxNOYXMD3XPakJAakHSfGau/M="
        );

        let pin: TlsServerCertPin = "der/AQID".parse().unwrap();
        assert_eq!(
            pin,
            TlsServerCertPin::ExactDer(CertificateDer::from(vec![1, 2, 3]))
        );
        assert_eq!(pin.to_string(), "der/AQID");

        "sha256/short".parse::<TlsServerCertPin>().unwrap_err();
        "md5/AQID".parse::<TlsServerCertPin>().unwrap_err();
        "sha256/!!!".parse::<TlsServerCertPin>().unwrap_err();
    }

    #[test]
    fn server_cert_pin_parses_pem_certificate_as_key_pin() {
        let body = include_str!("../../test_assets/example_com_crt.b64").trim();
        let body = body
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let pem = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");

        let pin: TlsServerCertPin = pem.parse().unwrap();
        assert_eq!(
            pin.to_string(),
            "sha256/xg6kqyS+uaJikboVvZPxNOYXMD3XPakJAakHSfGau/M="
        );

        "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----"
            .parse::<TlsServerCertPin>()
            .unwrap_err();
    }

    #[test]
    fn server_cert_pin_set_matches_any_configured_certificate() {
        let pins = TlsServerCertPins::new(
            TlsServerCertPinSet::try_new([
                CertificateDer::from(vec![1, 2, 3]),
                CertificateDer::from(vec![4, 5, 6]),
            ])
            .unwrap(),
        );

        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![1, 2, 3])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![4, 5, 6])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![7, 8, 9])),
            TlsServerCertPinCheck::Mismatched
        );
    }

    #[test]
    fn spki_pin_matches_certificate_key_and_survives_der_changes() {
        // examples/assets/example.com.crt with its openssl-computed key pin
        let cert = CertificateDer::from(
            BASE64_STANDARD
                .decode(include_str!("../../test_assets/example_com_crt.b64").trim())
                .unwrap(),
        );
        let pin: TlsServerCertPin = "sha256/xg6kqyS+uaJikboVvZPxNOYXMD3XPakJAakHSfGau/M="
            .parse()
            .unwrap();
        assert_eq!(pin, TlsServerCertPin::spki_sha256_of(&cert).unwrap());

        let pins = TlsServerCertPins::new(pin);
        assert_eq!(pins.check(None, &cert), TlsServerCertPinCheck::Matched);
        // an unparsable leaf never matches a key pin
        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![1, 2, 3])),
            TlsServerCertPinCheck::Mismatched
        );
    }

    #[test]
    fn mixed_pin_kinds_are_alternatives_within_one_set() {
        // rotation story: exact pin of the shipped cert OR the next key
        let cert = CertificateDer::from(
            BASE64_STANDARD
                .decode(include_str!("../../test_assets/example_com_crt.b64").trim())
                .unwrap(),
        );
        let pins = TlsServerCertPins::new(
            TlsServerCertPinSet::new(TlsServerCertPin::ExactDer(CertificateDer::from(vec![1])))
                .with_pin(TlsServerCertPin::spki_sha256_of(&cert).unwrap()),
        );

        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![1])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(pins.check(None, &cert), TlsServerCertPinCheck::Matched);
        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![2])),
            TlsServerCertPinCheck::Mismatched
        );
    }

    #[test]
    fn scoped_pin_set_does_not_apply_without_a_server_name() {
        let pins = TlsServerCertPins::new(
            TlsServerCertPinSet::new(CertificateDer::from(vec![1]))
                .with_server_name(ServerName::from(Domain::from_static("api.example.com"))),
        );

        assert_eq!(
            pins.check(None, &CertificateDer::from(vec![1])),
            TlsServerCertPinCheck::NotApplicable
        );
        assert!(!pins.applies_to(None));
    }

    #[test]
    fn scoped_pin_set_only_applies_to_its_server_names() {
        let pins = TlsServerCertPins::new(
            TlsServerCertPinSet::new(CertificateDer::from(vec![1]))
                .with_server_name(ServerName::from(Domain::from_static("api.example.com")))
                .with_server_name(ServerName::from(Domain::from_static("uploads.example.com"))),
        );

        assert_eq!(
            pins.check(
                Some(&ServerName::from(Domain::from_static("api.example.com"))),
                &CertificateDer::from(vec![1]),
            ),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(
                Some(&ServerName::from(Domain::from_static("api.example.com"))),
                &CertificateDer::from(vec![2]),
            ),
            TlsServerCertPinCheck::Mismatched
        );
        assert_eq!(
            pins.check(
                Some(&ServerName::from(Domain::from_static("www.example.com"))),
                &CertificateDer::from(vec![1]),
            ),
            TlsServerCertPinCheck::NotApplicable
        );
    }

    #[test]
    fn applicable_pin_sets_are_alternatives() {
        let pins = TlsServerCertPins::new(
            TlsServerCertPinSet::new(CertificateDer::from(vec![1]))
                .with_server_name(ServerName::from(Domain::from_static("api.example.com"))),
        )
        .with_pin_set(
            TlsServerCertPinSet::new(CertificateDer::from(vec![2]))
                .with_server_name(ServerName::from(Domain::from_static("api.example.com"))),
        );
        let server_name = ServerName::from(Domain::from_static("api.example.com"));

        assert_eq!(
            pins.check(Some(&server_name), &CertificateDer::from(vec![1])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(Some(&server_name), &CertificateDer::from(vec![2])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(Some(&server_name), &CertificateDer::from(vec![3])),
            TlsServerCertPinCheck::Mismatched
        );
    }

    #[test]
    fn global_and_scoped_pin_sets_are_alternatives_when_both_apply() {
        let pins = TlsServerCertPins::new(CertificateDer::from(vec![1])).with_pin_set(
            TlsServerCertPinSet::try_new([
                CertificateDer::from(vec![2]),
                CertificateDer::from(vec![3]),
            ])
            .unwrap()
            .with_server_name(ServerName::from(Domain::from_static("api.example.com"))),
        );
        let api = ServerName::from(Domain::from_static("api.example.com"));
        let other = ServerName::from(Domain::from_static("www.example.com"));

        assert_eq!(
            pins.check(Some(&api), &CertificateDer::from(vec![1])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(Some(&api), &CertificateDer::from(vec![3])),
            TlsServerCertPinCheck::Matched
        );
        assert_eq!(
            pins.check(Some(&other), &CertificateDer::from(vec![3])),
            TlsServerCertPinCheck::Mismatched
        );
    }

    #[test]
    fn server_trust_anchors_must_not_be_empty() {
        TlsServerTrustAnchors::try_new([]).unwrap_err();
        TlsClientConfig::new()
            .try_with_server_trust_anchors([])
            .unwrap_err();
        TlsClientConfig::new()
            .try_with_extra_server_trust_anchors([])
            .unwrap_err();
    }

    #[test]
    fn webpki_and_additional_trust_settings_compose_in_either_order() {
        let additional = CertificateDer::from(vec![7, 8, 9]);
        for config in [
            TlsClientConfig::new()
                .with_webpki_roots()
                .try_with_extra_server_trust_anchors([additional.clone()])
                .unwrap(),
            TlsClientConfig::new()
                .try_with_extra_server_trust_anchors([additional.clone()])
                .unwrap()
                .with_webpki_roots(),
        ] {
            let trust = config.as_extensions().get_ref::<TlsServerTrust>().unwrap();
            assert_eq!(trust.source(), &ServerTrustSource::WebPki);
            assert_eq!(
                trust.additional_anchors().unwrap().certificates(),
                std::slice::from_ref(&additional)
            );
        }
    }

    #[test]
    fn additional_trust_anchors_extend_native_roots() {
        let additional = CertificateDer::from(vec![7, 8, 9]);
        let config = TlsClientConfig::new()
            .try_with_extra_server_trust_anchors([additional.clone()])
            .unwrap();

        let trust = config.as_extensions().get_ref::<TlsServerTrust>().unwrap();
        assert_eq!(trust.source(), &ServerTrustSource::native_roots());
        assert_eq!(
            trust.additional_anchors().unwrap().certificates(),
            std::slice::from_ref(&additional)
        );
    }

    #[test]
    fn explicit_server_trust_policy_is_stored() {
        let custom = TlsServerTrustAnchors::try_new([CertificateDer::from(vec![1])]).unwrap();
        let additional = CertificateDer::from(vec![2]);
        let trust = TlsServerTrust::custom(custom.clone())
            .try_with_additional_anchors([additional.clone()])
            .unwrap();
        let config = TlsClientConfig::new().with_server_trust(trust);

        let trust = config.as_extensions().get_ref::<TlsServerTrust>().unwrap();
        assert_eq!(trust.source(), &ServerTrustSource::Custom(custom));
        assert_eq!(
            trust.additional_anchors().unwrap().certificates(),
            &[additional]
        );
    }
}
