use std::{
    borrow::Cow,
    time::{Duration, SystemTime},
};

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD};
use parking_lot::Mutex;
use rama_core::{
    Service,
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _, ErrorContext, ErrorExt as _, extra::OpaqueError},
    layer::MapErr,
    service::BoxService,
};
use rama_crypto::{
    dep::rcgen::{
        self, Certificate, CertificateParams, CustomExtension, DistinguishedName,
        ExtendedKeyUsagePurpose, KeyPair, SanType,
    },
    jose::{EMPTY_PAYLOAD, EcdsaKey, Empty, Headers, JWSBuilder, NO_PAYLOAD, Signer},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject as _},
};
use rama_http::{
    BodyExtractExt, Request, Response,
    body::util::BodyExt,
    header::{USER_AGENT, identity_header},
    headers::{ContentType, HeaderMapExt, Location, RetryAfter, TypedHeader},
    response::Parts,
    service::client::HttpClientExt,
    utils::HeaderValueGetter,
};
use rama_utils::{macros::generate_set_and_with, time::now_system_time};
use serde::Serialize;
use tokio::time::sleep;

use super::proto::{
    client::{CreateAccountOptions, FinalizePayload, KeyAuthorization, NewOrderPayload},
    common::{self},
    server::{self, ChallengeType, Problem, REPLAY_NONCE_HEADER},
};
use crate::proto::common::{
    CanonicalIdentifier, ProtectedHeaderAcme, ProtectedHeaderCrypto, ProtectedHeaderKey,
};

#[derive(Debug)]
/// Acme client that will used for all acme operations
pub struct AcmeClient {
    pub(crate) https_client: BoxService<Request, Response, OpaqueError>,
    directory: server::Directory,
    nonce: Mutex<Option<String>>,
    default_retry_duration: Duration,
}

impl AcmeClient {
    /// The issuer's advertised endpoints and account requirements.
    pub fn directory(&self) -> &server::Directory {
        &self.directory
    }

    /// Create a new acme [`AcmeClient`] for the given directory url and using the provided https client
    ///
    /// # Errors
    ///
    /// Fails in case the ACME `Directory` could not be fetched.
    pub async fn try_new<S>(directory_url: &str, https_client: S) -> Result<Self, BoxError>
    where
        S: Service<Request, Output = Response, Error: std::error::Error + Send + Sync + 'static>,
    {
        let https_client = MapErr::into_opaque_error(https_client).boxed();

        let response = https_client.get(directory_url).send().await?;
        if response.status() != 200 {
            return Err(BoxError::from_static_str("ACME directory request failed")
                .context_field("status", response.status()));
        }

        let directory = response.try_into_json::<server::Directory>().await?;

        Ok(Self {
            https_client,
            directory,
            nonce: Mutex::new(None),
            default_retry_duration: Duration::from_secs(1),
        })
    }

    /// Create a new acme [`AcmeClient`] for the given [`AcmeProvider`] and using the provided https client
    pub async fn new_for_provider<S>(
        provider: &AcmeProvider,
        https_client: S,
    ) -> Result<Self, BoxError>
    where
        S: Service<Request, Output = Response, Error: std::error::Error + Send + Sync + 'static>,
    {
        Self::try_new(provider.as_directory_url(), https_client).await
    }

    generate_set_and_with! {
        /// Set the default retry duration in case the ACME server doesn't include a [`RetryAfter`] header
        pub fn default_retry_duration(mut self, duration: Duration) -> Self {
            self.default_retry_duration = duration;
            self
        }
    }

    /// Fetch a nonce for making requests
    pub async fn fetch_nonce(&self) -> Result<String, BoxError> {
        let response = self
            .https_client
            .head(&self.directory.new_nonce)
            .send()
            .await
            .context("fetch new nonce")?;

        let nonce = Self::get_nonce_from_response(&response)?;
        Ok(nonce)
    }

    fn get_nonce_from_response(response: &Response) -> Result<String, BoxError> {
        Ok(response
            .header_str(REPLAY_NONCE_HEADER)
            .context("get nonce from headers")?
            .to_owned())
    }

    /// Load acme account that is associated with the given [`EcdsaKey`]. If no account
    /// exists yet a new account will be created using the given [`CreateAccountOptions`].
    ///
    /// If you don't want this double functionality use: [`Self::create_account`], or
    /// [`Self::load_account`] instead.
    pub async fn create_or_load_account(
        &self,
        account_key: EcdsaKey,
        options: CreateAccountOptions,
    ) -> Result<Account<'_>, ClientError> {
        self.create_or_load_account_inner(account_key, options, CreateAccountMode::CreateOrLoad)
            .await
    }

    /// Create a new acme account
    ///
    /// Internally this will generate a new [`EcdsaKey`] which will be associated with this account
    pub async fn create_account(
        &self,
        options: CreateAccountOptions,
    ) -> Result<Account<'_>, ClientError> {
        let account_key = EcdsaKey::generate()
            .context("generate key for account")
            .map_err(ClientError::Other)?;
        self.create_or_load_account_inner(account_key, options, CreateAccountMode::Create)
            .await
    }

    /// Create a new acme account using the provided [`EcdsaKey`]
    pub async fn create_account_with_key(
        &self,
        account_key: EcdsaKey,
        options: CreateAccountOptions,
    ) -> Result<Account<'_>, ClientError> {
        self.create_or_load_account_inner(account_key, options, CreateAccountMode::Create)
            .await
    }

    /// Load acme account which is associated with the given [`EcdsaKey`]
    pub async fn load_account(&self, account_key: EcdsaKey) -> Result<Account<'_>, ClientError> {
        self.create_or_load_account_inner(
            account_key,
            CreateAccountOptions {
                only_return_existing: Some(true),
                ..CreateAccountOptions::default()
            },
            CreateAccountMode::Load,
        )
        .await
    }

    async fn create_or_load_account_inner(
        &self,
        account_key: EcdsaKey,
        options: CreateAccountOptions,
        mode: CreateAccountMode,
    ) -> Result<Account<'_>, ClientError> {
        let do_request = async || {
            let response = self
                .post(&self.directory.new_account, Some(&options), &account_key)
                .await
                .context("create account request")?;

            if mode == CreateAccountMode::Create && response.status() == 200 {
                return Err(BoxError::from_static_str(
                    "Tried creating new account, but account already exists",
                )
                .into());
            }

            let location = response
                .header_str(Location::name())
                .map(|location| location.to_owned())
                .context("get location header");

            let account = parse_response::<server::Account>(response).await?;
            // Do this after parsing response, in case we have a failure it will also parse that
            // into a proper Problem error
            let location = location?;

            Ok((location, account))
        };

        let (location, account) = retry_bad_nonce(do_request).await?;

        Ok(Account {
            client: self,
            inner: account,
            credentials: AccountCredentials {
                key: account_key,
                kid: location,
            },
        })
    }

    async fn post(
        &self,
        url: &str,
        payload: Option<&impl Serialize>,
        signer: &impl Signer,
    ) -> Result<Response, ClientError> {
        let mut builder = JWSBuilder::new();
        if let Some(payload) = payload {
            let payload = serde_json::to_vec(payload).context("serialize payload")?;
            builder.set_payload(payload);
        }

        let nonce = if let Some(nonce) = self.nonce.lock().take() {
            nonce
        } else {
            self.fetch_nonce().await?
        };

        builder.try_set_protected_headers(ProtectedHeaderAcme {
            nonce: Cow::Owned(nonce),
            url: Cow::Borrowed(url),
        })?;

        let jws = builder.build_flattened(signer)?;

        let request = self
            .https_client
            .post(url)
            .header(USER_AGENT, identity_header().clone())
            .typed_header(ContentType::jose_json())
            .json(&jws);

        let response = request.send().await?;

        match Self::get_nonce_from_response(&response) {
            Ok(nonce) => {
                *self.nonce.lock() = Some(nonce);
            }
            Err(_) => return Err(response_into_error(response).await),
        }

        Ok(response)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CreateAccountMode {
    Create,
    Load,
    CreateOrLoad,
}

#[derive(Clone, Debug)]
/// Enum of popular acme providers and their directory url
pub enum AcmeProvider {
    LetsEncryptProduction,
    LetsEncryptStaging,
    ZeroSslProduction,
    GoogleTrustServicesProduction,
    GoogleTrustServicesStaging,
}

impl AcmeProvider {
    #[must_use]
    pub fn as_directory_url(&self) -> &str {
        match self {
            Self::LetsEncryptProduction => "https://acme-v02.api.letsencrypt.org/directory",
            Self::LetsEncryptStaging => "https://acme-staging-v02.api.letsencrypt.org/directory",
            Self::ZeroSslProduction => "https://acme.zerossl.com/v2/DV90",
            Self::GoogleTrustServicesProduction => "https://dv.acme-v02.api.pki.goog/directory",
            Self::GoogleTrustServicesStaging => "https://dv.acme-v02.test-api.pki.goog/directory",
        }
    }
}

/// Wrapped [`AcmeClient`] with account info
pub struct Account<'a> {
    client: &'a AcmeClient,
    credentials: AccountCredentials,
    inner: server::Account,
}

struct AccountCredentials {
    key: EcdsaKey,
    kid: String,
}

impl<'a> Account<'a> {
    #[must_use]
    /// Get (local) account state
    pub fn state(&self) -> &server::Account {
        &self.inner
    }

    #[must_use]
    /// Get reference to [`EcdsaKey`] used by this [`Account`]
    pub fn key(&self) -> &EcdsaKey {
        &self.credentials.key
    }

    /// Place a new [`Order`] using this [`Account`]
    pub async fn try_new_order(
        &self,
        mut new_order: NewOrderPayload,
    ) -> Result<Order<'_>, ClientError> {
        if new_order.replaces.is_some() && self.client.directory.renewal_info.is_none() {
            new_order.replaces = None;
        }

        let do_request = async || {
            let response = self
                .post(&self.client.directory.new_order, Some(&new_order))
                .await?;

            let location = response
                .header_str(Location::name())
                .map(|location| location.to_owned())
                .context("get location header");

            let order = parse_response::<server::Order>(response).await?;
            if order.replaces.is_none() && new_order.replaces.is_some() {
                rama_core::telemetry::tracing::warn!("ACME order omitted replacement identifier");
            } else if order.replaces != new_order.replaces {
                return Err(BoxError::from_static_str(
                    "issuer returned an unexpected replacement identifier",
                )
                .into());
            }
            // Do this after parsing response, in case we have a failure it will also parse that
            // into a proper Problem error
            let location = location?;

            Ok((location, order))
        };

        let (location, order) = retry_bad_nonce(do_request).await?;

        Ok(Order {
            account: self,
            url: location,
            inner: order,
        })
    }

    /// Get a list of all the order urls, associated to this [`Account`]
    pub async fn orders(&self) -> Result<server::OrdersList, ClientError> {
        let do_request = async || {
            let response = self
                .post(self.inner.orders.as_deref().unwrap_or_default(), NO_PAYLOAD)
                .await?;

            let orders = parse_response::<server::OrdersList>(response).await?;
            Ok(orders)
        };
        let orders = retry_bad_nonce(do_request).await?;

        Ok(orders)
    }

    /// Get [`Order`] which is stored on the given url
    pub async fn get_order(&self, order_url: &str) -> Result<Order<'_>, ClientError> {
        let do_request = async || {
            let response = self.post(order_url, NO_PAYLOAD).await?;

            let location = response
                .header_str(Location::name())
                .map(|location| location.to_owned())
                .context("get location header");

            let order = parse_response::<server::Order>(response).await?;

            // Do this after parsing response, in case we have a failure it will also parse that
            // into a proper Problem error
            let location = location?;

            Ok((location, order))
        };
        let (location, order) = retry_bad_nonce(do_request).await?;

        Ok(Order {
            account: self,
            url: location,
            inner: order,
        })
    }

    async fn post(
        &self,

        url: &str,
        payload: Option<&impl Serialize>,
    ) -> Result<Response, ClientError> {
        self.client.post(url, payload, &self.credentials).await
    }
}

/// Wrapped [`Account`] with order info
pub struct Order<'a> {
    account: &'a Account<'a>,
    url: String,
    inner: server::Order,
}

impl Signer for AccountCredentials {
    type Signature = <EcdsaKey as Signer>::Signature;
    type Error = BoxError;

    fn set_headers(
        &self,
        protected_headers: &mut Headers,
        _unprotected_headers: &mut Headers,
    ) -> Result<(), Self::Error> {
        protected_headers.try_set_headers(ProtectedHeaderCrypto {
            alg: self.key.alg(),
            key: ProtectedHeaderKey::KeyID(Cow::Borrowed(&self.kid)),
        })?;
        Ok(())
    }

    fn sign(&self, payload: &str) -> Result<Self::Signature, Self::Error> {
        self.key.sign(payload)
    }
}

impl<'a> Order<'a> {
    #[must_use]
    /// Get (local) order state
    pub fn state(&self) -> &server::Order {
        &self.inner
    }

    #[must_use]
    /// Get reference to [`Account`] linked to this [`Order`]
    pub fn account(&self) -> &'a Account<'a> {
        self.account
    }

    /// Refresh [`Order`] state, and return it (and potential retry-after delay in case we want to refresh again)
    ///
    /// This also returns a duration which the server has requested to wait before calling this again if any
    pub async fn refresh(&mut self) -> Result<(&server::Order, Option<Duration>), ClientError> {
        let do_request = async || {
            let response = self.account.post(&self.url, NO_PAYLOAD).await?;
            let retry_after = get_retry_after_duration(&response);
            let order = parse_response::<server::Order>(response).await?;
            Ok((order, retry_after))
        };
        let result = retry_bad_nonce(do_request).await?;
        self.inner = result.0;

        Ok((&self.inner, result.1))
    }

    /// Get list of [`server::Authorization`]s linked to this [`Order`]
    pub async fn get_authorizations(&self) -> Result<Vec<server::Authorization>, ClientError> {
        let mut authz: Vec<server::Authorization> =
            Vec::with_capacity(self.inner.authorizations.len());

        for auth_url in self.inner.authorizations.iter() {
            let auth = self.get_authorization(auth_url.as_str()).await?;
            authz.push(auth);
        }

        Ok(authz)
    }

    /// Get [`server::Authorization`] which is stored on the given url
    pub async fn get_authorization(
        &self,

        authorization_url: &str,
    ) -> Result<server::Authorization, ClientError> {
        let do_request = async || {
            let response = self.account.post(authorization_url, NO_PAYLOAD).await?;

            let authorization = parse_response::<server::Authorization>(response).await?;
            Ok(authorization)
        };

        let authorization = retry_bad_nonce(do_request).await?;

        Ok(authorization)
    }

    /// Finish the current challenge
    ///
    /// This does two things behind the scene
    /// 1. Notify acme server that challenge is ready and should be verified by the server ([`Self::notify_challenge_ready`])
    /// 2. Polls the acme server until the server has verified this challenge and has updated its internal status ([`Self::wait_until_challenge_finished`])
    ///
    /// Note that this (1) has the pre-condition that your challenge is indeed ready:
    /// - for http/tls this means your server is ready to serve the challenge to incoming  clients
    /// - for dns this means your record exists and has the correct value
    ///
    /// An error (underlying http 403) is returned in case the challenge is not ready.
    pub async fn finish_challenge(
        &self,

        challenge: &mut server::Challenge,
    ) -> Result<(), ClientError> {
        self.notify_challenge_ready(challenge).await?;
        self.wait_until_challenge_finished(challenge).await
    }

    /// Notify ACME server that the given challenge is ready
    ///
    /// Server will now try to verify this and we should keep polling the server
    /// with [`Self::wait_until_challenge_finished()`] to wait for the result.
    pub async fn notify_challenge_ready(
        &self,

        challenge: &server::Challenge,
    ) -> Result<(), ClientError> {
        let do_request = async || {
            let response = self.post(&challenge.url, EMPTY_PAYLOAD).await?;

            parse_response::<Empty>(response).await?;
            Ok(())
        };

        retry_bad_nonce(do_request).await?;

        Ok(())
    }

    /// Referesh the given challenge
    ///
    /// This returns a duration which the server has requested to wait before calling this again if any
    pub async fn refresh_challenge(
        &self,

        challenge: &mut server::Challenge,
    ) -> Result<Option<Duration>, ClientError> {
        let do_request = async || {
            let response = self
                .post(&challenge.url, NO_PAYLOAD)
                .await
                .context("refresh challenge request")?;

            let retry = get_retry_after_duration(&response);
            let challenge = parse_response::<server::Challenge>(response).await?;
            Ok((retry, challenge))
        };

        let (retry, new) = retry_bad_nonce(do_request).await?;
        *challenge = new;
        Ok(retry)
    }

    /// Poll acme server until the challenge is finished (challenge.status == server::ChallengeStatus::Valid | server::ChallengeStatus::Invalid)
    pub async fn wait_until_challenge_finished(
        &self,

        challenge: &mut server::Challenge,
    ) -> Result<(), ClientError> {
        loop {
            let retry_wait = self.refresh_challenge(challenge).await?;

            match challenge.status {
                server::ChallengeStatus::Pending | server::ChallengeStatus::Processing => (),
                server::ChallengeStatus::Valid => return Ok(()),
                server::ChallengeStatus::Invalid => {
                    return Err(
                        BoxError::from_static_str("challenge is detected as invalid").into(),
                    );
                }
            }

            sleep(retry_wait.unwrap_or(self.account.client.default_retry_duration)).await;
        }
    }

    /// Keep polling acme server until all [`server::Authorization`]s have finished
    ///
    /// Note for this to work each [`server::Authorization`] needs to have one valid challenge
    pub async fn wait_until_all_authorizations_finished(
        &mut self,
    ) -> Result<&server::Order, ClientError> {
        self.wait_until_status(server::OrderStatus::Ready).await
    }

    /// Finalize the order and request ACME server to generate a certifcate from the provided certificate params
    ///
    /// Note: for this to work all [`server::Authorization`]s need to have finished (order.status == server::OrderStatus::Ready)
    pub async fn finalize<T: AsRef<[u8]>>(
        &mut self,

        csr_der: T,
    ) -> Result<&server::Order, ClientError> {
        let csr = BASE64_URL_SAFE_NO_PAD.encode(csr_der.as_ref());
        let payload = FinalizePayload { csr };

        let do_request = async || {
            let response = self
                .account
                .post(&self.inner.finalize, Some(&payload))
                .await?;

            let order = parse_response::<server::Order>(response).await?;
            Ok(order)
        };

        self.inner = retry_bad_nonce(do_request).await?;

        Ok(&self.inner)
    }

    /// Keep polling acme server until the certificate is ready (order.status == server::OrderStatus::Valid)
    pub async fn wait_until_certificate_ready(&mut self) -> Result<&server::Order, ClientError> {
        self.wait_until_status(server::OrderStatus::Valid).await
    }

    /// Download the certificate generated by the server
    ///
    /// Note: for this to work the certificate needs to be ready (order.status == server::OrderStatus::Valid).
    /// Use [`Self::download_certificate`] instead to also wait for this correct status before downloading.
    pub async fn download_certificate_chain_no_checks(
        &self,
    ) -> Result<Vec<CertificateDer<'static>>, ClientError> {
        let bytes = self.download_certificate_no_checks().await?;

        let cert_chain = CertificateDer::pem_slice_iter(bytes.as_ref())
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse certificate chain pem")?;

        Ok(cert_chain)
    }

    /// Download the certificate generated by the server
    ///
    /// Note: for this to work the certificate needs to be ready (order.status == server::OrderStatus::Valid).
    /// Use [`Self::download_certificate`] instead to also wait for this correct status before downloading.
    pub async fn download_certificate_no_checks(&self) -> Result<Bytes, ClientError> {
        let certificate_url = self
            .inner
            .certificate
            .as_ref()
            .context("read stored certificate url")?;
        let response = self.account.post(certificate_url, NO_PAYLOAD).await?;

        let body = response.into_body();
        let bytes = body.collect().await.context("collect body")?.to_bytes();

        Ok(bytes)
    }

    /// Wait until certificate is ready and then download it
    ///
    /// To directly download the certificate without waiting for the correct status
    /// use [`Self::download_certificate_no_checks`] instead
    pub async fn download_certificate(&mut self) -> Result<Bytes, ClientError> {
        self.wait_until_certificate_ready().await?;
        self.download_certificate_no_checks().await
    }

    /// Wait until certificate is ready and then download it
    ///
    /// To directly download the certificate without waiting for the correct status
    /// use [`Self::download_certificate_no_checks`] instead
    pub async fn download_certificate_chain(
        &mut self,
    ) -> Result<Vec<CertificateDer<'static>>, ClientError> {
        self.wait_until_certificate_ready().await?;
        self.download_certificate_chain_no_checks().await
    }

    /// Keep polling until the order has reached the given status
    pub async fn wait_until_status(
        &mut self,

        status: server::OrderStatus,
    ) -> Result<&server::Order, ClientError> {
        loop {
            let (_, retry_wait) = self.refresh().await?;
            if self.inner.status == status {
                return Ok::<_, ClientError>(&self.inner);
            }
            if self.inner.status == server::OrderStatus::Invalid {
                return Err(BoxError::from_static_str("Order is invalid state").into());
            }

            sleep(retry_wait.unwrap_or(self.account.client.default_retry_duration)).await;
        }
    }

    /// Create [`KeyAuthorization`] for the given challenge
    pub fn create_key_authorization(
        &self,
        challenge: &server::Challenge,
    ) -> Result<KeyAuthorization, BoxError> {
        KeyAuthorization::new(&challenge.token, &self.account.credentials.key.create_jwk())
    }

    /// Create challenge data need for tls-alpn challenge
    ///
    /// This function returns a private private key and certificate which a TLS
    /// backend should expose on port 443 for the identifier. The validator asks for it
    /// under [`common::Identifier::tls_alpn_server_name`]: the domain itself, or the
    /// reverse mapping name of an IP address. The certificate names only the identifier,
    /// as a `dNSName` or as an `iPAddress` ([RFC 8737 section 3], [RFC 8738 section 6]).
    ///
    /// [RFC 8737 section 3]: https://datatracker.ietf.org/doc/html/rfc8737#section-3
    /// [RFC 8738 section 6]: https://datatracker.ietf.org/doc/html/rfc8738#section-6
    pub fn create_tls_challenge_data(
        &self,
        challenge: &server::Challenge,
        identifier: &common::Identifier,
    ) -> Result<(PrivatePkcs8KeyDer<'static>, Certificate), BoxError> {
        ensure_challenge(challenge, &ChallengeType::TlsAlpn01, identifier)?;
        let key_authorization = self.create_key_authorization(challenge)?;
        tls_challenge_certificate(identifier, key_authorization.digest().as_ref())
    }

    /// Create the `dns-01` TXT record value for `challenge` on `identifier`.
    ///
    /// An `ip` identifier is refused: `dns-01` cannot validate it ([RFC 8738 section 7]).
    ///
    /// [RFC 8738 section 7]: https://datatracker.ietf.org/doc/html/rfc8738#section-7
    pub fn create_dns_challenge_value(
        &self,
        challenge: &server::Challenge,
        identifier: &common::Identifier,
    ) -> Result<Box<str>, BoxError> {
        ensure_challenge(challenge, &ChallengeType::Dns01, identifier)?;
        Ok(self
            .create_key_authorization(challenge)?
            .dns_value()
            .into_boxed_str())
    }

    /// Create a key pair and a certificate signing request that names every identifier of
    /// this order: a `dNSName` for a `dns` identifier and an `iPAddress` for an `ip` one.
    ///
    /// Pass the request to [`Self::finalize`] and keep the key for the issued certificate.
    pub fn create_csr(
        &self,
    ) -> Result<
        (
            PrivatePkcs8KeyDer<'static>,
            rcgen::CertificateSigningRequest,
        ),
        BoxError,
    > {
        certificate_signing_request(&self.inner.identifiers)
    }

    async fn post(
        &self,

        url: &str,
        payload: Option<&impl Serialize>,
    ) -> Result<Response, ClientError> {
        self.account.post(url, payload).await
    }
}

/// Refuse `challenge` unless it is of type `expected` and can validate `identifier`.
fn ensure_challenge(
    challenge: &server::Challenge,
    expected: &server::ChallengeType,
    identifier: &common::Identifier,
) -> Result<(), BoxError> {
    if &challenge.r#type != expected {
        return Err(BoxError::from_static_str(
            "challenge is not of the type this data is created for",
        ));
    }
    if !challenge.r#type.validates(identifier) {
        return Err(BoxError::from_static_str(
            "dns-01 cannot validate an ip identifier",
        ));
    }
    Ok(())
}

/// The subject alternative name that certifies `identifier`.
fn subject_alt_name(identifier: CanonicalIdentifier<'_>) -> Result<rcgen::SanType, BoxError> {
    Ok(match identifier {
        CanonicalIdentifier::Dns(domain) => SanType::DnsName(
            domain
                .as_str()
                .try_into()
                .context("encode dns identifier as subject alternative name")?,
        ),
        CanonicalIdentifier::Ip(ip) => SanType::IpAddress(ip),
    })
}

/// A self-signed `tls-alpn-01` certificate for `identifier` carrying `digest`.
pub(crate) fn tls_challenge_certificate(
    identifier: &common::Identifier,
    digest: &[u8],
) -> Result<(PrivatePkcs8KeyDer<'static>, Certificate), BoxError> {
    let mut cert_params = CertificateParams::default();
    cert_params.subject_alt_names = vec![subject_alt_name(identifier.canonical_view())?];
    cert_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    cert_params.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];

    let key_pair = KeyPair::generate().context("generate temporary keypair")?;
    let key_der = key_pair.serialize_der();
    let cert = cert_params
        .self_signed(&key_pair)
        .context("sign certificate params")?;
    Ok((PrivatePkcs8KeyDer::from(key_der), cert))
}

/// A key pair and a certificate signing request naming every one of `identifiers`.
pub(crate) fn certificate_signing_request(
    identifiers: &[common::Identifier],
) -> Result<
    (
        PrivatePkcs8KeyDer<'static>,
        rcgen::CertificateSigningRequest,
    ),
    BoxError,
> {
    if identifiers.is_empty() {
        return Err(BoxError::from_static_str(
            "a certificate signing request needs at least one identifier",
        ));
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    for (index, identifier) in identifiers.iter().enumerate() {
        let canonical = identifier.canonical_view();
        if !identifiers[..index]
            .iter()
            .any(|earlier| earlier.canonical_view() == canonical)
        {
            params.subject_alt_names.push(subject_alt_name(canonical)?);
        }
    }
    let key_pair = KeyPair::generate().context("generate certificate key pair")?;
    let csr = params
        .serialize_request(&key_pair)
        .context("create certificate signing request")?;
    Ok((PrivatePkcs8KeyDer::from(key_pair.serialize_der()), csr))
}

async fn parse_response<T: serde::de::DeserializeOwned + Send + 'static>(
    response: Response,
) -> Result<T, ClientError> {
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.context("collect body")?.to_bytes();

    let result = serde_json::from_slice::<T>(&bytes);
    match result {
        Ok(result) => Ok(result),
        Err(_) => Err(bytes_into_error(parts, bytes).await),
    }
}

async fn response_into_error(response: Response) -> ClientError {
    let (parts, body) = response.into_parts();
    match body.collect().await.context("collect body") {
        Ok(bytes) => bytes_into_error(parts, bytes.to_bytes()).await,
        Err(err) => err.into(),
    }
}

async fn bytes_into_error(response_parts: Parts, bytes: Bytes) -> ClientError {
    let problem = serde_json::from_slice::<server::Problem>(&bytes);
    if let Ok(problem) = problem {
        problem.into()
    } else {
        match bytes.try_into_string().await {
            Ok(body_str) => BoxError::from_static_str("unexpected problem response")
                .context_field("status", response_parts.status)
                .context_str_field("body", body_str),
            Err(err) => err
                .context("body collect err post-error")
                .context_field("status", response_parts.status),
        }
        .into()
    }
}

pub(crate) fn get_retry_after_duration(response: &Response) -> Option<Duration> {
    response
        .headers()
        .typed_get::<RetryAfter>()
        .and_then(|after| match after.after() {
            rama_http::headers::After::DateTime(http_date) => SystemTime::from(http_date)
                .duration_since(now_system_time())
                .ok(),
            rama_http::headers::After::Delay(seconds) => Some(Duration::from(seconds)),
        })
}

async fn retry_bad_nonce<F, Fut, T>(do_request: F) -> Result<T, ClientError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, ClientError>>,
{
    let result = do_request().await;
    if matches!(result, Err(ClientError::Problem(Problem::BadNonce(_)))) {
        do_request().await
    } else {
        result
    }
}

/// Error type which can be returned by the [`AcmeClient`]
pub enum ClientError {
    /// Error returned by the acme server
    Problem(Problem),
    /// Normal [`BoxError`] like we use everywhere else
    Other(BoxError),
}

impl std::fmt::Debug for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Other(opaque_error) => write!(f, "opaque error: {opaque_error:?}"),
            Self::Problem(problem) => write!(f, "problem: {problem:?}"),
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Other(opaque_error) => write!(f, "opaque error: {opaque_error}"),
            Self::Problem(problem) => write!(f, "problem: {problem}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Other(opaque_error) => opaque_error.source(),
            Self::Problem(problem) => problem.source(),
        }
    }
}

impl From<BoxError> for ClientError {
    fn from(value: BoxError) -> Self {
        Self::Other(value)
    }
}

impl From<OpaqueError> for ClientError {
    fn from(value: OpaqueError) -> Self {
        Self::Other(value.into_box_error())
    }
}

impl From<Problem> for ClientError {
    fn from(value: Problem) -> Self {
        Self::Problem(value)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use rama_crypto::dep::x509_parser::{
        certificate::X509Certificate,
        certification_request::X509CertificationRequest,
        extensions::{GeneralName, ParsedExtension},
        oid_registry::Oid,
        prelude::FromDer as _,
    };
    use rama_http::Body;
    use rama_net::address::Domain;
    use server::{ChallengeStatus, ChallengeType};

    use super::*;
    use crate::proto::common::Identifier;

    #[tokio::test]
    async fn directory_errors_report_status_before_decoding() {
        let client = rama_core::service::service_fn(async |_: Request| {
            Ok::<_, std::convert::Infallible>(
                Response::builder().status(503).body(Body::empty()).unwrap(),
            )
        });

        let Err(error) = AcmeClient::try_new("https://ca.test/directory", client).await else {
            panic!("accepted an unavailable directory");
        };

        assert!(format!("{error:?}").contains("503"));
    }

    fn challenge(r#type: server::ChallengeType) -> server::Challenge {
        server::Challenge {
            r#type,
            url: "https://acme.test/chall/1".to_owned(),
            token: "token".to_owned(),
            status: ChallengeStatus::Pending,
            error: None,
        }
    }

    fn names(general_names: &[GeneralName<'_>]) -> Vec<Box<str>> {
        general_names
            .iter()
            .map(|name| match name {
                GeneralName::DNSName(name) => format!("dns:{name}").into_boxed_str(),
                GeneralName::IPAddress(bytes) => format!("ip:{bytes:?}").into_boxed_str(),
                other => format!("other:{other:?}").into_boxed_str(),
            })
            .collect()
    }

    #[test]
    fn signing_requests_name_dns_and_ip_identifiers() {
        let identifiers = [
            Identifier::dns(Domain::example()),
            Identifier::ip(IpAddr::from([192, 0, 2, 1])),
            Identifier::ip(Ipv6Addr::LOCALHOST.into()),
            Identifier::dns("192.0.2.1"),
        ];
        let (_key, csr) = certificate_signing_request(&identifiers).unwrap();
        let (_, request) = X509CertificationRequest::from_der(csr.der()).unwrap();
        assert!(
            request
                .certification_request_info
                .subject
                .iter()
                .next()
                .is_none()
        );
        let san = request
            .requested_extensions()
            .into_iter()
            .flatten()
            .find_map(|extension| match extension {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            names(&san.general_names),
            [
                Box::<str>::from("dns:example.com"),
                format!("ip:{:?}", [192u8, 0, 2, 1]).into_boxed_str(),
                format!("ip:{:?}", Ipv6Addr::LOCALHOST.octets()).into_boxed_str(),
            ]
        );
        certificate_signing_request(&[]).unwrap_err();
    }

    #[test]
    fn signing_requests_deduplicate_canonical_dns_names() {
        let identifiers = [
            Identifier::dns("service.test"),
            Identifier::dns("SERVICE.TEST"),
        ];
        let (_key, csr) = certificate_signing_request(&identifiers).unwrap();
        let (_, request) = X509CertificationRequest::from_der(csr.der()).unwrap();
        let san = request
            .requested_extensions()
            .into_iter()
            .flatten()
            .find_map(|extension| match extension {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .unwrap();
        assert!(
            matches!(san.general_names.as_slice(), [GeneralName::DNSName(name)] if *name == "service.test")
        );
    }

    #[test]
    fn tls_alpn_certificates_name_only_the_identifier() {
        let acme_identifier = Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).unwrap();
        for (identifier, expected) in [
            (
                Identifier::ip(IpAddr::from([192, 0, 2, 1])),
                format!("ip:{:?}", [192u8, 0, 2, 1]).into_boxed_str(),
            ),
            (
                Identifier::dns(Domain::example()),
                Box::<str>::from("dns:example.com"),
            ),
        ] {
            let (_key, certificate) = tls_challenge_certificate(&identifier, &[7; 32]).unwrap();
            let (_, certificate) = X509Certificate::from_der(certificate.der()).unwrap();
            let san = certificate.subject_alternative_name().unwrap().unwrap();
            assert_eq!(names(&san.value.general_names), [expected]);
            let extension = certificate
                .get_extension_unique(&acme_identifier)
                .unwrap()
                .unwrap();
            assert!(extension.critical);
        }
    }

    #[test]
    fn challenge_data_matches_its_challenge_and_identifier() {
        let ip = Identifier::ip(IpAddr::from([192, 0, 2, 1]));
        let dns = Identifier::dns(Domain::example());
        let dns01 = challenge(ChallengeType::Dns01);
        let tls = challenge(ChallengeType::TlsAlpn01);
        ensure_challenge(&dns01, &ChallengeType::Dns01, &ip).unwrap_err();
        ensure_challenge(&dns01, &ChallengeType::Dns01, &dns).unwrap();
        ensure_challenge(&tls, &ChallengeType::TlsAlpn01, &ip).unwrap();
        ensure_challenge(&tls, &ChallengeType::Dns01, &dns).unwrap_err();
    }
}
