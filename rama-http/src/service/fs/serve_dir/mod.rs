use crate::headers::encoding::{
    SupportedEncodings, accept_encoding_qualities, parse_accept_encoding_headers,
    parse_accept_encoding_wildcard_quality,
};
use crate::layer::set_status::SetStatus;
use crate::mime::Mime;
use crate::service::web::response::IntoResponse;
use crate::{Method, Request, Response, StatusCode, StreamingBody};
use bitflags::bitflags;
use rama_core::Service;
use rama_core::bytes::Bytes;
use rama_core::error::BoxError;
use rama_core::error::BoxErrorExt as _;
use rama_core::telemetry::tracing;
use rama_http_types::OriginalRouterUri;
use rama_net::uri::util::percent_encoding::percent_decode;
use rama_utils::include_dir::Dir;
use rama_utils::octets::kib;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::{
    convert::Infallible,
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

pub(crate) mod future;
mod headers;
mod open_file;

#[cfg(test)]
mod tests;

/// Source of directory content - either filesystem or embedded.
#[derive(Clone, Debug)]
enum DirSource {
    Filesystem(PathBuf),
    Embedded(Dir<'static>),
}

const DEFAULT_CAPACITY: usize = kib(64);

/// Service that serves files from a given directory and all its sub directories.
///
/// The `Content-Type` will be guessed from the file extension.
///
/// An empty response with status `404 Not Found` will be returned if:
///
/// - The file doesn't exist
/// - A percent-decoded segment is `..` (literal `..` segments are clamped at the root)
/// - Any segment of the path contains a backslash
/// - Any segment of the path referenced as directory is actually an
///   existing file (`/file.html/something`)
/// - The path is not a valid file name for the platform (e.g. a segment is
///   too long or contains a NUL byte)
/// - Any segment of the path is a hidden entry that is not allowed
///   (see [`ServeDir::with_allowed_hidden_kinds`])
/// - We don't have necessary permissions to read the file
#[derive(Clone, Debug)]
pub struct ServeDir<F = DefaultServeDirFallback> {
    base: DirSource,
    buf_chunk_size: usize,
    symlink_policy: ServeDirSymlinkPolicy,
    file_io: ServeDirFileIo,
    hidden: HiddenPathFilter,
    ignore_multi_range_requests: bool,
    precompressed_variants: Option<PrecompressedVariants>,
    enforce_not_acceptable: bool,
    // This is used to specialise implementation for
    // single files
    variant: ServeVariant,
    fallback: Option<F>,
    call_fallback_on_method_not_allowed: bool,
}

impl ServeDir<DefaultServeDirFallback> {
    /// Create a new [`ServeDir`].
    pub fn new<P>(path: P) -> Self
    where
        P: AsRef<Path>,
    {
        let mut base = PathBuf::from(".");
        base.push(path.as_ref());

        Self::new_with_base(DirSource::Filesystem(base))
    }

    /// Create a new [`ServeDir`] that serves files from embedded content.
    #[must_use]
    pub fn new_embedded(path: Dir<'static>) -> Self {
        Self::new_with_base(DirSource::Embedded(path))
    }

    /// Create a new [`ServeDir`] with the specified directory source and default settings.
    fn new_with_base(base: DirSource) -> Self {
        Self {
            base,
            buf_chunk_size: DEFAULT_CAPACITY,
            symlink_policy: ServeDirSymlinkPolicy::default(),
            file_io: ServeDirFileIo::default(),
            hidden: HiddenPathFilter::default(),
            ignore_multi_range_requests: false,
            precompressed_variants: None,
            enforce_not_acceptable: false,
            variant: ServeVariant::Directory {
                serve_mode: Default::default(),
                redirect_to_trailing_slash: true,
                html_as_default_extension: false,
            },
            fallback: None,
            call_fallback_on_method_not_allowed: false,
        }
    }

    /// Create a new [`ServeDir`] configured to serve a single file.
    pub(crate) fn new_single_file<P>(path: P, mime: Mime) -> Self
    where
        P: AsRef<Path>,
    {
        Self {
            base: DirSource::Filesystem(path.as_ref().to_path_buf()),
            buf_chunk_size: DEFAULT_CAPACITY,
            symlink_policy: ServeDirSymlinkPolicy::default(),
            file_io: ServeDirFileIo::default(),
            // the single file is chosen by the operator, not by the request
            hidden: HiddenPathFilter::allow_all(),
            ignore_multi_range_requests: false,
            precompressed_variants: None,
            enforce_not_acceptable: false,
            variant: ServeVariant::SingleFile { mime },
            fallback: None,
            call_fallback_on_method_not_allowed: false,
        }
    }
}

impl<F> ServeDir<F> {
    rama_utils::macros::generate_set_and_with! {
        /// Set the [`DirectoryServeMode`].
        pub fn directory_serve_mode(mut self, mode: DirectoryServeMode) -> Self {
            match &mut self.variant {
                ServeVariant::Directory { serve_mode, .. } => {
                    *serve_mode = mode;
                    self
                }
                ServeVariant::SingleFile { mime: _ } => self,
            }
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Whether to redirect directory requests without a trailing slash.
        ///
        /// When enabled, a request to `/dir` redirects to `/dir/`. When disabled,
        /// `/dir/index.html` is served directly at `/dir` if
        /// [`DirectoryServeMode::AppendIndexHtml`] is active.
        ///
        /// Has no effect for [`ServeFile`](super::ServeFile) (single-file mode).
        ///
        /// Defaults to `true`.
        pub fn redirect_to_trailing_slash(mut self, redirect: bool) -> Self {
            match &mut self.variant {
                ServeVariant::Directory {
                    redirect_to_trailing_slash,
                    ..
                } => {
                    *redirect_to_trailing_slash = redirect;
                    self
                }
                ServeVariant::SingleFile { mime: _ } => self,
            }
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// If the requested path doesn't specify a file extension, append `.html`
        /// to it before trying to open it. Useful for serving static sites that
        /// link to bare filenames (e.g. `/about` → `/about.html`).
        ///
        /// Has no effect for [`ServeFile`](super::ServeFile) (single-file mode).
        ///
        /// Defaults to `false`.
        pub fn html_as_default_extension(mut self, html_as_default_extension: bool) -> Self {
            match &mut self.variant {
                ServeVariant::Directory { html_as_default_extension: dst, .. } => {
                    *dst = html_as_default_extension;
                    self
                }
                ServeVariant::SingleFile { mime: _ } => self,
            }
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set a specific read buffer chunk size.
        ///
        /// The default capacity is 64kb.
        pub fn buf_chunk_size(mut self, chunk_size: usize) -> Self {
            self.buf_chunk_size = chunk_size;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the filesystem symlink policy.
        ///
        /// Defaults to [`ServeDirSymlinkPolicy::RejectAll`].
        /// This only applies to filesystem-backed services; embedded services
        /// do not resolve filesystem symlinks.
        pub fn symlink_policy(mut self, policy: ServeDirSymlinkPolicy) -> Self {
            self.symlink_policy = policy;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set where the filesystem calls run that find, open and read a file.
        ///
        /// Defaults to [`ServeDirFileIo::BlockingPool`].
        /// This only applies to filesystem-backed services.
        pub fn file_io(mut self, file_io: ServeDirFileIo) -> Self {
            self.file_io = file_io;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Set the kinds of hidden entries that are served.
        ///
        /// Hidden entries are not served by default: a request with a hidden
        /// path segment is handled as if nothing exists at that path, and
        /// directory listings omit hidden entries. This covers filesystem and
        /// embedded sources as well as precompressed variants. Names allowed
        /// via [`ServeDir::with_allowed_hidden_names`] are served regardless.
        ///
        /// Has no effect for [`ServeFile`](super::ServeFile) (single-file mode).
        ///
        /// Defaults to [`ServeDirHiddenKinds::empty`].
        pub fn allowed_hidden_kinds(mut self, kinds: ServeDirHiddenKinds) -> Self {
            if matches!(self.variant, ServeVariant::Directory { .. }) {
                self.hidden.allowed_kinds = kinds;
            }
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Replace the names of hidden entries that are served regardless of
        /// [`ServeDir::with_allowed_hidden_kinds`].
        ///
        /// A name matches a single path segment exactly (case-sensitive),
        /// wherever that segment appears in the path.
        ///
        /// Has no effect for [`ServeFile`](super::ServeFile) (single-file mode).
        ///
        /// Defaults to `.well-known` ([RFC 8615](https://www.rfc-editor.org/rfc/rfc8615)).
        pub fn allowed_hidden_names(
            mut self,
            names: impl IntoIterator<Item: Into<Box<str>>>,
        ) -> Self {
            if matches!(self.variant, ServeVariant::Directory { .. }) {
                self.hidden.allowed_names = names.into_iter().map(Into::into).collect();
            }
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Add a name to the hidden entries that are served regardless of
        /// [`ServeDir::with_allowed_hidden_kinds`].
        ///
        /// See [`ServeDir::with_allowed_hidden_names`] for how names match.
        ///
        /// Has no effect for [`ServeFile`](super::ServeFile) (single-file mode).
        pub fn allow_hidden_name(mut self, name: impl Into<Box<str>>) -> Self {
            if matches!(self.variant, ServeVariant::Directory { .. }) {
                let mut names = self.hidden.allowed_names.to_vec();
                names.push(name.into());
                self.hidden.allowed_names = names.into();
            }
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Configure whether syntactically valid multi-range requests should be ignored.
        ///
        /// When enabled, a request containing multiple byte ranges is served as a normal full
        /// response with status `200 OK`, as if the `Range` header were absent. This check happens
        /// before semantic range validation, so overlapping, reversed, or otherwise unsatisfiable
        /// multi-range requests are also ignored. Malformed range headers and unsatisfiable
        /// single-range requests still result in `416 Range Not Satisfiable`.
        ///
        /// Defaults to `false`.
        pub fn ignore_multi_range_requests(mut self, ignore: bool) -> Self {
            self.ignore_multi_range_requests = ignore;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Informs the service that it should also look for a precompressed gzip
        /// version of _any_ file in the directory.
        ///
        /// Assuming the `dir` directory is being served and `dir/foo.txt` is requested,
        /// a client with an `Accept-Encoding` header that allows the gzip encoding
        /// will receive the file `dir/foo.txt.gz` instead of `dir/foo.txt`.
        /// If the precompressed file is not available, or the client doesn't support it,
        /// the uncompressed version will be served instead.
        /// Both the precompressed version and the uncompressed version are expected
        /// to be present in the directory. Different precompressed variants can be combined.
        pub fn precompressed_gzip(mut self) -> Self {
            self.precompressed_variants
                .get_or_insert(Default::default())
                .gzip = true;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Informs the service that it should also look for a precompressed brotli
        /// version of _any_ file in the directory.
        ///
        /// Assuming the `dir` directory is being served and `dir/foo.txt` is requested,
        /// a client with an `Accept-Encoding` header that allows the brotli encoding
        /// will receive the file `dir/foo.txt.br` instead of `dir/foo.txt`.
        /// If the precompressed file is not available, or the client doesn't support it,
        /// the uncompressed version will be served instead.
        /// Both the precompressed version and the uncompressed version are expected
        /// to be present in the directory. Different precompressed variants can be combined.
        pub fn precompressed_br(mut self) -> Self {
            self.precompressed_variants
                .get_or_insert_default()
                .br = true;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Informs the service that it should also look for a precompressed deflate
        /// version of _any_ file in the directory.
        ///
        /// Assuming the `dir` directory is being served and `dir/foo.txt` is requested,
        /// a client with an `Accept-Encoding` header that allows the deflate encoding
        /// will receive the file `dir/foo.txt.zz` instead of `dir/foo.txt`.
        /// If the precompressed file is not available, or the client doesn't support it,
        /// the uncompressed version will be served instead.
        /// Both the precompressed version and the uncompressed version are expected
        /// to be present in the directory. Different precompressed variants can be combined.
        pub fn precompressed_deflate(mut self) -> Self {
            self.precompressed_variants
                .get_or_insert_default()
                .deflate = true;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Informs the service that it should also look for a precompressed zstd
        /// version of _any_ file in the directory.
        ///
        /// Assuming the `dir` directory is being served and `dir/foo.txt` is requested,
        /// a client with an `Accept-Encoding` header that allows the zstd encoding
        /// will receive the file `dir/foo.txt.zst` instead of `dir/foo.txt`.
        /// If the precompressed file is not available, or the client doesn't support it,
        /// the uncompressed version will be served instead.
        /// Both the precompressed version and the uncompressed version are expected
        /// to be present in the directory. Different precompressed variants can be combined.
        pub fn precompressed_zstd(mut self) -> Self {
            self.precompressed_variants
                .get_or_insert_default()
                .zstd = true;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Respond `406 Not Acceptable` when the client's `Accept-Encoding` rejects every
        /// variant of the file, including the uncompressed one (e.g. `*;q=0`).
        ///
        /// Disabled by default, in which case the uncompressed file is served, as
        /// RFC 9110 §12.5.3 allows. The compression layers enable this by default.
        pub fn enforce_not_acceptable(mut self, enable: bool) -> Self {
            self.enforce_not_acceptable = enable;
            self
        }
    }

    /// Set the fallback service.
    ///
    /// This service will be called if there is no file at the path of the request.
    ///
    /// The status code returned by the fallback will not be altered. Use
    /// [`ServeDir::not_found_service`] to set a fallback and always respond with `404 Not Found`.
    pub fn fallback<F2>(self, new_fallback: F2) -> ServeDir<F2> {
        ServeDir {
            base: self.base,
            buf_chunk_size: self.buf_chunk_size,
            symlink_policy: self.symlink_policy,
            file_io: self.file_io,
            hidden: self.hidden,
            ignore_multi_range_requests: self.ignore_multi_range_requests,
            precompressed_variants: self.precompressed_variants,
            enforce_not_acceptable: self.enforce_not_acceptable,
            variant: self.variant,
            fallback: Some(new_fallback),
            call_fallback_on_method_not_allowed: self.call_fallback_on_method_not_allowed,
        }
    }

    /// Set the fallback service and override the fallback's status code to `404 Not Found`.
    ///
    /// This service will be called if there is no file at the path of the request.
    #[must_use]
    pub fn not_found_service<F2>(self, new_fallback: F2) -> ServeDir<SetStatus<F2>> {
        self.fallback(SetStatus::new(new_fallback, StatusCode::NOT_FOUND))
    }

    rama_utils::macros::generate_set_and_with! {
        /// Customize whether or not to call the fallback for requests that aren't `GET` or `HEAD`.
        ///
        /// Defaults to not calling the fallback and instead returning `405 Method Not Allowed`.
        pub fn call_fallback_on_method_not_allowed(mut self, call_fallback: bool) -> Self {
            self.call_fallback_on_method_not_allowed = call_fallback;
            self
        }
    }

    /// Call the service and get a future that contains any `std::io::Error` that might have
    /// happened.
    ///
    /// This only returns I/O errors encountered while serving the request. Invalid request paths
    /// and unsupported methods are represented as responses. When a fallback is configured,
    /// errors that the default service would convert to `404 Not Found` call the fallback instead
    /// of being returned.
    ///
    /// By default `<ServeDir as Service<_>>::serve` will handle IO errors and convert them into
    /// responses. It does that by converting [`std::io::ErrorKind::NotFound`],
    /// [`std::io::ErrorKind::PermissionDenied`], [`std::io::ErrorKind::NotADirectory`] and
    /// [`std::io::ErrorKind::InvalidFilename`] to `404 Not Found`. Any other error is converted
    /// to `500 Internal Server Error` and will also be logged with `tracing`.
    ///
    /// If you want to manually control how the error response is generated you can make a new
    /// service that wraps a `ServeDir` and calls `try_call` instead of `serve`.
    pub async fn try_call<ReqBody, FResBody>(
        &self,
        req: Request<ReqBody>,
    ) -> Result<Response, std::io::Error>
    where
        F: Service<Request<ReqBody>, Output = Response<FResBody>, Error = Infallible> + Clone,
        FResBody: StreamingBody<Data = Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
    {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            if self.call_fallback_on_method_not_allowed
                && let Some(fallback) = self.fallback.as_ref()
            {
                return future::serve_fallback(fallback, req).await;
            }

            return Ok(future::method_not_allowed());
        }

        // Canonicalize per RFC 3986 first so `.`/`..` segments (including
        // percent-encoded ones) are resolved and clamped to the path root
        // before mapping to the filesystem; `build_and_validate_path` then
        // rejects anything that survives as a defensive backstop.
        let canonical_uri = req.uri().clone().canonicalize();

        let requested_path = canonical_uri.path_or_root();
        let Some(path_to_file) =
            self.variant
                .build_and_validate_path(&self.base, requested_path.as_ref(), &self.hidden)
        else {
            return if let Some(fallback) = self.fallback.as_ref() {
                future::serve_fallback(fallback, req).await
            } else {
                Ok(future::not_found())
            };
        };

        // The request stays whole, body and extensions included, for the fallback.
        let (parts, body) = req.into_parts();
        let supported = self.precompressed_variants.unwrap_or_default();
        let accepted: Vec<_> = parse_accept_encoding_headers(&parts.headers, supported).collect();
        let negotiated_encodings: Vec<_> = accept_encoding_qualities(
            &accepted,
            parse_accept_encoding_wildcard_quality(&parts.headers),
            supported,
        )
        .collect();
        let file_request = open_file::FileRequest::new(
            &parts,
            negotiated_encodings,
            self.ignore_multi_range_requests,
            self.buf_chunk_size,
            self.enforce_not_acceptable,
        );

        // Under a router mount the client's URI still carries the stripped prefix.
        let effective = parts.uri.path_or_root();
        let public_uri = parts
            .extensions
            .get_ref::<OriginalRouterUri>()
            .filter(|original| {
                // Only a URI this one is the rest of; a rewritten path stands on its own.
                effective == "/" || original.0.path_or_root().ends_with(&*effective)
            })
            .map_or_else(|| parts.uri.clone(), |original| original.0.clone());
        let open_file_result = open_file::open_file(
            self.variant.clone(),
            path_to_file,
            public_uri,
            file_request,
            &self.base,
            open_file::PathAccess {
                symlink_policy: self.symlink_policy,
                hidden: &self.hidden,
            },
            self.file_io,
        )
        .await;

        let fallback_and_request = self
            .fallback
            .as_ref()
            .map(|fallback| (fallback, Request::from_parts(parts, body)));
        let vary_accept_encoding =
            self.precompressed_variants.is_some() || self.enforce_not_acceptable;
        future::consume_open_file_result(
            open_file_result,
            fallback_and_request,
            vary_accept_encoding,
        )
        .await
    }
}

impl<ReqBody, F, FResBody> Service<Request<ReqBody>> for ServeDir<F>
where
    ReqBody: Send + 'static,
    F: Service<Request<ReqBody>, Output = Response<FResBody>, Error = Infallible> + Clone,
    FResBody: StreamingBody<Data = Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        let result = self.try_call(req).await;
        Ok(result.unwrap_or_else(|err| {
            if future::should_return_not_found(&err) {
                StatusCode::NOT_FOUND.into_response()
            } else {
                tracing::error!("Failed to read file: {err:?}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }))
    }
}

/// Where [`ServeDir`]/[`ServeFile`](super::ServeFile) run the filesystem calls that
/// find, open and read a requested file.
///
/// A file too large to be read whole streams its contents through the blocking
/// pool in either mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServeDirFileIo {
    /// On the Tokio blocking pool, so a slow filesystem never holds up an async worker.
    #[default]
    BlockingPool,
    /// On the async worker serving the request, saving two thread handoffs per request.
    ///
    /// Meant for trees on a local disk whose files stay in the page cache: every
    /// call blocks that worker, and the tasks waiting on it, for as long as it takes.
    Worker,
}

/// Controls whether [`ServeDir`]/[`ServeFile`](super::ServeFile) follow filesystem
/// symlinks when resolving a requested path.
///
/// The policy governs the **request-supplied** path components below the
/// configured root: those are the path-traversal escape vector. The configured
/// root (or single-file target) is operator-trusted and is served even if it is
/// itself a symlink (e.g. a blue-green `current -> releases/N` deploy).
///
/// # Security caveat
///
/// Symlink rejection is **best-effort**: it is enforced by stat-ing each path
/// component and then opening the file, which is two separate resolutions
/// (a TOCTOU window). If the served tree is writable by untrusted parties a
/// component could be swapped for a symlink between the check and the open.
/// `RejectAll` is therefore not a substitute for serving from a root that is
/// not writable by untrusted parties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServeDirSymlinkPolicy {
    #[default]
    /// Reject any requested path component that is a symlink (final or intermediate).
    RejectAll,
    /// Allow the final requested path component to be a symlink, but reject symlinked
    /// intermediate directory components.
    AllowFinalComponent,
    /// Allow filesystem symlinks. This restores the historical follow-symlinks behavior.
    AllowAll,
}

impl fmt::Display for ServeDirSymlinkPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::RejectAll => "reject-all",
                Self::AllowFinalComponent => "allow-final-component",
                Self::AllowAll => "allow-all",
            }
        )
    }
}

impl FromStr for ServeDirSymlinkPolicy {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        rama_utils::macros::match_ignore_ascii_case_str! {
            match(s) {
                "reject-all" | "reject_all" => Ok(Self::RejectAll),
                "allow-final-component" | "allow_final_component" => Ok(Self::AllowFinalComponent),
                "allow-all" | "allow_all" => Ok(Self::AllowAll),
                _ => Err(BoxError::from_static_str("invalid ServeDirSymlinkPolicy str")),
            }
        }
    }
}

impl TryFrom<&str> for ServeDirSymlinkPolicy {
    type Error = BoxError;

    #[inline]
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectoryServeMode {
    #[default]
    /// If the requested path is a directory append `index.html`.
    ///
    /// This is useful for static sites
    AppendIndexHtml,
    /// If the requested path is a directory
    /// handle it as resource "not found" (404).
    NotFound,
    /// Show the file tree of the directory as file tree
    /// which can be navigated.
    #[cfg(feature = "html")]
    HtmlFileList,
}

impl fmt::Display for DirectoryServeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::AppendIndexHtml => "append-index",
                Self::NotFound => "not-found",
                #[cfg(feature = "html")]
                Self::HtmlFileList => "html-file-list",
            }
        )
    }
}

impl FromStr for DirectoryServeMode {
    type Err = BoxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        rama_utils::macros::match_ignore_ascii_case_str! {
            match(s) {
                "append-index" | "append_index" => Ok(Self::AppendIndexHtml),
                "not-found" | "not_found" => Ok(Self::NotFound),
                "html-file-list" | "html_file_list" => html_file_list_from_str(),
                _ => Err(BoxError::from_static_str("invalid DirectoryServeMode str")),
            }
        }
    }
}

#[inline(always)]
fn html_file_list_from_str() -> Result<DirectoryServeMode, BoxError> {
    #[cfg(feature = "html")]
    {
        Ok(DirectoryServeMode::HtmlFileList)
    }
    #[cfg(not(feature = "html"))]
    {
        Err(BoxError::from_static_str(
            "invalid DirectoryServeMode str: html file list requires html feature",
        ))
    }
}

impl TryFrom<&str> for DirectoryServeMode {
    type Error = BoxError;

    #[inline]
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

// Allow the ServeDir service to be used in the ServeFile service
// with almost no overhead
#[derive(Clone, Debug)]
enum ServeVariant {
    Directory {
        serve_mode: DirectoryServeMode,
        /// If true, requests for directories without a trailing slash redirect
        /// to the slash-terminated URI before the directory is served.
        redirect_to_trailing_slash: bool,
        /// If true, requests for a path without a file extension that doesn't
        /// resolve to anything will be retried with `.html` appended.
        html_as_default_extension: bool,
    },
    SingleFile {
        mime: Mime,
    },
}

impl ServeVariant {
    /// Build and validate the file path based on the serve variant and requested path.
    /// Returns None if the path is invalid or unsafe.
    fn build_and_validate_path(
        &self,
        source: &DirSource,
        requested_path: &str,
        hidden: &HiddenPathFilter,
    ) -> Option<PathBuf> {
        match self {
            Self::Directory { .. } => {
                let path = requested_path.trim_start_matches('/');

                let path_decoded = percent_decode(path.as_ref()).decode_utf8().ok()?;

                // Reject path-traversal (`..`), absolute paths, smuggled
                // prefixes (`/foo/c:/bar`, #204) and reserved device names via
                // the shared utils primitive, then map the cleaned relative path
                // under the configured root.
                let relative = rama_utils::fs::sanitize_relative_path(&*path_decoded).ok()?;
                if hidden.hides_path(&relative) {
                    return None;
                }

                let mut path_to_file = match source {
                    DirSource::Filesystem(base_path) => base_path.clone(),
                    DirSource::Embedded(_) => PathBuf::new(), // For embedded files, we don't need a filesystem path
                };
                path_to_file.push(relative);
                Some(path_to_file)
            }
            Self::SingleFile { mime: _ } => match source {
                DirSource::Filesystem(base_path) => Some(base_path.clone()),
                DirSource::Embedded(_) => Some(PathBuf::new()), // For embedded single file
            },
        }
    }
}

bitflags! {
    /// Kinds of hidden entries that [`ServeDir`] serves anyway.
    ///
    /// See [`ServeDir::with_allowed_hidden_kinds`]. The empty set, the default,
    /// serves no hidden entries at all.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ServeDirHiddenKinds: u8 {
        /// Entries whose name starts with a `.`, such as `.env` or `.git`.
        const DOT_PREFIXED = 1 << 0;
        /// Filesystem entries carrying the hidden file attribute.
        ///
        /// Only Windows exposes this attribute; elsewhere, and for embedded
        /// sources, no entry is of this kind.
        const HIDDEN_ATTRIBUTE = 1 << 1;
    }
}

/// Decides which path segments [`ServeDir`] treats as hidden.
#[derive(Debug, Clone)]
struct HiddenPathFilter {
    allowed_kinds: ServeDirHiddenKinds,
    allowed_names: Arc<[Box<str>]>,
}

impl Default for HiddenPathFilter {
    fn default() -> Self {
        Self {
            allowed_kinds: ServeDirHiddenKinds::empty(),
            // RFC 8615: ACME http-01 and security.txt live here
            allowed_names: Arc::new([Box::from(".well-known")]),
        }
    }
}

impl HiddenPathFilter {
    fn allow_all() -> Self {
        Self {
            allowed_kinds: ServeDirHiddenKinds::all(),
            allowed_names: Arc::new([]),
        }
    }

    #[cfg(windows)]
    fn allows_all(&self) -> bool {
        self.allowed_kinds.is_all()
    }

    fn is_allowed_name(&self, name: &OsStr) -> bool {
        self.allowed_names
            .iter()
            .any(|allowed| allowed.as_bytes() == name.as_encoded_bytes())
    }

    /// Whether `name` alone marks the segment as hidden.
    fn hides_name(&self, name: &OsStr) -> bool {
        !self
            .allowed_kinds
            .contains(ServeDirHiddenKinds::DOT_PREFIXED)
            && name.as_encoded_bytes().starts_with(b".")
            && !self.is_allowed_name(name)
    }

    /// Whether any normal segment of `path` is hidden by name.
    fn hides_path(&self, path: &Path) -> bool {
        path.components()
            .any(|component| matches!(component, Component::Normal(name) if self.hides_name(name)))
    }

    #[cfg(windows)]
    fn checks_attributes(&self) -> bool {
        !self
            .allowed_kinds
            .contains(ServeDirHiddenKinds::HIDDEN_ATTRIBUTE)
    }

    /// Whether the Windows file `attributes` of the entry `name` mark it as hidden.
    #[cfg(windows)]
    fn hides_attributes(&self, name: &OsStr, attributes: u32) -> bool {
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

        self.checks_attributes()
            && attributes & FILE_ATTRIBUTE_HIDDEN != 0
            && !self.is_allowed_name(name)
    }
}

/// The default fallback service used with [`ServeDir`].
#[derive(Debug, Clone, Copy)]
pub struct DefaultServeDirFallback(Infallible);

impl<ReqBody> Service<Request<ReqBody>> for DefaultServeDirFallback
where
    ReqBody: Send + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, _req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        match self.0 {}
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PrecompressedVariants {
    gzip: bool,
    deflate: bool,
    br: bool,
    zstd: bool,
}

impl SupportedEncodings for PrecompressedVariants {
    fn gzip(&self) -> bool {
        self.gzip
    }

    fn deflate(&self) -> bool {
        self.deflate
    }

    fn br(&self) -> bool {
        self.br
    }

    fn zstd(&self) -> bool {
        self.zstd
    }
}
