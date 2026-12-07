use std::{error::Error, fmt, io};

use rama_core::{bytes::Bytes, error::BoxError};

use crate::proto::ProtocolError;

/// Error returned by a FastCGI exchange.
pub struct ClientError {
    pub(super) kind: ClientErrorKind,
    source: Option<BoxError>,
    stderr: Bytes,
}

#[derive(Debug)]
pub(super) enum ClientErrorKind {
    IO,
    Protocol,
    ApplicationFailed(u32),
    /// Backend sent `FCGI_END_REQUEST` with `FCGI_OVERLOADED`.
    Overloaded,
    /// Backend sent `FCGI_END_REQUEST` with `FCGI_CANT_MPX_CONN`.
    CantMpxConn,
    /// Backend sent `FCGI_END_REQUEST` with `FCGI_UNKNOWN_ROLE`.
    UnknownRole,
}

impl ClientError {
    pub(super) fn io(err: io::Error) -> Self {
        Self {
            kind: ClientErrorKind::IO,
            source: Some(err.into()),
            stderr: Bytes::new(),
        }
    }

    pub(super) fn protocol(err: impl Into<BoxError>) -> Self {
        Self {
            kind: ClientErrorKind::Protocol,
            source: Some(err.into()),
            stderr: Bytes::new(),
        }
    }

    pub(super) fn read_record(err: ProtocolError) -> Self {
        match err {
            ProtocolError::IO(err) => Self::io(err),
            err => Self::protocol(err),
        }
    }

    pub(super) fn with_stderr(kind: ClientErrorKind, stderr: Bytes) -> Self {
        Self {
            kind,
            source: None,
            stderr,
        }
    }

    pub(crate) fn application_failed(app_status: u32, stderr: Bytes) -> Self {
        Self::with_stderr(ClientErrorKind::ApplicationFailed(app_status), stderr)
    }

    /// Returns the application exit status when the backend fails to produce a usable response.
    /// The HTTP bridge can report status zero if the declared response length is incorrect.
    pub fn app_status(&self) -> Option<u32> {
        match self.kind {
            ClientErrorKind::ApplicationFailed(status) => Some(status),
            _ => None,
        }
    }

    /// Returns the capped FastCGI STDERR bytes from a completed exchange,
    /// or an empty slice when no diagnostic was retained.
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Returns `true` if the backend reported it is temporarily overloaded.
    ///
    /// A retry layer may use this to route the request to a different backend.
    pub fn is_overloaded(&self) -> bool {
        matches!(self.kind, ClientErrorKind::Overloaded)
    }

    /// Returns `true` if the backend cannot handle concurrent requests on this
    /// connection (`FCGI_CANT_MPX_CONN`).
    ///
    /// The caller should open a fresh connection and resend the request.
    pub fn is_cant_mpx_conn(&self) -> bool {
        matches!(self.kind, ClientErrorKind::CantMpxConn)
    }

    /// Returns `true` if the backend did not recognise the requested role.
    pub fn is_unknown_role(&self) -> bool {
        matches!(self.kind, ClientErrorKind::UnknownRole)
    }
}

impl fmt::Debug for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientError")
            .field("kind", &self.kind)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ClientErrorKind::IO => write!(f, "fastcgi client: I/O error (discard the connection)"),
            ClientErrorKind::Protocol => write!(f, "fastcgi client: protocol error"),
            ClientErrorKind::ApplicationFailed(status) => write!(
                f,
                "fastcgi client: application failed to produce a usable response (app_status={status})"
            ),
            ClientErrorKind::Overloaded => {
                write!(f, "fastcgi client: backend is overloaded (FCGI_OVERLOADED)")
            }
            ClientErrorKind::CantMpxConn => write!(
                f,
                "fastcgi client: connection cannot be multiplexed (FCGI_CANT_MPX_CONN)"
            ),
            ClientErrorKind::UnknownRole => write!(
                f,
                "fastcgi client: backend does not recognise the role (FCGI_UNKNOWN_ROLE)"
            ),
        }
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|error| error as _)
    }
}
