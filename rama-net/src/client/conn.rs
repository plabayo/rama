use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use rama_core::{Service, extensions::ExtensionsRef, service::BoxService};

use super::ConnectionError;

#[derive(Clone)]
/// The established connection to a server returned for the http client to be used.
pub struct EstablishedClientConnection<S, Input> {
    /// The `Input` for which a connection was established.
    pub input: Input,
    /// The established connection stream/service/... to the server.
    pub conn: S,
}

impl<S: fmt::Debug, Input: fmt::Debug> fmt::Debug for EstablishedClientConnection<S, Input> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstablishedClientConnection")
            .field("input", &self.input)
            .field("conn", &self.conn)
            .finish()
    }
}

/// Glue trait that is used as the Connector trait bound for
/// clients establishing a connection on one layer or another.
///
/// Can also be manually implemented as an alternative [`Service`] trait,
/// but from a Rama POV it is mostly used for UX trait bounds.
pub trait ConnectorService<Input>: Send + Sync + 'static {
    /// Connection returned by the [`ConnectorService`]
    type Connection: Send + ExtensionsRef;

    /// Establish a connection, which often involves some kind of handshake,
    /// or connection revival.
    ///
    /// Service-specific errors are normalized into [`ConnectionError`] at this
    /// boundary so connector combinators can reason about connection failures
    /// without knowing every concrete error type in the stack.
    fn connect(
        &self,
        input: Input,
    ) -> impl Future<
        Output = Result<EstablishedClientConnection<Self::Connection, Input>, ConnectionError>,
    > + Send
    + '_;
}

pin_project_lite::pin_project! {
    // Every connector layer normalizes errors. Keep this to one future type
    // per layer so deeply nested clients stay within the default trait depth.
    struct ConnectFuture<F> {
        #[pin]
        inner: F,
    }
}

impl<F, T, E> Future for ConnectFuture<F>
where
    F: Future<Output = Result<T, E>>,
    E: Into<ConnectionError>,
{
    type Output = Result<T, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.project().inner.poll(cx).map_err(Into::into)
    }
}

impl<S, Input, Connection> ConnectorService<Input> for S
where
    S: Service<
            Input,
            Output = EstablishedClientConnection<Connection, Input>,
            Error: Into<ConnectionError>,
        >,
    Connection: Send + ExtensionsRef,
{
    type Connection = Connection;

    fn connect(
        &self,
        input: Input,
    ) -> impl Future<
        Output = Result<EstablishedClientConnection<Self::Connection, Input>, ConnectionError>,
    > + Send
    + '_ {
        ConnectFuture {
            inner: self.serve(input),
        }
    }
}

/// A [`ConnectorService`] which only job is to [`Box`]
/// the created [`Service`] by the inner [`ConnectorService`].
#[derive(Debug, Clone, ExtensionsRef)]
pub struct BoxedConnectorService<S>(S);

impl<S> BoxedConnectorService<S> {
    /// Create a new [`BoxedConnectorService`].
    pub fn new(connector: S) -> Self {
        Self(connector)
    }
}

impl<S, Input, Svc> Service<Input> for BoxedConnectorService<S>
where
    S: ConnectorService<Input, Connection = Svc>,
    Svc: Service<Input>,
    Input: Send + 'static,
{
    type Output = EstablishedClientConnection<BoxService<Input, Svc::Output, Svc::Error>, Input>;
    type Error = ConnectionError;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        let EstablishedClientConnection { input, conn: svc } = self.0.connect(input).await?;
        Ok(EstablishedClientConnection {
            input,
            conn: svc.boxed(),
        })
    }
}

#[cfg(test)]
mod tests {
    use core::{convert::Infallible, fmt, future, mem::size_of_val};

    use rama_core::{ServiceInput, service::service_fn};
    use rama_utils::octets::kib;

    use super::*;
    use crate::client::{ConnectionErrorDomain, ConnectionErrorKind};

    #[derive(Debug)]
    struct LegacyError;

    impl fmt::Display for LegacyError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("legacy connector error")
        }
    }

    impl core::error::Error for LegacyError {}

    #[derive(Debug)]
    struct LegacyFailingConnector;

    impl Service<()> for LegacyFailingConnector {
        type Output = EstablishedClientConnection<ServiceInput<()>, ()>;
        type Error = rama_core::error::BoxError;

        async fn serve(&self, _input: ()) -> Result<Self::Output, Self::Error> {
            Err(Box::new(LegacyError))
        }
    }

    #[derive(Debug)]
    struct ClassifiedFailingConnector;

    impl Service<()> for ClassifiedFailingConnector {
        type Output = EstablishedClientConnection<ServiceInput<()>, ()>;
        type Error = ConnectionError;

        async fn serve(&self, _input: ()) -> Result<Self::Output, Self::Error> {
            Err(ConnectionError::transport(
                LegacyError,
                ConnectionErrorKind::Unavailable,
            ))
        }
    }

    #[derive(Debug)]
    struct SuccessfulConnector;

    impl Service<usize> for SuccessfulConnector {
        type Output = EstablishedClientConnection<ServiceInput<()>, usize>;
        type Error = Infallible;

        async fn serve(&self, input: usize) -> Result<Self::Output, Self::Error> {
            Ok(EstablishedClientConnection {
                input,
                conn: ServiceInput::new(()),
            })
        }
    }

    #[test]
    fn connector_future_does_not_duplicate_inner_state() {
        // Real connector stacks retain inputs and handshake state across awaits.
        // Normalizing an error must not reserve another copy of that state.
        let connector = service_fn(|input: [u8; kib(4)]| async move {
            future::ready(()).await;
            Ok::<_, Infallible>(EstablishedClientConnection {
                input,
                conn: ServiceInput::new(()),
            })
        });
        let inner = connector.serve([0; kib(4)]);
        let normalized = connector.connect([0; kib(4)]);
        let inner_size = size_of_val(&inner);
        let normalized_size = size_of_val(&normalized);

        assert!(
            normalized_size <= inner_size + size_of::<usize>(),
            "error normalization grew the future from {inner_size} to {normalized_size} bytes",
        );
    }

    #[tokio::test]
    async fn connector_service_normalizes_legacy_errors() {
        let error = LegacyFailingConnector.connect(()).await.unwrap_err();

        assert_eq!(error.domain(), ConnectionErrorDomain::Unknown);
        assert_eq!(error.kind(), ConnectionErrorKind::Other);
        assert_eq!(error.to_string(), "legacy connector error");
    }

    #[tokio::test]
    async fn connector_service_preserves_classified_errors() {
        let error = ClassifiedFailingConnector.connect(()).await.unwrap_err();

        assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
        assert_eq!(error.kind(), ConnectionErrorKind::Unavailable);
        assert_eq!(error.to_string(), "legacy connector error");
    }

    #[tokio::test]
    async fn connector_service_preserves_successful_input() {
        let established = SuccessfulConnector.connect(42).await.unwrap();

        assert_eq!(established.input, 42);
    }
}
