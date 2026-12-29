#[cfg(feature = "dial9")]
pub mod dial9;

use core::{fmt::Debug, hash::Hash};
use std::time::Duration;

use super::conn::{ConnectorService, EstablishedClientConnection};
use super::{ConnectionError, ConnectionErrorKind};

use rama_core::error::BoxError;
use rama_core::extensions::{Extension, Extensions, ExtensionsRef};
use rama_core::futures::FutureExt as _;
use rama_core::telemetry::tracing::trace;
use rama_core::{Layer, Service};
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with};

use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout, timeout_at};

#[cfg(feature = "opentelemetry")]
#[cfg_attr(docsrs, doc(cfg(feature = "opentelemetry")))]
pub mod metrics;

mod admission;
#[doc(inline)]
pub use admission::{ConnectionAdmission, ConnectionAdmissionLease, ConnectionAdmissionPolicy};

mod drain;

mod exclusive;
#[doc(inline)]
pub use exclusive::{LeasedConnection, LruDropPool, ReuseStrategy};

mod identifier;
#[doc(inline)]
pub use identifier::{BasicConnId, BasicConnIdentifier, PoolPartition};

pub mod multiplex;
#[doc(inline)]
pub use multiplex::{
    MultiplexPool, MultiplexSlot, MultiplexedConnection, MuxSelection, SaturationPolicy,
};

mod reuse;
#[doc(inline)]
pub use reuse::{ConnectionReuse, ConnectionReusePolicy, ReuseKey};

/// [`Pool`] implements the storage part of a connection pool. This storage
/// also decides which connection it returns for a given ID or when the caller asks to
/// remove one, this results in the storage deciding which mode we use for connection
/// reuse and dropping (eg FIFO for reuse and LRU for dropping conn when pool is full)
pub trait Pool<C, ID>: Send + Sync + 'static {
    type Connection: Send + ExtensionsRef;
    type CreatePermit: Send;

    /// Get a compatible connection, or a permit to establish a new connection.
    ///
    /// Implementations read a connection's [`ConnectionReuse`] once, in
    /// `create`, and only hand it to requests whose key matches its key.
    /// Pools which retain connections must honor [`ConnectionAdmission`] before
    /// handout and hold its lease until consumed or dropped. Evaluate providers
    /// and compatibility policies outside storage and admission locks.
    ///
    /// A [`Pool::CreatePermit`] is needed to add a new connection to the pool. Depending on how
    /// the [`Pool::CreatePermit`] is used a pool can implement policies for max connection and max
    /// total connections.
    ///
    /// `deadline` is when the caller stops waiting, if it does: a pool that lets
    /// a checkout wait for another's connect has it dial its own by then.
    fn get_conn(
        &self,
        id: &ID,
        input: &Extensions,
        deadline: Option<Instant>,
    ) -> impl Future<
        Output = Result<ConnectionResult<Self::Connection, Self::CreatePermit>, BoxError>,
    > + Send;

    /// The connection `create_permit` was for could not be established. Pools
    /// that let checkouts wait for it instead of dialing fail them alike.
    fn abandon(&self, create_permit: Self::CreatePermit, error: &ConnectionError);

    /// Admit the establishing request before publishing its new connection.
    ///
    /// Retaining pools reserve any [`ConnectionAdmission`] resources against
    /// `input` before exposing the connection to concurrent checkouts. Obtain
    /// the creation permit from [`Self::get_conn`].
    fn create(
        &self,
        id: ID,
        conn: C,
        create_permit: Self::CreatePermit,
        input: &Extensions,
    ) -> impl Future<Output = Result<Self::Connection, BoxError>> + Send;
}

/// Result returned by a successful call to [`Pool::get_conn`]
pub enum ConnectionResult<C, P> {
    /// Connection which matches given ID and is ready to be used
    Connection(C),
    /// If no connection is found for the given ID a [`Pool::CreatePermit`]
    /// is returned. This permit can be used to create/add a new connection to the pool.
    CreatePermit(P),
}

impl<C: Debug, P: Debug> Debug for ConnectionResult<C, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connection(arg0) => f.debug_tuple("Connection").field(arg0).finish(),
            Self::CreatePermit(arg0) => f.debug_tuple("CreatePermit").field(arg0).finish(),
        }
    }
}

#[derive(Debug, Clone, Default, Extension)]
#[non_exhaustive]
/// Connection pool that doesn't store connections and has no limits.
///
/// Basically this pool operates like there would be no connection pooling.
/// Can be used in places where were we work with a [`PooledConnector`], but
/// don't want connection pooling to happen. Since every request establishes
/// its own connection, resource admission remains with the transport itself.
pub struct NoPool;

impl<C, ID> Pool<C, ID> for NoPool
where
    C: Send + ExtensionsRef + 'static,
    ID: Clone + Send + Sync + PartialEq + 'static,
{
    type Connection = C;
    type CreatePermit = ();

    async fn get_conn(
        &self,
        _id: &ID,
        _input: &Extensions,
        _deadline: Option<Instant>,
    ) -> Result<ConnectionResult<Self::Connection, Self::CreatePermit>, BoxError> {
        Ok(ConnectionResult::CreatePermit(()))
    }

    fn abandon(&self, _create_permit: (), _error: &ConnectionError) {}

    async fn create(
        &self,
        _id: ID,
        conn: C,
        _permit: Self::CreatePermit,
        _input: &Extensions,
    ) -> Result<Self::Connection, BoxError> {
        Ok(conn)
    }
}

#[expect(dead_code)]
#[derive(Debug)]
/// Active slot is able to actively use a connection to make requests.
/// They are used to track 'active' connections inside the pool
pub struct ActiveSlot(OwnedSemaphorePermit);

#[expect(dead_code)]
#[derive(Debug)]
/// Pool slot is needed to add a connection to the pool. Poolslots have
/// a one to one mapping to connections inside the pool, and are used
/// to track the 'total' connections inside the pool
pub struct PoolSlot(OwnedSemaphorePermit);

/// [`ReqToConnID`] is used to convert a `Input` to a connection ID. These IDs
/// are not unique and multiple connections can have the same ID. IDs are used
/// to filter which connections can be used for a specific input in a way that
/// is independent of what an input is.
///
/// Identifiers serving partitioned input must include [`PoolPartition`] (or
/// equivalent isolation) so application requirements cannot select a connection
/// created outside that partition.
pub trait ReqToConnID<Input: ExtensionsRef>: Sized + Clone + Send + Sync + 'static {
    type ID: ConnID;

    fn id(&self, input: &Input) -> Result<Self::ID, BoxError>;
}

/// [`ConnID`] is used to identify a connection in a connection pool. These IDs
/// are not unique and multiple connections can have the same ID. IDs are used
/// to filter which connections can be used for a specific input in a way that
/// is independent of what an input is.
pub trait ConnID: Send + Sync + Eq + Hash + Clone + Debug + 'static {
    /// Whether a connection with this policy may be shared with later requests.
    ///
    /// A false result requires a fresh connection that is discarded after use.
    /// Pool capacity limits still apply.
    fn is_reusable(&self) -> bool {
        true
    }

    #[cfg(feature = "opentelemetry")]
    /// Returns a list of attributes to add to metrics generated by the
    /// connection pool.
    fn attributes(&self) -> impl Iterator<Item = rama_core::telemetry::opentelemetry::KeyValue> {
        core::iter::empty()
    }
}

impl<Input, ID, F> ReqToConnID<Input> for F
where
    F: Fn(&Input) -> Result<ID, BoxError> + Clone + Send + Sync + 'static,
    ID: ConnID,
    Input: ExtensionsRef,
{
    type ID = ID;

    fn id(&self, request: &Input) -> Result<Self::ID, BoxError> {
        self(request)
    }
}

/// A connector that checks connections out of a [`Pool`] and dials through its inner
/// connector when the pool has none to reuse.
///
/// The pools of this crate drain a pooled connection in the graceful phase of the scope it runs
/// in, the [`scope_context`] of its extensions: it is no longer reused and closes once released,
/// while checkouts go on to dial new connections.
///
/// [`scope_context`]: rama_core::graceful::scope_context
#[derive(Clone, ExtensionsRef)]
pub struct PooledConnector<S, P, R> {
    inner: S,
    pool: P,
    req_to_conn_id: R,
    wait_for_pool_timeout: Option<Duration>,
}

impl<S, P, R> PooledConnector<S, P, R> {
    define_inner_service_accessors!();

    pub fn new(inner: S, pool: P, req_to_conn_id: R) -> Self {
        Self {
            inner,
            pool,
            req_to_conn_id,
            wait_for_pool_timeout: None,
        }
    }

    generate_set_and_with!(
        /// Bound each wait for a pool slot or newly established transport credit.
        ///
        /// The transport handshake is separate: a checkout waiting for another's
        /// connect dials its own by then. `None` leaves these waits unbounded.
        /// A caller's own timeout applies by dropping the request, which leaves
        /// nothing behind in the pool.
        pub fn wait_for_pool_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.wait_for_pool_timeout = timeout;
            self
        }
    );
}

impl<Input, S, P, R> Service<Input> for PooledConnector<S, P, R>
where
    S: ConnectorService<Input>,
    Input: Send + ExtensionsRef + 'static,
    P: Pool<S::Connection, R::ID> + Extension,
    R: ReqToConnID<Input>,
{
    type Output = EstablishedClientConnection<P::Connection, Input>;
    type Error = ConnectionError;

    // Not an `async fn`: the checkout future is returned as is, so the input
    // is kept once and the checkout is not stored a second time to await it.
    fn serve(
        &self,
        input: Input,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + '_ {
        let checkout = async move {
            let conn_id = self.req_to_conn_id.id(&input).map_err(|error| {
                ConnectionError::local(error, ConnectionErrorKind::InvalidInput)
                    .context("pooled connector: derive connection id")
            })?;

            // Try to get connection from pool, if no connection is found, we will have to create a new
            // one using the returned create permit

            // Resolve once and keep an owned handle: the same pool that minted a
            // create permit must also receive the created connection.
            let input_pool = input.extensions().get_arc::<P>();
            let pool = if let Some(pool) = input_pool.as_deref() {
                trace!("pooled connector: using pool from ctx");
                pool
            } else {
                trace!("pooled connector: using pool from connector");
                &self.pool
            };

            let pool_result = if let Some(duration) = self.wait_for_pool_timeout {
                // A wait too long to have an instant is a wait without a deadline.
                let deadline = Instant::now().checked_add(duration);
                let checkout = pool.get_conn(&conn_id, input.extensions(), deadline);
                let waited = match deadline {
                    Some(deadline) => timeout_at(deadline, checkout).await,
                    None => timeout(duration, checkout).await,
                };
                waited
                    .inspect_err(|err|{
                        trace!(%err, "pooled connector: timeout triggered while waiting for a connection (/w conn id: {conn_id:?}) from pool");
                    })
                    .map_err(|error| {
                        ConnectionError::local(error, ConnectionErrorKind::Timeout)
                            .context("pooled connector: wait for connection")
                    })?
            } else {
                pool.get_conn(&conn_id, input.extensions(), None).await
            };

            match pool_result.map_err(acquire_error)? {
                ConnectionResult::Connection(conn) => {
                    #[cfg(feature = "dial9")]
                    dial9::selected(true);
                    trace!(
                        "pooled connector: got connection (w/ conn id: {conn_id:?}) from pool (running health checks now)"
                    );

                    Ok(EstablishedClientConnection { conn, input })
                }
                ConnectionResult::CreatePermit(permit) => {
                    #[cfg(feature = "dial9")]
                    dial9::selected(false);
                    trace!(
                        "pooled connector: no connection (w/ conn id: {conn_id:?}) found, received permit to create a new one"
                    );
                    // Erase the dial future on misses to bound both the checkout future's
                    // size and the depth of Send proofs in downstream service stacks.
                    let EstablishedClientConnection { input, conn } =
                        match self.inner.connect(input).boxed().await {
                            Ok(established) => established,
                            Err(error) => {
                                pool.abandon(permit, &error);
                                return Err(error);
                            }
                        };

                    trace!(
                        "pooled connector: returning new pooled connection (w/ conn id: {conn_id:?}"
                    );
                    let admission = pool.create(conn_id, conn, permit, input.extensions());
                    let conn = if let Some(duration) = self.wait_for_pool_timeout {
                        timeout(duration, admission).await.map_err(|error| {
                            ConnectionError::local(error, ConnectionErrorKind::Timeout)
                                .context("pooled connector: wait for new connection admission")
                        })?
                    } else {
                        admission.await
                    }
                    .map_err(|error| {
                        ConnectionError::from(error)
                            .context("pooled connector: admit new connection")
                    })?;
                    Ok(EstablishedClientConnection { input, conn })
                }
            }
        };
        #[cfg(feature = "dial9")]
        {
            rama_core::telemetry::dial9::record_result("pool.checkout", checkout)
        }
        #[cfg(not(feature = "dial9"))]
        checkout
    }
}

pub struct PooledConnectorLayer<P, R> {
    pool: P,
    req_to_conn_id: R,
    wait_for_pool_timeout: Option<Duration>,
}

impl<P, R> PooledConnectorLayer<P, R> {
    pub fn new(pool: P, req_to_conn_id: R) -> Self {
        Self {
            pool,
            req_to_conn_id,
            wait_for_pool_timeout: None,
        }
    }

    generate_set_and_with!(
        /// Set timeout after which requesting a connection from the pool will timeout
        ///
        /// If no timeout is specified there will be no limit, this could be dangerous
        /// depending on how many users are waiting for a connection
        pub fn wait_for_pool_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.wait_for_pool_timeout = timeout;
            self
        }
    );
}

impl<S, P: Clone, R: Clone> Layer<S> for PooledConnectorLayer<P, R> {
    type Service = PooledConnector<S, P, R>;

    fn layer(&self, inner: S) -> Self::Service {
        PooledConnector::new(inner, self.pool.clone(), self.req_to_conn_id.clone())
            .maybe_with_wait_for_pool_timeout(self.wait_for_pool_timeout)
    }

    fn into_layer(self, inner: S) -> Self::Service {
        PooledConnector::new(inner, self.pool, self.req_to_conn_id)
            .maybe_with_wait_for_pool_timeout(self.wait_for_pool_timeout)
    }
}

/// A failed checkout keeps the classification it carries, such as from the
/// connect it waited for, also when context was added on the way.
fn acquire_error(error: BoxError) -> ConnectionError {
    if ConnectionError::classification_in_source_chain(error.as_ref()).is_some() {
        ConnectionError::from(error)
    } else {
        ConnectionError::local(error, ConnectionErrorKind::Internal)
            .context("pooled connector: acquire connection")
    }
}

#[cfg(test)]
mod reuse_tests;

#[cfg(test)]
mod tests {
    use rama_core::error::{BoxErrorExt as _, ErrorExt as _};

    use super::*;
    use crate::client::ConnectionErrorDomain;

    #[test]
    fn a_classified_failure_keeps_its_classification_through_context() {
        let failed = || {
            ConnectionError::transport(
                BoxError::from_static_str("refused"),
                ConnectionErrorKind::Rejected,
            )
        };
        for error in [
            failed().into_box_error(),
            failed().into_box_error().context("waited"),
        ] {
            let error = acquire_error(error);
            assert_eq!(error.domain(), ConnectionErrorDomain::Transport);
            assert_eq!(error.kind(), ConnectionErrorKind::Rejected);
        }
    }

    #[test]
    fn an_unclassified_failure_is_internal() {
        let error = acquire_error(BoxError::from_static_str("storage failed"));
        assert_eq!(error.domain(), ConnectionErrorDomain::Local);
        assert_eq!(error.kind(), ConnectionErrorKind::Internal);
    }
}
