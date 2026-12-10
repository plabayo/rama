use core::any::{Any, TypeId};
use core::fmt;

use crate::std::sync::Arc;

use super::Extensions;

#[derive(Clone, Debug)]
/// A [`TypeErasedExtension`] is a type erased item which can be stored in an [`Extensions`]
///
/// Internally the value is stored inside an `Arc` so this is cheap to clone
pub struct TypeErasedExtension {
    // Safety invariant: the `TypeId` of the concrete type of `*value`.
    type_id: TypeId,
    value: Arc<dyn ErasedExtension>,
}

pub(super) trait ErasedExtension: Any + Send + Sync + fmt::Debug {
    fn erased_scope(&self) -> ExtensionScope;
}

impl<T: Extension> ErasedExtension for T {
    fn erased_scope(&self) -> ExtensionScope {
        <T as Extension>::scope()
    }
}

impl TypeErasedExtension {
    /// Create a new [`TypeErasedExtension`] for `T`
    ///
    /// If the value you are inserting is an `Arc<T>`, prefer using
    /// [`Self::new_arc()`] to prevent the double indirection of storing
    /// an `Arc<Arc<T>>`. This happens because internally we use a type erased
    /// Arc to store the actual value.
    pub fn new<T: Extension>(value: T) -> Self {
        // `value` holds a `T`: the safety invariant of `type_id`.
        Self {
            type_id: TypeId::of::<T>(),
            value: Arc::new(value),
        }
    }

    /// Create a new [`TypeErasedExtension`] for `Arc<T>`
    ///
    ///
    /// If the value you are inserting is not an `Arc<T>` prefer using
    /// [`Self::new()`] instead.
    pub fn new_arc<T: Extension>(value: Arc<T>) -> Self {
        // `value` holds a `T`: the safety invariant of `type_id`.
        Self {
            type_id: TypeId::of::<T>(),
            value,
        }
    }

    pub(super) fn scope(&self) -> ExtensionScope {
        self.value.erased_scope()
    }

    /// Get the [`TypeId`] for the internally stored type `Arc<T>`
    #[inline(always)]
    pub fn type_id(&self) -> TypeId {
        self.type_id
    }

    /// [`Self::type_id`], by a name that method resolution cannot mistake for
    /// [`Any::type_id`] of a reference to this type.
    #[inline(always)]
    pub(super) fn erased_type_id(&self) -> TypeId {
        self.type_id
    }

    /// Get a cloned `Arc<T>` of the internally stored type `Arc<T>`
    ///
    /// This method will return `None`, if the internally stored
    /// type `S` doesn't match the requested type `T`
    pub fn cloned_downcast<T: Extension>(&self) -> Option<Arc<T>> {
        let any = self.value.clone() as Arc<dyn Any + Send + Sync>;
        any.downcast::<T>().ok()
    }

    /// Get a reference `&T` of the internally stored type `T`
    ///
    /// This method will return `None`, if the internally stored
    /// type `S` doesn't match the requested type `T`
    #[inline(always)]
    pub fn downcast_ref<T: Extension>(&self) -> Option<&T> {
        // Compared here rather than by `dyn Any`, which asks the value for its
        // `TypeId` through a virtual call.
        if self.type_id != TypeId::of::<T>() {
            return None;
        }
        // Drops the metadata of the wide pointer, keeping its address.
        let ptr = Arc::as_ptr(&self.value).cast::<T>();
        // SAFETY:
        // Operation: `&*ptr`, a `&T` living as long as the borrow of `self`.
        // Contract (Reference, reference validity): `ptr` is non-null, aligned
        // for `T`, points to an initialized, valid `T` that stays allocated for
        // that lifetime, and nothing mutates it then except through `UnsafeCell`.
        // Evidence:
        // - `Arc::as_ptr` points to the value the `Arc` owns (std docs): a live
        //   allocation holding it, aligned for its concrete type, as `Arc::new`
        //   or the `Arc<T>` of `new_arc` placed it, and never moved since.
        // - Its concrete type has the `TypeId` `self.type_id` (field invariant),
        //   equal to `TypeId::of::<T>()` (checked above). A `TypeId` is a globally
        //   unique identifier for a type (std docs), so that type is `T`.
        // - `self` holds a strong count for as long as the result is borrowed, so
        //   the value stays allocated. An `Arc` hands out shared access only, and
        //   `Arc::get_mut` needs the one count left, which `self` keeps from it.
        Some(unsafe { &*ptr })
    }

    /// The stored value, for [`fmt::Debug`] output.
    pub(super) fn debug_value(&self) -> &dyn fmt::Debug {
        &*self.value
    }
}

// We use this syntax: [`TlsExtension`] — TLS and secure transport
// Instead of [`TlsExtension`]: TLS and secure transport
// Because otherwise we hit `link definitions are not shown in rendered documentation`

/// [`Extension`] is type which can be stored inside an [`Extensions`] store
///
/// This is has to be manually implement or can be implemented using `#[derive(Extension)]`
///
/// We have not implemented this for any container types:
/// - `Arc<T>`: sounds nice, but by not implement it, it has become impossible to misuse `Extensions::insert()`
///   with `Extensions::insert_arc()`. Otherwise this is very tricky and error prone
/// - `Vec<T>`: Collections should use the new type pattern to give it a meaningfull name, and to prevent collisions
///
/// There might be valid use cases for implementing it for other type of containers, so in case you run into these
/// open a Github issue and we can see if implementing it makes sense
///
/// # Extension Tags
///
/// Extensions can be tagged with one or more categories using the `#[extension(tags(tag1, tag2))]`
/// attribute on the derive macro. This generates implementations for the corresponding
/// marker traits below, which groups them in rust docs
///
/// - [`TlsExtension`] — TLS and secure transport
/// - [`HttpExtension`] — HTTP protocol
/// - [`NetExtension`] — Network and connection level
/// - [`UaExtension`] — User-agent emulation
/// - [`ProxyExtension`] — Proxy
/// - [`WsExtension`] — WebSocket
/// - [`DnsExtension`] — DNS resolution
/// - [`GrpcExtension`] — gRPC
///
/// ```rust,ignore
/// #[derive(Debug, Clone, Extension)]
/// #[extension(tags(tls, net))]
/// pub struct SecureTransport(..);
/// ```
///
/// Types that implement [`Extension`] manually can opt into tagged docs by implementing
/// the marker trait(s) directly:
///
/// ```rust,ignore
/// impl Extension for MyType {}
/// impl HttpExtension for MyType {}
/// ```
///
/// # Extension Scope
///
/// An extension is either flow data, which keeps resolving through every fork
/// of the chain, or a fact about one connection, which must not answer for a
/// child connection forked from it. Facts opt out of that inheritance with
/// `#[extension(scope(connection))]`, see [`ExtensionScope`] and
/// [`Extensions::fork_connection`].
pub trait Extension: Any + Send + Sync + core::fmt::Debug + 'static {
    /// How far up an [`Extensions`] chain a lookup of this type resolves,
    /// [`ExtensionScope::Flow`] unless the type says otherwise.
    #[inline(always)]
    fn scope() -> ExtensionScope
    where
        Self: Sized,
    {
        ExtensionScope::Flow
    }
}

/// What a child connection keeps from its parent connection.
///
/// A [`Extensions::fork_connection`] boundary stops every
/// [`ExtensionScope::Connection`] fact of the parent connection. Some of those
/// facts still matter for the child, and only the site that forks the
/// connection knows which: the extension types cannot say, and neither can the
/// layers that published them. So every site that forks a connection owns a
/// transfer and exposes it for configuration.
pub trait ExtensionsTransfer: Send + Sync + 'static {
    /// Put onto `child` what it keeps from the `parent` chain it forks from.
    fn transfer(&self, parent: &Extensions, child: &Extensions);

    /// Run `self`, then `other`.
    fn and<T: ExtensionsTransfer>(self, other: T) -> ExtensionsTransferAnd<Self, T>
    where
        Self: Sized,
    {
        ExtensionsTransferAnd {
            first: self,
            second: other,
        }
    }

    /// Erase and share this transfer, so a connector can hold it.
    fn into_shared(self) -> SharedExtensionsTransfer
    where
        Self: Sized,
    {
        SharedExtensionsTransfer(Arc::new(self))
    }
}

/// Keeps nothing: the child connection starts from the flow data alone.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct NoExtensionsTransfer;

impl NoExtensionsTransfer {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ExtensionsTransfer for NoExtensionsTransfer {
    fn transfer(&self, _parent: &Extensions, _child: &Extensions) {}
}

impl<F> ExtensionsTransfer for F
where
    F: Fn(&Extensions, &Extensions) + Send + Sync + 'static,
{
    fn transfer(&self, parent: &Extensions, child: &Extensions) {
        self(parent, child);
    }
}

/// Two transfers run in order, see [`ExtensionsTransfer::and`].
#[derive(Debug, Clone)]
pub struct ExtensionsTransferAnd<A, B> {
    first: A,
    second: B,
}

impl<A: ExtensionsTransfer, B: ExtensionsTransfer> ExtensionsTransfer
    for ExtensionsTransferAnd<A, B>
{
    fn transfer(&self, parent: &Extensions, child: &Extensions) {
        self.first.transfer(parent, child);
        self.second.transfer(parent, child);
    }
}

/// A shared [`ExtensionsTransfer`] of any type, see [`ExtensionsTransfer::into_shared`].
#[derive(Clone)]
pub struct SharedExtensionsTransfer(Arc<dyn ExtensionsTransfer>);

impl fmt::Debug for SharedExtensionsTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedExtensionsTransfer")
            .finish_non_exhaustive()
    }
}

impl ExtensionsTransfer for SharedExtensionsTransfer {
    fn transfer(&self, parent: &Extensions, child: &Extensions) {
        self.0.transfer(parent, child);
    }

    fn into_shared(self) -> Self {
        self
    }
}

/// How far up an [`Extensions`] chain a lookup of an [`Extension`] resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ExtensionScope {
    /// Resolves through the whole chain: config, routing and any other intent
    /// that stays true however often the chain is forked.
    #[default]
    Flow,
    /// Resolves up to and including the nearest level created by
    /// [`Extensions::fork_connection`]: a fact about one connection,
    /// which says nothing about a child connection forked from it.
    Connection,
}

impl ExtensionScope {
    /// Whether this is [`Self::Connection`].
    #[inline(always)]
    #[must_use]
    pub const fn is_connection(self) -> bool {
        matches!(self, Self::Connection)
    }
}

/// TLS and secure transport related extensions.
///
/// Derive with `#[extension(tags(tls))]`
pub trait TlsExtension: Extension {}

/// HTTP protocol related extensions.
///
/// Derive with `#[extension(tags(http))]`
pub trait HttpExtension: Extension {}

/// Network and connection level extensions.
///
/// Derive with `#[extension(tags(net))]`
pub trait NetExtension: Extension {}

/// User-agent emulation related extensions.
///
/// Derive with `#[extension(tags(ua))]`
pub trait UaExtension: Extension {}

/// Proxy related extensions.
///
/// Derive with `#[extension(tags(proxy))]`
pub trait ProxyExtension: Extension {}

/// WebSocket related extensions.
///
/// Derive with `#[extension(tags(ws))]`
pub trait WsExtension: Extension {}

/// DNS resolution related extensions.
///
/// Derive with `#[extension(tags(dns))]`
pub trait DnsExtension: Extension {}

/// gRPC related extensions.
///
/// Derive with `#[extension(tags(grpc))]`
pub trait GrpcExtension: Extension {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::tests::*;

    #[test]
    fn type_erased_new_supports_downcast_ref_and_cloned_downcast() {
        let ext = TypeErasedExtension::new(TraceNote(String::from("hello")));

        assert_eq!(ext.type_id(), TypeId::of::<TraceNote>());
        assert_eq!(
            ext.downcast_ref::<TraceNote>().map(|it| it.0.as_str()),
            Some("hello")
        );
        assert_eq!(
            ext.cloned_downcast::<TraceNote>()
                .as_deref()
                .map(|it| it.0.as_str()),
            Some("hello")
        );
        assert!(ext.downcast_ref::<RetryBudget>().is_none());
        assert!(ext.cloned_downcast::<RetryBudget>().is_none());
    }

    #[test]
    fn type_erased_new_arc_supports_all_downcasts() {
        let ext = TypeErasedExtension::new_arc(Arc::new(TraceNote(String::from("hello"))));

        assert_eq!(ext.type_id(), TypeId::of::<TraceNote>());
        assert_eq!(
            ext.downcast_ref::<TraceNote>().map(|it| it.0.as_str()),
            Some("hello")
        );
        assert_eq!(
            ext.cloned_downcast::<TraceNote>()
                .as_deref()
                .map(|it| it.0.as_str()),
            Some("hello")
        );
        assert!(ext.downcast_ref::<RetryBudget>().is_none());
        assert!(ext.cloned_downcast::<RetryBudget>().is_none());
    }

    #[test]
    fn scope_defaults_to_flow() {
        assert_eq!(RetryBudget::scope(), ExtensionScope::Flow);
        assert_eq!(NegotiatedAlpn::scope(), ExtensionScope::Connection);
        assert_eq!(Reuse::scope(), ExtensionScope::Connection);
    }
}
