use std::{ffi::c_void, io::Write as _};

use rama_core::{bytes::Bytes, error::BoxError};

/// Rust-allocated byte buffer handed to the foreign caller, released with
/// [`BytesOwned::free`].
#[repr(C)]
#[derive(Debug)]
pub struct BytesOwned {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl BytesOwned {
    /// Release the buffer.
    ///
    /// # Safety
    ///
    /// The caller must ensure `self` is the empty value (null `ptr`, `cap == 0`)
    /// or holds, unmodified, the parts [`BytesOwned::try_from`] produced from a
    /// `Vec<u8>`, and that no other copy of those parts is freed or used
    /// afterwards. The allocation is then deallocated exactly once.
    pub unsafe fn free(self) {
        let Self { ptr, len, cap } = self;
        if ptr.is_null() || cap == 0 {
            debug_assert!(
                ptr.is_null() && cap == 0,
                "both are expected to be true if we reach this path"
            );
            return;
        }

        // Unreachable under the contract (`into_raw_parts` yields `len <= cap`);
        // clamp so a contract breach upstream cannot also break `from_raw_parts`.
        if len > cap {
            tracing::error!(
                target: "rama_apple_ne::ffi",
                len,
                cap,
                "BytesOwned::free: len > cap (clamping for release-build safety) — caller violated Vec invariant somewhere upstream"
            );
        }
        debug_assert!(
            len <= cap,
            "BytesOwned::free: len ({len}) > cap ({cap}) — caller violated Vec invariant"
        );
        let vec_len = len.min(cap);
        // SAFETY: `Vec::from_raw_parts` needs `ptr` allocated by the global
        // allocator with `Layout::array::<u8>(cap)`, `vec_len <= cap`, the first
        // `vec_len` bytes initialized, and sole ownership. By the precondition,
        // `(ptr, len, cap)` are the `Vec::into_raw_parts` output of a `Vec<u8>`
        // (`cap > 0` checked above, so a real allocation) with `len` initialized
        // bytes, with no other owner; `vec_len = min(len, cap)`. The temporary
        // `Vec` takes ownership and deallocates on drop.
        _ = unsafe { Vec::from_raw_parts(ptr, vec_len, cap) };
    }
}

impl TryFrom<Vec<u8>> for BytesOwned {
    type Error = BoxError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        if bytes.is_empty() {
            return Ok(Self {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            });
        }

        let (ptr, vec_len, vec_cap) = bytes.into_raw_parts();
        Ok(Self {
            ptr,
            len: vec_len,
            cap: vec_cap,
        })
    }
}

/// Borrowed byte range handed across the FFI boundary.
///
/// # Byte-range contract
///
/// A pointer + length pair meets this contract for a period when `ptr` is
/// null or `len == 0` (read as empty), or when, for that whole period, `ptr`
/// is valid for reads of `len` initialized bytes inside one live allocation,
/// `len <= isize::MAX`, and nothing writes those bytes.
#[repr(C)]
#[derive(Debug)]
pub struct BytesView {
    pub ptr: *const u8,
    pub len: usize,
}

impl BytesView {
    /// # Safety
    ///
    /// The caller must ensure `(self.ptr, self.len)` meets the
    /// [byte-range contract](BytesView#byte-range-contract) for all of `'a`.
    /// The returned slice is then exactly those bytes, or empty.
    pub unsafe fn into_slice<'a>(self) -> &'a [u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: `slice::from_raw_parts` needs a non-null pointer aligned for
        // `u8`, valid for reads of `len` initialized bytes in one allocation,
        // `len <= isize::MAX`, and no mutation for `'a`. Non-null and `len > 0`
        // are checked above, `u8` has alignment 1, and the rest is this fn's
        // precondition for all of `'a`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

/// Swift→Rust ingress buffer carrying an ownership-transfer handle, so
/// Rust can hold the bytes across the async bridge without copying them.
///
/// # Ownership contract
///
/// The caller transfers ownership of the buffer to Rust. Rust takes
/// ownership **iff** the corresponding `on_*_bytes_owned` call returns
/// [`Accepted`] — it then invokes `release(owner)` exactly once when the
/// wrapping [`Bytes`] (and all its clones) are dropped, on an arbitrary
/// Tokio worker thread, so `release` MUST be safe to call from any
/// thread. On [`Paused`] or [`Closed`] Rust does NOT take ownership and
/// never calls `release`; the caller still owns the buffer (and must
/// replay it on `Paused`, free it on `Closed`) — exactly the same
/// retain/replay discipline the borrowed [`BytesView`] path already
/// requires.
///
/// Rust code can only obtain a value through the unsafe
/// [`BytesOwnedView::from_raw_parts`] or by value from a foreign caller (under
/// the unsafe `_owned` FFI contract), so every value upholds the field
/// invariants below and consuming it is safe. Safe code cannot forge one:
///
/// ```compile_fail,E0451
/// let _ = rama_net_apple_networkextension::ffi::BytesOwnedView {
///     ptr: std::ptr::null(),
///     len: 0,
///     owner: std::ptr::null_mut(),
///     release: None,
/// };
/// ```
///
/// [`Accepted`]: crate::tproxy::TcpDeliverStatus::Accepted
/// [`Paused`]: crate::tproxy::TcpDeliverStatus::Paused
/// [`Closed`]: crate::tproxy::TcpDeliverStatus::Closed
#[repr(C)]
#[derive(Debug)]
pub struct BytesOwnedView {
    /// Start of the buffer.
    // Safety invariant: `(ptr, len)` meets the byte-range contract of
    // `BytesView` while this value lives and, once it is consumed by
    // `into_bytes` with `release` set, until `release(owner)` runs.
    pub(crate) ptr: *const u8,
    /// Length of the buffer in bytes.
    pub(crate) len: usize,
    /// Opaque owner handle handed back to `release` verbatim.
    pub(crate) owner: *mut c_void,
    /// Releases `owner`.
    // Safety invariant: `None`, or a function that may be called once with
    // `owner` from any thread and does not unwind; this value alone holds the
    // right to make that call until it is consumed or dropped.
    pub(crate) release: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// Owner stored inside a [`Bytes`] built from a [`BytesOwnedView`]; keeps
/// the foreign buffer alive and releases it on drop.
struct ForeignOwnedBuf {
    // Safety invariant: non-null, and `(ptr, len)` meets the byte-range
    // contract of `BytesView` until `release(owner)` runs.
    ptr: *const u8,
    len: usize,
    owner: *mut c_void,
    // Safety invariant: callable once with `owner` from any thread without
    // unwinding; only `Drop` makes that call.
    release: unsafe extern "C" fn(*mut c_void),
}

// SAFETY: moving the owner to another thread lets it read the buffer and run
// `Drop` there. Reads from any thread are sound because the buffer is not
// written until `release` runs, and `release` may run on any thread (field
// invariants). `Sync` is not claimed: `Bytes::from_owner` only requires
// `Send`, and `owner` is never exposed.
unsafe impl Send for ForeignOwnedBuf {}

impl AsRef<[u8]> for ForeignOwnedBuf {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `slice::from_raw_parts` needs a non-null `u8` pointer valid
        // for reads of `len` initialized bytes in one allocation,
        // `len <= isize::MAX`, unmutated for the borrow. The field invariant
        // gives all of this until `release` runs, which only `Drop` does, so
        // not before this `&self` borrow ends.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for ForeignOwnedBuf {
    fn drop(&mut self) {
        // SAFETY: calling the foreign `release` needs it to be a valid
        // `extern "C"` function for `owner`, called at most once. The field
        // invariant gives validity from any thread, and `Drop` runs once per
        // value, which `Bytes` drops once after its last clone is gone.
        unsafe { (self.release)(self.owner) };
    }
}

impl BytesOwnedView {
    /// Assemble a view from raw parts.
    ///
    /// # Safety
    ///
    /// The caller must ensure the parts satisfy the field invariants of
    /// [`BytesOwnedView`]: `(ptr, len)` meets the
    /// [byte-range contract](BytesView#byte-range-contract) while the value
    /// lives and, after [`Self::into_bytes`] with `release` set, until
    /// `release(owner)` runs; `release` is `None` or callable once with
    /// `owner` from any thread without unwinding; and no other code calls it
    /// before the value is consumed or dropped.
    #[must_use]
    pub const unsafe fn from_raw_parts(
        ptr: *const u8,
        len: usize,
        owner: *mut c_void,
        release: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> Self {
        Self {
            ptr,
            len,
            owner,
            release,
        }
    }

    /// Take ownership of the buffer and wrap it as a zero-copy [`Bytes`].
    ///
    /// Call this ONLY once Rust has committed to owning the buffer (the
    /// channel slot was reserved). The returned `Bytes` releases the
    /// foreign owner when its last clone drops, so `release` (when set) runs
    /// exactly once. Dropping a view without consuming it never releases.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        if self.ptr.is_null() || self.len == 0 {
            if let Some(release) = self.release {
                // SAFETY: calling `release` needs a valid non-unwinding function
                // for `owner`, called at most once. The field invariant gives
                // that and the sole right to call it, which this consumed value
                // uses here.
                unsafe { release(self.owner) };
            }
            return Bytes::new();
        }
        let Some(release) = self.release else {
            // Without a releaser ownership cannot transfer, so copy now.
            // SAFETY: `slice::from_raw_parts` needs non-null, `len` readable
            // initialized bytes in one allocation, `len <= isize::MAX`, and no
            // mutation during the borrow. Non-null is checked above and the
            // field invariant gives the rest while `self` lives; the borrow ends
            // inside this expression.
            return Bytes::copy_from_slice(unsafe {
                std::slice::from_raw_parts(self.ptr, self.len)
            });
        };
        // Moves the parts and the release right into the owner, which upholds
        // its field invariants by ours and the checks above.
        Bytes::from_owner(ForeignOwnedBuf {
            ptr: self.ptr,
            len: self.len,
            owner: self.owner,
            release,
        })
    }

    /// Release the owned buffer immediately without wrapping it — used on
    /// the empty-payload `Accepted` shortcut where there is nothing to
    /// enqueue but Rust has still taken ownership. `release` (when set) runs
    /// exactly once.
    pub fn release_now(self) {
        if let Some(release) = self.release {
            // SAFETY: as for the empty case of `into_bytes`.
            unsafe { release(self.owner) };
        }
    }
}

/// Per-datagram peer endpoint, in the wire-portable shape both
/// sides of the FFI can express.
///
/// `present = false` means the caller does not have endpoint
/// attribution for this datagram (rare; usually a test or a
/// kernel-callback edge case). When `present = true`, `host_utf8`
/// is the textual host (a numeric IP literal in production —
/// kernel `flow.readDatagrams` returns resolved IPs and the per-
/// peer NWConnection's bound endpoint is also an IP); `port` is the
/// 16-bit UDP port.
///
/// The Rust side parses `host_utf8` as an [`std::net::IpAddr`]; if
/// the host isn't IP-parseable, the resulting `Option<SocketAddr>`
/// is `None`, which the rest of the engine treats the same as
/// `present = false`. We deliberately do NOT do DNS resolution
/// here — that'd be hot-path-fatal for UDP.
#[repr(C)]
#[derive(Debug)]
pub struct UdpPeerView {
    /// `true` when host/port are valid for this datagram.
    pub present: bool,
    /// Textual host (UTF-8). Not required to be NUL-terminated.
    /// The textual form does NOT carry a `%zone` suffix — scoping
    /// rides in `scope_id` so a numeric round-trip is exact.
    pub host_utf8: *const u8,
    /// Length of `host_utf8`.
    pub host_utf8_len: usize,
    /// UDP port, host byte order.
    pub port: u16,
    /// IPv6 zone identifier, or zero when absent and for IPv4.
    pub scope_id: u32,
}

impl UdpPeerView {
    /// Construct an "absent" peer view (host pointer is null).
    #[inline]
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            present: false,
            host_utf8: std::ptr::null(),
            host_utf8_len: 0,
            port: 0,
            scope_id: 0,
        }
    }

    /// Parse the view into a [`std::net::SocketAddr`].
    ///
    /// Returns `None` when the view is absent, when `host_utf8` is
    /// null/empty, when the bytes aren't valid UTF-8, or when the
    /// host is not an IP literal. For IPv6, `scope_id` is applied
    /// to the resulting `SocketAddrV6`; for IPv4 it is ignored.
    ///
    /// # Safety
    ///
    /// When `present` is `true`, the caller must ensure
    /// `(host_utf8, host_utf8_len)` meets the
    /// [byte-range contract](BytesView#byte-range-contract) for the duration
    /// of this call. The result owns no borrowed data.
    pub unsafe fn into_socket_addr(self) -> Option<std::net::SocketAddr> {
        // SAFETY: the caller supplies the peer host bytes for this call.
        unsafe { self.decode(0) }
    }

    /// # Safety
    ///
    /// The caller must uphold the peer's [byte-range contract](BytesView#byte-range-contract).
    unsafe fn decode(self, flow_info: u32) -> Option<std::net::SocketAddr> {
        if !self.present || self.host_utf8.is_null() || self.host_utf8_len == 0 {
            return None;
        }
        // SAFETY: `slice::from_raw_parts` needs a non-null `u8` pointer valid
        // for reads of `len` initialized bytes in one allocation,
        // `len <= isize::MAX`, unmutated for the borrow. Non-null and
        // `len > 0` are checked above; the rest is the precondition, and the
        // borrow ends before this call returns.
        let bytes = unsafe { std::slice::from_raw_parts(self.host_utf8, self.host_utf8_len) };
        let host_str = std::str::from_utf8(bytes).ok()?;
        let ip: std::net::IpAddr = host_str.parse().ok()?;
        Some(match ip {
            std::net::IpAddr::V4(v4) => {
                std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, self.port))
            }
            std::net::IpAddr::V6(v6) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                v6,
                self.port,
                flow_info,
                self.scope_id,
            )),
        })
    }
}

/// A borrowed UDP peer with its IPv6 flow information in host byte order.
#[repr(C)]
pub struct UdpPeerViewV2 {
    pub peer: UdpPeerView,
    pub flow_info: u32,
}

impl UdpPeerViewV2 {
    /// # Safety
    ///
    /// The peer must meet the byte-range contract of [`UdpPeerView::into_socket_addr`].
    pub unsafe fn into_socket_addr(self) -> Option<std::net::SocketAddr> {
        // SAFETY: the caller supplies the peer host bytes for this call.
        unsafe { self.peer.decode(self.flow_info.to_be()) }
    }
}

/// Stack-resident scratch buffer that holds the textual host of a
/// `SocketAddr` so a [`UdpPeerView`] can be handed to FFI without
/// allocating. `UdpPeerScratch` must outlive any [`UdpPeerView`]
/// borrowed from it; the typical pattern is to keep it on the stack
/// of the closure that issues the C callback.
///
/// Buffer size is 64 — enough for the longest practical textual
/// form of `IpAddr` (IPv6 fully expanded with a zone identifier is
/// under 50 bytes). If `write!` runs out of capacity the peer is
/// silently dropped to `absent`, which the receiving side treats
/// as "no attribution".
pub struct UdpPeerScratch {
    buf: [u8; 64],
    // Safety invariant: `len <= buf.len()` and, when `present`, `buf[..len]`
    // holds the written host text.
    len: usize,
    port: u16,
    scope_id: u32,
    flow_info: u32,
    present: bool,
}

impl UdpPeerScratch {
    /// Build a scratch from `Option<SocketAddr>`. `None` yields a
    /// scratch whose `as_view()` is absent. For IPv6 link-local
    /// inputs, the `SocketAddrV6::scope_id` is carried alongside
    /// the textual IP — the textual form itself does NOT include
    /// the `%zone` suffix (Swift handles index↔name conversion).
    #[must_use]
    pub fn new(peer: Option<std::net::SocketAddr>) -> Self {
        let mut buf = [0u8; 64];
        let Some(addr) = peer else {
            return Self {
                buf,
                len: 0,
                port: 0,
                scope_id: 0,
                flow_info: 0,
                present: false,
            };
        };
        // Write the IP literal into `buf`. Using `std::io::Write`
        // on a slice avoids any allocation; the IP `Display` impl
        // is the canonical textual form (numeric IPv4, RFC 5952
        // IPv6) — and crucially, `Ipv6Addr::Display` does not
        // include the scope id, which matches the contract here.
        let len_result: Option<usize> = {
            let mut cursor = std::io::Cursor::new(&mut buf[..]);
            // `write!` only fails on capacity; we treat any error
            // as "fall back to absent" rather than truncate a
            // partial address. (Unreachable in practice — 64 bytes
            // comfortably exceeds the longest `IpAddr::Display`
            // form, which is 39 chars for fully-expanded IPv6 —
            // but kept as belt-and-suspenders for future-proofing.)
            if write!(&mut cursor, "{}", addr.ip()).is_err() {
                None
            } else {
                Some(cursor.position() as usize)
            }
        };
        let Some(len) = len_result else {
            // Re-use `buf` even though its contents may be partial
            // garbage — `present: false` keeps any reader from
            // touching it.
            return Self {
                buf,
                len: 0,
                port: 0,
                scope_id: 0,
                flow_info: 0,
                present: false,
            };
        };
        let (scope_id, flow_info) = match addr {
            std::net::SocketAddr::V6(v6) => (v6.scope_id(), u32::from_be(v6.flowinfo())),
            std::net::SocketAddr::V4(_) => (0, 0),
        };
        Self {
            buf,
            len,
            port: addr.port(),
            scope_id,
            flow_info,
            present: true,
        }
    }

    /// Borrow a `UdpPeerView` from this scratch.
    ///
    /// # Safety-usable invariant
    ///
    /// When the returned view is `present`, `(host_utf8, host_utf8_len)`
    /// points into `self` and meets the
    /// [byte-range contract](BytesView#byte-range-contract) until `self` is
    /// moved, mutated or dropped.
    #[must_use]
    pub fn as_view(&self) -> UdpPeerView {
        if !self.present {
            return UdpPeerView::absent();
        }
        UdpPeerView {
            present: true,
            host_utf8: self.buf.as_ptr(),
            host_utf8_len: self.len,
            port: self.port,
            scope_id: self.scope_id,
        }
    }

    /// Borrow the native peer for the lifetime described by [`Self::as_view`].
    #[must_use]
    pub fn as_view_v2(&self) -> UdpPeerViewV2 {
        UdpPeerViewV2 {
            peer: self.as_view(),
            flow_info: self.flow_info,
        }
    }
}

#[cfg(test)]
mod udp_peer_scope_id_roundtrip {
    //! Pins the FFI round-trip of `SocketAddrV6::scope_id`. Without
    //! these tests a regression that silently drops the zone
    //! identifier (e.g. `addr.ip()` instead of an explicit
    //! `scope_id` field) would only manifest at runtime for
    //! IPv6 link-local UDP — and only on hardware with multiple
    //! interfaces — which is exactly the class of bug we keep
    //! shipping if we don't pin it.
    use super::*;
    use std::{
        assert_matches,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    };

    use rama_net::socket::core::SockAddr;

    #[test]
    fn v2_flow_uses_host_order_and_sockaddr_uses_network_order() {
        let flow = 0x0001_0203u32;
        let native = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            5353,
            flow.to_be(),
            0,
        ));
        let scratch = UdpPeerScratch::new(Some(native));
        assert_eq!(scratch.as_view_v2().flow_info, flow);
        let view = UdpPeerViewV2 {
            peer: scratch.as_view(),
            flow_info: flow,
        };
        // SAFETY: the view borrows the live scratch.
        let address = SockAddr::from(unsafe { view.into_socket_addr() }.unwrap());
        // SAFETY: this IPv6 SockAddr owns an initialized sockaddr_in6.
        let flow_bytes =
            unsafe { (*address.as_ptr().cast::<libc::sockaddr_in6>()).sin6_flowinfo }.to_ne_bytes();
        assert_eq!(flow_bytes, [0, 1, 2, 3]);
    }

    /// `addr → UdpPeerScratch → UdpPeerView → SocketAddr` must be
    /// the identity for IPv6 link-local with a non-zero scope id.
    #[test]
    fn ipv6_link_local_scope_id_roundtrips() {
        let original = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            0,
            4, // arbitrary non-zero interface index
        ));
        let scratch = UdpPeerScratch::new(Some(original));
        let view = scratch.as_view();
        assert_eq!(view.scope_id, 4);
        // SAFETY: the view borrows `scratch`, which is alive and unmoved.
        let got = unsafe { view.into_socket_addr() }.unwrap();
        assert_eq!(got, original);
        match got {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 4),
            SocketAddr::V4(_) => panic!("expected V6"),
        }
    }

    /// IPv4 must always emit `scope_id = 0` and a `SocketAddrV4`
    /// after the round-trip (no accidental promotion to V6).
    #[test]
    fn ipv4_emits_zero_scope_id() {
        let original = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353));
        let scratch = UdpPeerScratch::new(Some(original));
        let view = scratch.as_view();
        assert_eq!(view.scope_id, 0);
        // SAFETY: the view borrows `scratch`, which is alive and unmoved.
        let got = unsafe { view.into_socket_addr() }.unwrap();
        assert_eq!(got, original);
        assert_matches!(got, SocketAddr::V4(_));
    }

    /// IPv6 unicast without a scope id round-trips with
    /// `scope_id = 0` and unscoped equality.
    #[test]
    fn ipv6_unicast_no_scope_roundtrips() {
        let original = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5353, 0, 0));
        let scratch = UdpPeerScratch::new(Some(original));
        let view = scratch.as_view();
        assert_eq!(view.scope_id, 0);
        // SAFETY: the view borrows `scratch`, which is alive and unmoved.
        let got = unsafe { view.into_socket_addr() }.unwrap();
        assert_eq!(got, original);
    }

    /// `None` round-trips to `None` regardless of any other field
    /// state.
    #[test]
    fn absent_peer_roundtrips_to_none() {
        let scratch = UdpPeerScratch::new(None);
        let view = scratch.as_view();
        assert!(!view.present);
        // SAFETY: an absent view has no pointer to read.
        let got = unsafe { view.into_socket_addr() };
        assert!(got.is_none());
    }

    /// The textual IPv6 form on the wire must NOT carry a `%zone`
    /// suffix — scoping rides in `scope_id`. Pin the contract so a
    /// well-meaning refactor that adopts `Display` on `SocketAddrV6`
    /// (which includes scope) is caught.
    #[test]
    fn ipv6_textual_form_does_not_include_zone_suffix() {
        let original = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 5353, 0, 7));
        let scratch = UdpPeerScratch::new(Some(original));
        let view = scratch.as_view();
        // SAFETY: the view is present and borrows the live, unmoved `scratch`
        // (`as_view` safety-usable invariant), so the range is readable.
        let bytes = unsafe { std::slice::from_raw_parts(view.host_utf8, view.host_utf8_len) };
        let host = std::str::from_utf8(bytes).unwrap();
        assert!(
            !host.contains('%'),
            "host_utf8 must not include zone suffix; got {host}"
        );
        assert_eq!(host, "fe80::1");
    }
}

#[cfg(test)]
mod owned_view_ownership {
    //! Pins the [`BytesOwnedView`] ownership contract: the foreign
    //! `release` runs exactly once when (and only when) Rust takes
    //! ownership, and never when an un-consumed view is dropped (the
    //! `Paused`/`Closed` path, where Swift keeps the buffer).
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// # Safety
    ///
    /// `ctx` must point to a live `AtomicUsize`.
    unsafe extern "C" fn count_release(ctx: *mut c_void) {
        // SAFETY: the precondition makes `ctx` a valid, aligned `AtomicUsize`;
        // a shared reference allows the atomic update.
        let counter = unsafe { &*(ctx as *const AtomicUsize) };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    /// # Safety
    ///
    /// `buf` and `counter` must outlive the view and every `Bytes` built
    /// from it, and `buf` must not be written meanwhile.
    unsafe fn view(buf: &[u8], counter: &AtomicUsize) -> BytesOwnedView {
        // SAFETY: the precondition keeps `buf` readable and unwritten and
        // `counter` live as long as the field invariants need, and
        // `count_release` may run once from any thread without unwinding.
        unsafe {
            BytesOwnedView::from_raw_parts(
                buf.as_ptr(),
                buf.len(),
                std::ptr::from_ref(counter).cast_mut().cast(),
                Some(count_release),
            )
        }
    }

    #[test]
    fn into_bytes_releases_once_after_last_clone() {
        let counter = AtomicUsize::new(0);
        let buf = b"hello world".to_vec();
        // SAFETY: `buf` and `counter` outlive the view and every clone below.
        let v = unsafe { view(&buf, &counter) };
        let bytes = v.into_bytes();
        assert_eq!(bytes.as_ref(), b"hello world");
        assert_eq!(counter.load(Ordering::SeqCst), 0, "held: not released");
        let clone = bytes.clone();
        drop(bytes);
        assert_eq!(counter.load(Ordering::SeqCst), 0, "clone still holds it");
        drop(clone);
        assert_eq!(counter.load(Ordering::SeqCst), 1, "released exactly once");
        drop(buf);
    }

    #[test]
    fn dropping_unconsumed_view_never_releases() {
        let counter = AtomicUsize::new(0);
        let buf = b"data".to_vec();
        // Simulates the Paused/Closed path: the view falls out of scope
        // without being consumed, so ownership stays with the caller.
        {
            // SAFETY: `buf` and `counter` outlive the view.
            let _unconsumed = unsafe { view(&buf, &counter) };
        }
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        drop(buf);
    }

    #[test]
    fn release_now_releases_once() {
        let counter = AtomicUsize::new(0);
        let buf = b"x".to_vec();
        // SAFETY: `buf` and `counter` outlive the view.
        let v = unsafe { view(&buf, &counter) };
        v.release_now();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        drop(buf);
    }

    #[test]
    fn empty_into_bytes_still_releases_owned_handle() {
        let counter = AtomicUsize::new(0);
        // SAFETY: the range is empty, `counter` outlives the view, and
        // `count_release` may run once from any thread.
        let v = unsafe {
            BytesOwnedView::from_raw_parts(
                std::ptr::null(),
                0,
                std::ptr::from_ref(&counter).cast_mut().cast(),
                Some(count_release),
            )
        };
        let bytes = v.into_bytes();
        assert!(bytes.is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn missing_releaser_falls_back_to_copy() {
        let buf = b"copied".to_vec();
        // SAFETY: `buf` is live and unwritten while the view lives, and there
        // is no releaser.
        let v = unsafe {
            BytesOwnedView::from_raw_parts(buf.as_ptr(), buf.len(), std::ptr::null_mut(), None)
        };
        let bytes = v.into_bytes();
        assert_eq!(bytes.as_ref(), b"copied");
        // Independent of `buf` now (copied), so dropping buf is safe.
        drop(buf);
        assert_eq!(bytes.as_ref(), b"copied");
    }
}
