//! Apple-native DNS resolver backed by Apple's DNS Service Discovery C API.
//!
//! This resolver uses the socket-based DNS-SD interface exposed in `dns_sd.h`
//! and driven by the `mDNSResponder` daemon.
//!
//! Official Apple references:
//! - DNS Service Discovery Programming Guide:
//!   <https://developer.apple.com/library/archive/documentation/Networking/Conceptual/dns_discovery_api/Introduction.html>
//! - Resolving and socket-loop integration (`DNSServiceRefSockFD` + `DNSServiceProcessResult`):
//!   <https://developer.apple.com/library/archive/documentation/Networking/Conceptual/dns_discovery_api/Articles/resolving.html>
//! - DNS-SD C API reference / `dns_sd.h` landing page:
//!   - <https://developer.apple.com/documentation/dnssd>
//!   - <https://developer.apple.com/documentation/dnssd/dns_sd_h>
//!
//! Implementation notes:
//! - `A`, `AAAA`, `CNAME`, `TXT`, `SVCB`, and `HTTPS` lookups are backed by
//!   `DNSServiceQueryRecord`.
//! - Each lookup owns its own `DNSServiceRef`.
//! - The returned asynchronous stream integrates the `DNSServiceRef` socket with
//!   Tokio using `AsyncFd`, calling `DNSServiceProcessResult` whenever the fd
//!   becomes readable.
//! - The DNS-SD callback decodes records into an in-memory queue that is then
//!   drained by the polling future.
//! - Lookups are bounded by a configurable timeout, defaulting to 5 seconds.
//! - Concurrent lookups of the same name and record type share one query,
//!   cancelled once every caller stopped waiting; at most 64 queries
//!   (configurable) run at once.
//!
//! For the platform header itself, see the SDK copy at:
//! `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/dns_sd.h`

use crate::client::resolver::ServiceBindingRecord;
use crate::wire::ServiceBinding;
use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rama_core::{
    error::BoxError,
    futures::{Stream, StreamExt as _, async_stream::stream_fn, future::Either, stream},
    telemetry::tracing,
};
use rama_net::address::{Domain, Ipv6AddrWithOptZone};
use rama_utils::macros::generate_set_and_with;
use rama_utils::str::arcstr::ArcStr;
use tokio::io::unix::AsyncFd;
use tokio::time::Instant;

use super::{
    in_flight::{Abandoned, InFlight, coalesced_stream, leading_dot_refusal},
    limit::{DnsTimeoutError, Limits, LookupLimit, deadline_after},
    resolver::{
        DnsAddressResolver, DnsCnameResolver, DnsResolver, DnsServiceBindingResolver,
        DnsTxtResolver,
    },
};
use crate::wire::{Name, RecordType, Txt, parse_a_rdata, parse_aaaa_rdata};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
#[non_exhaustive]
/// Apple-native [`DnsResolver`] implementation using `dns_sd.h`.
///
/// Concurrent lookups of one name and record type share one query, and at
/// most 64 run at once, as each holds an mDNSResponder connection.
pub struct AppleDnsResolver {
    timeout: Duration,
    limit: LookupLimit,
    in_flight: InFlight<(Domain, u16)>,
}

impl Default for AppleDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            limit: LookupLimit::new(Limits::ONE_QUERY.with_apple_descriptors()),
            in_flight: InFlight::new(Abandoned::Cancel),
        }
    }
}

impl AppleDnsResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    generate_set_and_with! {
        /// The budget of one lookup, including any wait for a free slot
        /// (default 5s). Clones made before this call no longer share
        /// lookups with this resolver.
        pub fn timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout;
            self.in_flight = InFlight::new(Abandoned::Cancel);
            self
        }
    }

    #[must_use]
    pub fn max_concurrency(&self) -> Option<usize> {
        self.limit.limits().max_concurrency
    }

    generate_set_and_with! {
        /// Maximum concurrent DNS-SD queries (default 64, at least 1). Each
        /// holds an mDNSResponder connection and its file descriptor, of
        /// launchd's default soft limit of 256; lookups past the bound wait
        /// for a slot within their timeout. Clones made before this call keep
        /// their own bounds.
        pub fn max_concurrency(mut self, max: Option<usize>) -> Self {
            self.limit = self.limit.with(|limits| limits.max_concurrency = max);
            self
        }
    }

    #[must_use]
    pub fn burst_limit(&self) -> Option<usize> {
        self.limit.limits().burst_limit
    }

    generate_set_and_with! {
        /// Maximum queries started within one [burst window](Self::burst_window)
        /// and still unanswered (default 128, at least 1); an answer frees its
        /// place at once, a query waiting on a slow upstream once the window
        /// has passed. Clones made before this call keep their own bounds.
        pub fn burst_limit(mut self, max: Option<usize>) -> Self {
            self.limit = self.limit.with(|limits| limits.burst_limit = max);
            self
        }
    }

    #[must_use]
    pub fn burst_window(&self) -> Duration {
        self.limit.limits().burst_window
    }

    generate_set_and_with! {
        /// The window of [`Self::burst_limit`] (default 20ms). Clones made
        /// before this call keep their own bounds.
        pub fn burst_window(mut self, window: Duration) -> Self {
            self.limit = self.limit.with(|limits| limits.burst_window = window);
            self
        }
    }

    fn query<T, P>(
        &self,
        domain: Domain,
        rrtype: u16,
        parser: P,
    ) -> impl Stream<Item = Result<T, BoxError>> + Send + '_
    where
        T: fmt::Debug + Clone + Send + Sync + 'static,
        P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync + 'static,
    {
        if let Some(err) = leading_dot_refusal(&domain) {
            return Either::Left(stream::iter(Some(Err(err))));
        }
        // RFC 6761 §6.3: localhost has only address records; macOS 15 never answers the rest
        if domain.is_loopback()
            && rrtype != ffi::K_DNS_SERVICE_TYPE_A
            && rrtype != ffi::K_DNS_SERVICE_TYPE_AAAA
        {
            return Either::Left(stream::iter(None));
        }
        let (timeout, limit) = (self.timeout, self.limit.clone());
        // the name goes out without its root dot: `x` and `x.` are one query
        let key = (domain.clone(), rrtype);
        Either::Right(coalesced_stream(
            self.in_flight.clone(),
            key,
            timeout,
            move || limited_query_stream(domain, timeout, limit, rrtype, parser),
        ))
    }
}

/// [`query_record_stream`] once a query slot is free, all within `timeout`.
fn limited_query_stream<T, P>(
    domain: Domain,
    timeout: Duration,
    limit: LookupLimit,
    rrtype: u16,
    parser: P,
) -> impl Stream<Item = Result<T, BoxError>> + Send
where
    T: fmt::Debug + Send + 'static,
    P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync + 'static,
{
    stream_fn(async move |mut yielder| {
        let deadline = deadline_after(timeout);
        let Some(mut slot) = limit.acquire(deadline).await else {
            yielder
                .yield_item(Err(DnsTimeoutError::new(timeout).into()))
                .await;
            return;
        };
        let mut records = std::pin::pin!(query_record_stream(
            domain,
            deadline,
            timeout,
            rrtype,
            ffi::K_DNS_SERVICE_INTERFACE_INDEX_ANY,
            parser,
        ));
        while let Some(record) = records.next().await {
            slot.saw(&record);
            yielder.yield_item(record).await;
        }
        slot.answered();
    })
}

impl DnsAddressResolver for AppleDnsResolver {
    type Error = BoxError;

    fn lookup_ipv4(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        self.query(domain, ffi::K_DNS_SERVICE_TYPE_A, parse_a)
    }

    fn lookup_ipv6(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        self.query(domain, ffi::K_DNS_SERVICE_TYPE_AAAA, parse_aaaa)
    }
}

impl DnsTxtResolver for AppleDnsResolver {
    type Error = BoxError;

    fn lookup_txt(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Txt, Self::Error>> + Send + '_ {
        self.query(domain, ffi::K_DNS_SERVICE_TYPE_TXT, parse_txt)
    }
}

impl DnsCnameResolver for AppleDnsResolver {
    type Error = BoxError;

    fn lookup_cname(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<Name, Self::Error>> + Send + '_ {
        self.query(domain, ffi::K_DNS_SERVICE_TYPE_CNAME, parse_cname)
    }
}

impl DnsServiceBindingResolver for AppleDnsResolver {
    type Error = BoxError;

    fn lookup_svcb(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<ServiceBindingRecord, BoxError>> + Send + '_ {
        self.query(domain, RecordType::SVCB.into(), parse_service_binding)
    }

    fn lookup_https(
        &self,
        domain: Domain,
    ) -> impl Stream<Item = Result<ServiceBindingRecord, BoxError>> + Send + '_ {
        self.query(domain, RecordType::HTTPS.into(), parse_service_binding)
    }
}

impl DnsResolver for AppleDnsResolver {}

/// `timeout` is the caller's whole budget, reported on expiry of `deadline`.
fn query_record_stream<T, P>(
    domain: Domain,
    deadline: Instant,
    timeout: Duration,
    rrtype: u16,
    interface: u32,
    parser: P,
) -> impl Stream<Item = Result<T, BoxError>> + Send
where
    T: fmt::Debug + Send + 'static,
    P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync + 'static,
{
    stream_fn(async move |mut yielder| {
        let name = match dns_name_from_domain(domain.as_str()) {
            Ok(name) => name,
            Err(err) => {
                yielder.yield_item(Err(err)).await;
                return;
            }
        };

        tracing::debug!(?timeout, rrtype, %domain, "dns::apple: query");

        // Drop order matters: locals drop in reverse declaration
        // order, so `async_fd` deregisters the socket first, then `service_ref`
        // deallocates the query (no callback can run afterwards), and only then
        // is the boxed `state` behind the callback context freed. Keep `state`
        // declared before `service_ref` and `async_fd`.
        let state = Box::new(QueryState {
            queue: Mutex::new(VecDeque::new()),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(false),
            rrtype,
            parser,
        });

        let service_ref_result = {
            let mut raw_service_ref: ffi::DNSServiceRef = ptr::null_mut();
            // SAFETY: `DNSServiceQueryRecord` (dns_sd.h) writes the out-param,
            // reads `fullname` during the call, and later passes `context` to
            // the callback. `&raw mut raw_service_ref` is writable `DNSServiceRef`
            // storage; `name` is a `CString` outliving the call.
            // `query_record_callback` contract: dns_sd.h dispatches callbacks
            // only from `DNSServiceProcessResult` on the thread driving this
            // stream (no shared connection, no dispatch queue), with a
            // NUL-terminated `fullname` and `rdlen` readable `rdata` bytes
            // valid for that call; `context` is the boxed `state`, never moved,
            // only shared-borrowed from here on, and freed only after
            // `service_ref` is deallocated (drop order above), which ends all
            // callbacks.
            let err = unsafe {
                ffi::DNSServiceQueryRecord(
                    &raw mut raw_service_ref,
                    ffi::K_DNS_SERVICE_FLAGS_RETURN_INTERMEDIATES,
                    interface,
                    name.as_ptr(),
                    rrtype,
                    ffi::K_DNS_SERVICE_CLASS_IN,
                    Some(query_record_callback::<T, P>),
                    ptr::from_ref::<QueryState<T, P>>(&state)
                        .cast_mut()
                        .cast::<c_void>(),
                )
            };

            if err != ffi::K_DNS_SERVICE_ERR_NO_ERROR {
                Err(AppleDnsResolverError::dns_service("DNSServiceQueryRecord", err).into())
            } else {
                // Establishes the `ServiceRef` field invariant: dns_sd.h
                // initializes the out-param on `kDNSServiceErr_NoError`.
                Ok(ServiceRef(raw_service_ref))
            }
        };

        let service_ref = match service_ref_result {
            Ok(service_ref) => service_ref,
            Err(err) => {
                yielder.yield_item(Err(err)).await;
                return;
            }
        };
        // SAFETY: `DNSServiceRefSockFD` requires an initialized `DNSServiceRef`,
        // which `service_ref.0` is by the `ServiceRef` field invariant.
        let fd = unsafe { ffi::DNSServiceRefSockFD(service_ref.0) };
        if fd < 0 {
            yielder
                .yield_item(Err(AppleDnsResolverError::message(
                    "DNSServiceRefSockFD returned an invalid fd",
                )
                .into()))
                .await;
            return;
        }

        // SAFETY: `AsyncFd::register` requires `fd` to stay open and refer to
        // the same file description until the `AsyncFd` is dropped or
        // forgotten, with `as_raw_fd` always returning it. `fd >= 0` was checked;
        // dns_sd.h closes it only in `DNSServiceRefDeallocate`, and `async_fd`
        // drops before `service_ref` (drop order above), or both are forgotten
        // together with the stream. `DnsServiceSocketFd::as_raw_fd` returns
        // its immutable field.
        let async_fd = match unsafe { AsyncFd::register(DnsServiceSocketFd(fd)) } {
            Ok(async_fd) => async_fd,
            Err(err) => {
                yielder
                    .yield_item(Err(AppleDnsResolverError::message(format!(
                        "failed to register DNSServiceRef fd with tokio: {err}"
                    ))
                    .into()))
                    .await;
                return;
            }
        };

        loop {
            for item in drain_completed_batch(&state) {
                yielder.yield_item(item).await;
            }

            if state.done.load(Ordering::SeqCst) {
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                queue_error(&state, DnsTimeoutError::new(timeout));
                continue;
            }

            let mut ready = match tokio::time::timeout_at(deadline, async_fd.readable()).await {
                Ok(Ok(ready)) => ready,
                Ok(Err(err)) => {
                    queue_error(
                        &state,
                        AppleDnsResolverError::message(format!(
                            "failed waiting on DNSServiceRef fd readiness: {err}"
                        )),
                    );
                    continue;
                }
                Err(_) => {
                    queue_error(&state, DnsTimeoutError::new(timeout));
                    continue;
                }
            };

            // readiness may be stale, and on an empty socket the blocking
            // `DNSServiceProcessResult` would block this worker
            if !has_data(fd) {
                ready.clear_ready();
                continue;
            }
            // SAFETY: `DNSServiceProcessResult` requires an initialized
            // `DNSServiceRef` without concurrent use (dns_sd.h "Thread Safety"):
            // the `ServiceRef` field invariant gives the former, and `ServiceRef`
            // is `!Sync` and owned by this stream, so no other thread uses it.
            // It runs `query_record_callback` per the proof at registration.
            let process_err = unsafe { ffi::DNSServiceProcessResult(service_ref.0) };
            ready.clear_ready();

            if process_err != ffi::K_DNS_SERVICE_ERR_NO_ERROR {
                queue_error(
                    &state,
                    AppleDnsResolverError::dns_service("DNSServiceProcessResult", process_err),
                );
            }
        }

        for item in drain_queue(&state) {
            yielder.yield_item(item).await;
        }
    })
}

fn has_data(fd: c_int) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll(2)` reads and writes `nfds` `pollfd`s at `fds`: `&raw mut poll`
    // is one exclusive, aligned `pollfd`. Any `fd` value is accepted.
    ready(|| unsafe { libc::poll(&raw mut poll, 1, 0) })
}

/// Whether `poll` saw its descriptor ready; a signal does not make it empty.
fn ready(mut poll: impl FnMut() -> c_int) -> bool {
    loop {
        match poll() {
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            ready => return ready > 0,
        }
    }
}

fn dns_name_from_domain(domain: &str) -> Result<CString, BoxError> {
    let name = domain.trim_end_matches('.');
    CString::new(name).map_err(|_e| {
        AppleDnsResolverError::message(format!("domain contains interior NUL byte: {name}")).into()
    })
}

fn queue_error<T, P>(state: &QueryState<T, P>, err: impl Into<BoxError>)
where
    T: Send + 'static,
    P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync,
{
    state.done.store(true, Ordering::SeqCst);
    state.more_coming.store(false, Ordering::SeqCst);
    let mut queue = state.queue.lock();
    queue.clear();
    queue.push_back(Err(err.into()));
}

fn finish_empty<T, P>(
    state: &QueryState<T, P>,
    operation: &'static str,
    code: ffi::DNSServiceErrorType,
) where
    T: Send + 'static,
    P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync,
{
    state.done.store(true, Ordering::SeqCst);
    state.more_coming.store(false, Ordering::SeqCst);
    state.queue.lock().clear();
    tracing::debug!(operation, code, "dns::apple: finish with empty result");
}

const fn is_empty_result_error(code: ffi::DNSServiceErrorType) -> bool {
    matches!(
        code,
        ffi::K_DNS_SERVICE_ERR_NO_SUCH_NAME | ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD
    )
}

/// # Safety
///
/// The caller must ensure `ptr` is null or points to a NUL-terminated string
/// that stays readable and unmodified for the whole lifetime `'a` of the
/// returned value, which may borrow it.
unsafe fn c_char_ptr_to_str_lossy<'a>(ptr: *const c_char) -> std::borrow::Cow<'a, str> {
    if ptr.is_null() {
        return "".into();
    }

    // SAFETY: `CStr::from_ptr` needs a NUL-terminated string readable and
    // unmodified for `'a`: this function's precondition, `ptr` being non-null.
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy()
}

/// # Safety
///
/// For the duration of the call, the caller must ensure that:
///
/// - `context` is null or points to a live, aligned `QueryState<T, P>` that no
///   `&mut` reference aliases (the callback only shares it);
/// - when `error_code` is zero, `fullname` is null or points to a readable,
///   unmodified NUL-terminated string, and `rdata` is null or valid for reads
///   of `rdlen` unmodified bytes. On error these callback arguments are ignored.
unsafe extern "C" fn query_record_callback<T, P>(
    _sd_ref: ffi::DNSServiceRef,
    flags: ffi::DNSServiceFlags,
    interface_index: u32,
    error_code: ffi::DNSServiceErrorType,
    fullname: *const c_char,
    rrtype: u16,
    rrclass: u16,
    rdlen: u16,
    rdata: *const c_void,
    _ttl: u32,
    context: *mut c_void,
) where
    T: fmt::Debug + Send + 'static,
    P: Fn(u32, &[u8], &[u8], &mut dyn FnMut(T)) -> Result<(), BoxError> + Send + Sync,
{
    // SAFETY: `<*mut T>::as_ref` needs null or a pointer convertible to a
    // shared reference for the call: this fn's `context` precondition.
    let Some(state) = (unsafe { context.cast::<QueryState<T, P>>().as_ref() }) else {
        return;
    };

    // `DNSServiceProcessResult` can dispatch callbacks that were already
    // queued after an earlier callback made this batch terminal. Never let a
    // later callback append records after an error or completed response.
    if state.done.load(Ordering::SeqCst) {
        return;
    }

    // dns_sd.h leaves every other callback argument undefined on error.
    // Classify the error before inspecting flags, type, class, or RDATA.
    if error_code != ffi::K_DNS_SERVICE_ERR_NO_ERROR {
        if is_empty_result_error(error_code) {
            finish_empty(state, "query callback", error_code);
            return;
        }
        queue_error(
            state,
            AppleDnsResolverError::dns_service("query callback", error_code),
        );
        return;
    }

    let more_coming = (flags & ffi::K_DNS_SERVICE_FLAGS_MORE_COMING) != 0;
    if rrclass != ffi::K_DNS_SERVICE_CLASS_IN {
        queue_error(
            state,
            AppleDnsResolverError::message("query callback received unexpected record class"),
        );
        return;
    }
    if rrtype != state.rrtype {
        // a CNAME followed on the way
        state.more_coming.store(more_coming, Ordering::SeqCst);
        if !more_coming && !state.queue.lock().is_empty() {
            state.done.store(true, Ordering::SeqCst);
        }
        return;
    }

    if rdata.is_null() {
        queue_error(
            state,
            AppleDnsResolverError::message("query callback received null rdata"),
        );
        return;
    }

    // SAFETY: `c_char_ptr_to_str_lossy` contract: this fn's `fullname`
    // precondition holds for the call, and `domain` is dropped before return.
    let domain = unsafe { c_char_ptr_to_str_lossy(fullname) };

    // SAFETY: `slice::from_raw_parts` needs a non-null, aligned pointer valid
    // for reads of `rdlen` unmodified bytes for the slice's lifetime: `rdata`
    // is non-null (checked above), `u8` has alignment 1, the `rdata`
    // precondition covers the bytes, and the slice does not outlive the call.
    // `rdlen <= u16::MAX`, far below `isize::MAX`.
    let rdata = unsafe { std::slice::from_raw_parts(rdata.cast::<u8>(), rdlen as usize) };
    let mut parsed = Vec::new();
    match (state.parser)(
        interface_index,
        // SAFETY: fullname is null or a readable NUL-terminated string for
        // this callback. Preserve its bytes; the lossy domain above is logging only.
        if fullname.is_null() {
            &[]
        } else {
            // SAFETY: non-null fullname is readable through its NUL terminator
            // for this callback, whose lifetime bounds the borrowed bytes.
            unsafe { CStr::from_ptr(fullname) }.to_bytes()
        },
        rdata,
        &mut |record| parsed.push(record),
    ) {
        Ok(()) => {
            let mut queue = state.queue.lock();
            if state.done.load(Ordering::SeqCst) {
                return;
            }
            for record in parsed {
                tracing::debug!(
                    rrtype,
                    %domain,
                    "dns::apple: answer: {record:?}"
                );
                queue.push_back(Ok(record));
            }
        }
        Err(err) => {
            let mut queue = state.queue.lock();
            queue.clear();
            queue.push_back(Err(err));
            state.more_coming.store(false, Ordering::SeqCst);
            state.done.store(true, Ordering::SeqCst);
            return;
        }
    }

    state.more_coming.store(more_coming, Ordering::SeqCst);
    if !more_coming {
        state.done.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct QueryState<T, P> {
    queue: Mutex<VecDeque<Result<T, BoxError>>>,
    done: AtomicBool,
    more_coming: AtomicBool,
    rrtype: u16,
    parser: P,
}

fn drain_queue<T, P>(state: &QueryState<T, P>) -> Vec<Result<T, BoxError>> {
    state.queue.lock().drain(..).collect()
}

fn drain_completed_batch<T, P>(state: &QueryState<T, P>) -> Vec<Result<T, BoxError>> {
    if state.more_coming.load(Ordering::SeqCst) {
        Vec::new()
    } else {
        drain_queue(state)
    }
}

#[derive(Debug)]
struct DnsServiceSocketFd(c_int);

impl AsRawFd for DnsServiceSocketFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

#[derive(Debug)]
struct ServiceRef(
    // Safety invariant: a `DNSServiceRef` initialized by a successful
    // `DNSServiceQueryRecord`, not yet deallocated and owned only by this value.
    ffi::DNSServiceRef,
);

// SAFETY: dns_sd.h ("Thread Safety") lets a `DNSServiceRef` be used from any
// thread provided calls are not concurrent. `ServiceRef` stays `!Sync` and owns
// the handle uniquely, so moving it serializes every use through one owner.
unsafe impl Send for ServiceRef {}

impl Drop for ServiceRef {
    fn drop(&mut self) {
        // SAFETY: `DNSServiceRefDeallocate` requires an initialized
        // `DNSServiceRef` not used concurrently: the field invariant and
        // `&mut self`. `Drop` runs once, so the handle is never used again.
        unsafe { ffi::DNSServiceRefDeallocate(self.0) };
    }
}

fn parse_a(
    _interface_index: u32,
    _owner: &[u8],
    rdata: &[u8],
    emit: &mut dyn FnMut(Ipv4Addr),
) -> Result<(), BoxError> {
    emit(parse_a_rdata(rdata)?);
    Ok(())
}

fn parse_aaaa(
    interface_index: u32,
    _owner: &[u8],
    rdata: &[u8],
    emit: &mut dyn FnMut(Ipv6AddrWithOptZone),
) -> Result<(), BoxError> {
    let interface_index = if interface_index > i32::MAX as u32 {
        0
    } else {
        interface_index
    };
    emit(super::ipv6_with_interface_zone(
        parse_aaaa_rdata(rdata)?,
        interface_index,
    ));
    Ok(())
}

fn parse_txt(
    _interface_index: u32,
    _owner: &[u8],
    rdata: &[u8],
    emit: &mut dyn FnMut(Txt),
) -> Result<(), BoxError> {
    emit(Txt::parse_rdata(rdata)?);
    Ok(())
}

fn parse_cname(
    _interface_index: u32,
    _owner: &[u8],
    rdata: &[u8],
    emit: &mut dyn FnMut(Name),
) -> Result<(), BoxError> {
    emit(Name::from_wire(rdata)?);
    Ok(())
}

fn parse_service_binding(
    _interface_index: u32,
    owner: &[u8],
    rdata: &[u8],
    emit: &mut dyn FnMut(ServiceBindingRecord),
) -> Result<(), BoxError> {
    emit(ServiceBindingRecord {
        owner: Name::from_presentation(owner)?,
        binding: ServiceBinding::parse_rdata(rdata)?,
    });
    Ok(())
}

#[derive(Debug)]
struct AppleDnsResolverError(ArcStr);

impl AppleDnsResolverError {
    fn message(message: impl Into<ArcStr>) -> Self {
        Self(message.into())
    }

    fn dns_service(operation: &str, code: ffi::DNSServiceErrorType) -> Self {
        Self::message(format!(
            "{operation} failed with DNSService error code {code}"
        ))
    }
}

impl fmt::Display for AppleDnsResolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AppleDnsResolverError {}

mod ffi {
    use super::*;

    pub(super) type DNSServiceRef = *mut c_void;
    pub(super) type DNSServiceFlags = u32;
    pub(super) type DNSServiceErrorType = i32;

    // see for reference original C header:
    // <https://github.com/apple-oss-distributions/mDNSResponder/blob/d4658af3f5f291311c6aee4210aa6d39bda82bbe/mDNSShared/dns_sd.h>

    // Internet
    pub(super) const K_DNS_SERVICE_CLASS_IN: u16 = 1;
    pub(super) const K_DNS_SERVICE_INTERFACE_INDEX_ANY: u32 = 0;
    /// Only records registered on this host, so nothing goes out.
    #[cfg(test)]
    pub(super) const K_DNS_SERVICE_INTERFACE_INDEX_LOCAL_ONLY: u32 = u32::MAX;

    // Host address.
    pub(super) const K_DNS_SERVICE_TYPE_A: u16 = 1;
    // Canonical name for an alias.
    pub(super) const K_DNS_SERVICE_TYPE_CNAME: u16 = 5;
    // One or more text strings (NOT "zero or more...").
    pub(super) const K_DNS_SERVICE_TYPE_TXT: u16 = 16;
    // IPv6 Address.
    pub(super) const K_DNS_SERVICE_TYPE_AAAA: u16 = 28;

    // MoreComing indicates to a callback that at least one more result is
    // queued and will be delivered following immediately after this one.
    // When the MoreComing flag is set, applications should not immediately
    // update their UI, because this can result in a great deal of ugly flickering
    // on the screen, and can waste a great deal of CPU time repeatedly updating
    // the screen with content that is then immediately erased, over and over.
    // Applications should wait until MoreComing is not set, and then
    // update their UI when no more changes are imminent.
    // When MoreComing is not set, that doesn't mean there will be no more
    // answers EVER, just that there are no more answers immediately
    // available right now at this instant. If more answers become available
    // in the future they will be delivered as usual.
    pub(super) const K_DNS_SERVICE_FLAGS_MORE_COMING: DNSServiceFlags = 0x1;
    // Also deliver the CNAMEs followed and negative answers
    // (kDNSServiceErr_NoSuchRecord), which are dropped otherwise.
    pub(super) const K_DNS_SERVICE_FLAGS_RETURN_INTERMEDIATES: DNSServiceFlags = 0x1000;

    pub(super) const K_DNS_SERVICE_ERR_NO_ERROR: DNSServiceErrorType = 0;
    pub(super) const K_DNS_SERVICE_ERR_NO_SUCH_NAME: DNSServiceErrorType = -65538;
    pub(super) const K_DNS_SERVICE_ERR_NO_SUCH_RECORD: DNSServiceErrorType = -65554;

    // The definition of the DNSServiceQueryRecord callback function.
    //
    //  @param sdRef
    //   The DNSServiceRef initialized by DNSServiceQueryRecord().
    //
    //  @param flags
    //   Possible values are kDNSServiceFlagsMoreComing and
    //   kDNSServiceFlagsAdd. The Add flag is NOT set for PTR records
    //   with a ttl of 0, i.e. "Remove" events.
    //
    //  @param interfaceIndex
    //   The interface on which the query was resolved (the index for a given
    //   interface is determined via the if_nametoindex() family of calls).
    //   See "Constants for specifying an interface index" for more details.
    //
    //  @param errorCode
    //   Will be kDNSServiceErr_NoError on success, otherwise will
    //   indicate the failure that occurred. Other parameters are undefined if
    //   errorCode is nonzero.
    //
    //  @param fullname
    //   The resource record's full domain name.
    //
    //  @param rrtype
    //   The resource record's type (e.g. kDNSServiceType_PTR, kDNSServiceType_SRV, etc)
    //
    //  @param rrclass
    //   The class of the resource record (usually kDNSServiceClass_IN).
    //
    //  @param rdlen
    //   The length, in bytes, of the resource record rdata.
    //
    //  @param rdata
    //   The raw rdata of the resource record.
    //
    //  @param ttl
    //   If the client wishes to cache the result for performance reasons,
    //   the TTL indicates how long the client may legitimately hold onto
    //   this result, in seconds. After the TTL expires, the client should
    //   consider the result no longer valid, and if it requires this data
    //   again, it should be re-fetched with a new query. Of course, this
    //   only applies to clients that cancel the asynchronous operation when
    //   they get a result. Clients that leave the asynchronous operation
    //   running can safely assume that the data remains valid until they
    //   get another callback telling them otherwise. The ttl value is not
    //   updated when the daemon answers from the cache, hence relying on
    //   the accuracy of the ttl value is not recommended.
    //
    //  @param context
    //   The context pointer that was passed to the callout.
    //
    pub(super) type DNSServiceQueryRecordReply = Option<
        unsafe extern "C" fn(
            sd_ref: DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            error_code: DNSServiceErrorType,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            rdlen: u16,
            rdata: *const c_void,
            ttl: u32,
            context: *mut c_void,
        ),
    >;

    unsafe extern "C" {
        // Query for an arbitrary DNS record.
        //
        //  @param sdRef
        //   A pointer to an uninitialized DNSServiceRef
        //   (or, if the kDNSServiceFlagsShareConnection flag is used,
        //   a copy of the shared connection reference that is to be used).
        //   If the call succeeds then it initializes (or updates) the DNSServiceRef,
        //   returns kDNSServiceErr_NoError, and the query operation
        //   will remain active indefinitely until the client terminates it
        //   by passing this DNSServiceRef to DNSServiceRefDeallocate()
        //   (or by closing the underlying shared connection, if used).
        //
        //  @param flags
        //   Possible values are:
        //   kDNSServiceFlagsShareConnection to use a shared connection.
        //   kDNSServiceFlagsForceMulticast or kDNSServiceFlagsLongLivedQuery.
        //   Pass kDNSServiceFlagsLongLivedQuery to create a "long-lived" unicast
        //   query to a unicast DNS server that implements the protocol. This flag
        //   has no effect on link-local multicast queries.
        //
        //  @param interfaceIndex
        //   If non-zero, specifies the interface on which to issue the query
        //   (the index for a given interface is determined via the if_nametoindex()
        //   family of calls.) Passing 0 causes the name to be queried for on all
        //   interfaces. See "Constants for specifying an interface index" for more details.
        //
        //  @param fullname
        //   The full domain name of the resource record to be queried for.
        //
        //  @param rrtype
        //   The numerical type of the resource record to be queried for
        //   (e.g. kDNSServiceType_PTR, kDNSServiceType_SRV, etc)
        //
        //  @param rrclass
        //   The class of the resource record (usually kDNSServiceClass_IN).
        //
        //  @param callBack
        //    The function to be called when a result is found, or if the call
        //    asynchronously fails.
        //
        //  @param context
        //   An application context pointer which is passed to the callback function
        //   (may be NULL).
        //
        //  @result:
        //   Returns kDNSServiceErr_NoError on success (any subsequent, asynchronous
        //   errors are delivered to the callback), otherwise returns an error code indicating
        //   the error that occurred (the callback is never invoked and the DNSServiceRef
        //   is not initialized).
        //
        pub(super) fn DNSServiceQueryRecord(
            sd_ref: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            callback: DNSServiceQueryRecordReply,
            context: *mut c_void,
        ) -> DNSServiceErrorType;

        // Access underlying Unix domain socket for an initialized DNSServiceRef.
        //
        // @param sdRef
        //   A DNSServiceRef initialized by any of the DNSService calls.
        //
        // @result
        //   The DNSServiceRef's underlying socket descriptor, or -1 on error.
        //
        // @discussion
        //   The DNS Service Discovery implementation uses this socket to communicate between the client and
        //   the daemon. The application MUST NOT directly read from or write to this socket.
        //   Access to the socket is provided so that it can be used as a kqueue event source, a CFRunLoop
        //   event source, in a select() loop, etc. When the underlying event management subsystem (kqueue/
        //   select/CFRunLoop etc.) indicates to the client that data is available for reading on the
        //   socket, the client should call DNSServiceProcessResult(), which will extract the daemon's
        //   reply from the socket, and pass it to the appropriate application callback. By using a run
        //   loop or select(), results from the daemon can be processed asynchronously. Alternatively,
        //   a client can choose to fork a thread and have it loop calling "DNSServiceProcessResult(ref);"
        //   If DNSServiceProcessResult() is called when no data is available for reading on the socket, it
        //   will block until data does become available, and then process the data and return to the caller.
        //   The application is responsible for checking the return value of DNSServiceProcessResult()
        //   to determine if the socket is valid and if it should continue to process data on the socket.
        //   When data arrives on the socket, the client is responsible for calling DNSServiceProcessResult(ref)
        //   in a timely fashion -- if the client allows a large backlog of data to build up the daemon
        //   may terminate the connection.
        //
        pub(super) fn DNSServiceRefSockFD(sd_ref: DNSServiceRef) -> c_int;

        // Read a reply from the daemon, calling the appropriate application callback.
        //
        //  @param sdRef
        //    A DNSServiceRef initialized by any of the DNSService calls
        //    that take a callback parameter.
        //
        //  @result
        //   Returns kDNSServiceErr_NoError on success, otherwise returns
        //   an error code indicating the specific failure that occurred.
        //
        //  @discussion
        //   This call will block until the daemon's response is received. Use DNSServiceRefSockFD() in
        //   conjunction with a run loop or select() to determine the presence of a response from the
        //   server before calling this function to process the reply without blocking. Call this function
        //   at any point if it is acceptable to block until the daemon's response arrives. Note that the
        //   client is responsible for ensuring that DNSServiceProcessResult() is called whenever there is
        //   a reply from the daemon - the daemon may terminate its connection with a client that does not
        //   process the daemon's responses.
        pub(super) fn DNSServiceProcessResult(sd_ref: DNSServiceRef) -> DNSServiceErrorType;

        // Terminate a connection with the daemon and free memory associated with the DNSServiceRef.
        //
        // @param sdRef
        //   A DNSServiceRef initialized by any of the DNSService calls.
        //
        // @discussion
        //   Any services or records registered with this DNSServiceRef will be deregistered. Any
        //   Browse, Resolve, or Query operations called with this reference will be terminated.
        //
        //   Note: If the reference's underlying socket is used in a run loop or select() call, it should
        //   be removed BEFORE DNSServiceRefDeallocate() is called, as this function closes the reference's
        //   socket.
        //
        //   Note: If the reference was initialized with DNSServiceCreateConnection(), any DNSRecordRefs
        //   created via this reference will be invalidated by this call - the resource records are
        //   deregistered, and their DNSRecordRefs may not be used in subsequent functions. Similarly,
        //   if the reference was initialized with DNSServiceRegister, and an extra resource record was
        //   added to the service via DNSServiceAddRecord(), the DNSRecordRef created by the Add() call
        //   is invalidated when this function is called - the DNSRecordRef may not be used in subsequent
        //   functions.
        //
        //   If the reference was passed to DNSServiceSetDispatchQueue(), DNSServiceRefDeallocate() must
        //   be called on the same queue originally passed as an argument to DNSServiceSetDispatchQueue().
        //
        //   Note: This call is to be used only with the DNSServiceRef defined by this API.
        //
        pub(super) fn DNSServiceRefDeallocate(sd_ref: DNSServiceRef);
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::net::Ipv6Addr;
    use std::{io::Write as _, os::unix::net::UnixStream};

    use rama_core::{error::CauseExt as _, futures::future::join_all};

    use super::*;

    #[test]
    fn an_interrupted_poll_is_asked_again() {
        let mut polls = 0;
        let readable = ready(|| {
            polls += 1;
            if polls > 1 {
                return 1;
            }
            // SAFETY: `__error` has no preconditions and returns this thread's
            // errno location (Darwin `<sys/errno.h>`).
            let errno = unsafe { libc::__error() };
            // SAFETY: that location is a non-null, aligned, writable `c_int`
            // owned by the current thread.
            unsafe { *errno = libc::EINTR };
            -1
        });
        assert!(readable);
        assert_eq!(polls, 2);
        assert!(!ready(|| 0));
    }

    #[test]
    fn readiness_follows_the_socket() {
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        assert!(!has_data(ours.as_raw_fd()));
        (&theirs).write_all(b"x").expect("write");
        assert!(has_data(ours.as_raw_fd()));
    }

    #[tokio::test]
    async fn burst_of_lookups_for_one_name_all_resolve() {
        let resolver = AppleDnsResolver::new();
        let domain = Domain::from_static("localhost");

        let lookups = (0..256).map(|_| resolver.lookup_ipv4(domain.clone()).collect::<Vec<_>>());
        for addrs in join_all(lookups).await {
            assert!(!addrs.is_empty(), "localhost resolves");
            assert!(
                addrs
                    .iter()
                    .all(|addr| addr.as_ref().is_ok_and(Ipv4Addr::is_loopback))
            );
        }
    }

    #[tokio::test]
    async fn lookup_waiting_for_a_busy_slot_times_out() {
        let resolver = AppleDnsResolver::new()
            .with_max_concurrency(1)
            .with_timeout(Duration::from_millis(100));
        assert_eq!(resolver.max_concurrency(), Some(1));
        let _busy = resolver
            .limit
            .acquire(deadline_after(Duration::from_secs(5)))
            .await
            .expect("the only slot");

        let started = Instant::now();
        let items: Vec<_> = resolver
            .lookup_ipv4(Domain::from_static("localhost"))
            .collect()
            .await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_matches!(
            items.as_slice(),
            [Err(err)] if err.has_cause::<DnsTimeoutError>(),
        );
    }

    #[tokio::test]
    async fn leading_dot_name_is_refused_before_sharing() {
        let resolver = AppleDnsResolver::new();
        let (bare, dotted) = tokio::join!(
            resolver
                .lookup_ipv4(Domain::from_static("localhost"))
                .collect::<Vec<_>>(),
            resolver
                .lookup_ipv4(Domain::from_static(".localhost"))
                .collect::<Vec<_>>(),
        );
        assert!(bare.iter().any(Result::is_ok), "{bare:?}");
        assert_matches!(
            dotted.as_slice(),
            [Err(err)] if err.to_string().contains("starts with a dot"),
            "{dotted:?}",
        );
    }

    #[tokio::test]
    async fn rooted_and_relative_names_share_one_query() {
        let resolver = AppleDnsResolver::new().with_timeout(Duration::from_millis(500));
        // the root dot is dropped before the query: both ask the same thing
        let lookups = [
            "unanswered.rama-dns-test.local",
            "unanswered.rama-dns-test.local.",
        ]
        .map(|name| {
            resolver
                .lookup_ipv4(name.try_into().expect("valid domain"))
                .collect::<Vec<_>>()
        });
        // both lookups have joined by the time this is first polled
        let running = async { resolver.in_flight.running() };
        let (_, running) = tokio::join!(join_all(lookups), running);
        assert_eq!(running, 1);
    }

    #[tokio::test]
    async fn queued_lookup_reports_its_whole_budget() {
        let resolver = AppleDnsResolver::new()
            .with_max_concurrency(1)
            .with_timeout(Duration::from_millis(300));
        let slot = resolver
            .limit
            .acquire(deadline_after(Duration::from_secs(5)))
            .await
            .expect("the only slot");
        let release = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(slot);
        };
        // an mDNS name nobody answers, so the query itself runs out the budget
        let lookup = resolver
            .lookup_ipv4(Domain::from_static("unanswered.rama-dns-test.local"))
            .collect::<Vec<_>>();
        let (items, ()) = tokio::join!(lookup, release);

        let timeout = items
            .iter()
            .find_map(|item| item.as_ref().err())
            .and_then(|err| err.find_cause::<DnsTimeoutError>())
            .map(DnsTimeoutError::timeout);
        assert_eq!(timeout, Some(Duration::from_millis(300)), "{items:?}");
    }

    #[test]
    fn only_resolvers_with_the_same_timeout_share_lookups() {
        let resolver = AppleDnsResolver::new();
        assert!(resolver.clone().in_flight.shares_with(&resolver.in_flight));
        let hasty = resolver.clone().with_timeout(Duration::from_millis(100));
        assert!(!hasty.in_flight.shares_with(&resolver.in_flight));
    }

    #[test]
    fn abandoned_lookups_are_cancelled() {
        // each holds an mDNSResponder connection nobody waits on anymore
        let resolver = AppleDnsResolver::new();
        assert_eq!(resolver.in_flight.abandoned(), Abandoned::Cancel);
        let resolver = resolver.with_timeout(Duration::from_secs(1));
        assert_eq!(resolver.in_flight.abandoned(), Abandoned::Cancel);
    }

    #[test]
    fn default_bounds_fit_mdnsresponder() {
        let resolver = AppleDnsResolver::new();
        assert_eq!(resolver.max_concurrency(), Some(64));
        assert_eq!(resolver.burst_limit(), Some(128));
        assert_eq!(resolver.burst_window(), Duration::from_millis(20));
    }

    #[test]
    fn apple_resolver_defaults_to_five_second_timeout() {
        assert_eq!(AppleDnsResolver::new().timeout(), Duration::from_secs(5));
    }

    #[test]
    fn apple_resolver_timeout_is_configurable() {
        assert_eq!(
            AppleDnsResolver::new()
                .with_timeout(Duration::from_millis(250))
                .timeout(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn parse_a_record() {
        let mut records = Vec::new();
        parse_a(0, b"owner.example.", &[127, 0, 0, 1], &mut |record| {
            records.push(record)
        })
        .unwrap();
        assert_eq!(records, vec![Ipv4Addr::LOCALHOST]);
    }

    #[test]
    fn parse_aaaa_record() {
        let mut records = Vec::new();
        parse_aaaa(
            0,
            b"owner.example.",
            &Ipv6Addr::LOCALHOST.octets(),
            &mut |record| records.push(record),
        )
        .unwrap();
        assert_eq!(
            records,
            vec![Ipv6AddrWithOptZone::from(Ipv6Addr::LOCALHOST)]
        );
    }

    #[test]
    fn parse_txt_record_chunks() {
        let mut txt = Vec::new();
        parse_txt(
            0,
            b"owner.example.",
            &[3, b'f', b'o', b'o', 3, b'b', b'a', b'r'],
            &mut |record| {
                txt.push(record);
            },
        )
        .unwrap();
        assert_eq!(txt.len(), 1);
        assert_eq!(
            txt[0].iter().collect::<Vec<_>>(),
            vec![&b"foo"[..], &b"bar"[..]]
        );
    }

    #[test]
    fn parse_cname_record() {
        let mut records = Vec::new();
        parse_cname(
            0,
            b"owner.example.",
            b"\x05alias\x07example\x03com\0",
            &mut |record| records.push(record),
        )
        .expect("valid CNAME");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].to_string(), "alias.example.com.");

        parse_cname(0, b"owner.example.", &[0xc0, 0x0c], &mut |_| {})
            .expect_err("standalone RDATA is uncompressed");
    }

    #[test]
    fn malformed_txt_record_is_rejected_without_emitting() {
        let mut emitted = false;
        parse_txt(0, b"owner.example.", &[3, b'f', b'o'], &mut |_| {
            emitted = true
        })
        .expect_err("truncated TXT string");
        assert!(!emitted);
    }

    #[test]
    fn parse_service_binding_record() {
        let mut records = Vec::new();
        parse_service_binding(
            0,
            b"owner.example.",
            &[0, 1, 0, 0, 3, 0, 2, 0x20, 0xfb],
            &mut |record| records.push(record),
        )
        .expect("valid service binding");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].owner.to_string(), "owner.example.");
        assert_eq!(records[0].binding.priority(), 1);
        assert_eq!(records[0].binding.port(), Some(8443));
    }

    #[test]
    fn malformed_service_binding_record_is_rejected() {
        let err = parse_service_binding(0, b"owner.example.", &[0, 1], &mut |_| {})
            .expect_err("target name is required");
        assert!(err.to_string().contains("target name"), "got: {err}");
    }

    #[test]
    fn address_callback_applies_the_reported_interface_to_link_local_answers() {
        type Parser =
            fn(u32, &[u8], &[u8], &mut dyn FnMut(Ipv6AddrWithOptZone)) -> Result<(), BoxError>;
        let rrtype = ffi::K_DNS_SERVICE_TYPE_AAAA;
        let mut state = QueryState::<Ipv6AddrWithOptZone, Parser> {
            queue: Mutex::new(VecDeque::new()),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(false),
            rrtype,
            parser: parse_aaaa,
        };
        for (ip, expected_scope) in [("fe80::1", 3), ("2001:db8::1", 0)] {
            let ip = ip.parse::<Ipv6Addr>().unwrap();
            let rdata = ip.octets();
            // SAFETY: state and RDATA are initialized and live for the callback.
            unsafe {
                query_record_callback::<Ipv6AddrWithOptZone, Parser>(
                    ptr::null_mut(),
                    ffi::K_DNS_SERVICE_FLAGS_MORE_COMING,
                    3,
                    ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                    ptr::null(),
                    rrtype,
                    ffi::K_DNS_SERVICE_CLASS_IN,
                    16,
                    rdata.as_ptr().cast(),
                    60,
                    ptr::from_mut(&mut state).cast(),
                );
            }
            let address = state.queue.lock().pop_front().unwrap().unwrap();
            assert!(address.eq_exact(&Ipv6AddrWithOptZone::new(ip, expected_scope)));
        }
    }

    #[test]
    fn service_binding_callback_preserves_raw_owner_octets() {
        type Parser =
            fn(u32, &[u8], &[u8], &mut dyn FnMut(ServiceBindingRecord)) -> Result<(), BoxError>;
        let mut state = QueryState::<ServiceBindingRecord, Parser> {
            queue: Mutex::new(VecDeque::new()),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(false),
            rrtype: RecordType::HTTPS.into(),
            parser: parse_service_binding,
        };
        let owner = CString::new(b"other.\xff.example.".as_slice()).unwrap();
        let rdata = [0_u8, 1, 0];
        // SAFETY: state, owner and rdata are live exclusively accessed locals;
        // owner is NUL-terminated and rdlen covers the initialized rdata.
        unsafe {
            query_record_callback::<ServiceBindingRecord, Parser>(
                ptr::null_mut(),
                0,
                0,
                ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                owner.as_ptr(),
                RecordType::HTTPS.into(),
                ffi::K_DNS_SERVICE_CLASS_IN,
                rdata.len() as u16,
                rdata.as_ptr().cast(),
                60,
                ptr::from_mut(&mut state).cast(),
            );
        }
        let queue = state.queue.lock();
        let record = queue[0].as_ref().unwrap();
        assert_eq!(record.owner.as_wire(), b"\x05other\x01\xff\x07example\0");
        assert!(record.binding.target().is_root());
    }

    #[test]
    fn malformed_service_binding_discards_the_pending_rrset() {
        type Parser =
            fn(u32, &[u8], &[u8], &mut dyn FnMut(ServiceBindingRecord)) -> Result<(), BoxError>;

        let mut state = QueryState::<ServiceBindingRecord, Parser> {
            queue: Mutex::new(VecDeque::new()),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(false),
            rrtype: RecordType::SVCB.into(),
            parser: parse_service_binding,
        };
        let fullname = CString::new("example.com.").expect("valid C string");
        let valid: [u8; 9] = [0, 1, 0, 0, 3, 0, 2, 0x20, 0xfb];
        let malformed: [u8; 2] = [0, 1];

        // SAFETY: `query_record_callback` contract: `context` is the local
        // `state`, exclusively borrowed only to form the pointer; `fullname` is
        // a live `CString` and `rdata` a live array of `rdlen` bytes.
        unsafe {
            query_record_callback::<ServiceBindingRecord, Parser>(
                ptr::null_mut(),
                ffi::K_DNS_SERVICE_FLAGS_MORE_COMING,
                0,
                ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                fullname.as_ptr(),
                RecordType::SVCB.into(),
                ffi::K_DNS_SERVICE_CLASS_IN,
                valid.len() as u16,
                valid.as_ptr().cast(),
                60,
                ptr::from_mut(&mut state).cast(),
            );
        }
        assert!(
            state.more_coming.load(Ordering::SeqCst),
            "callback ended early: done={} queue={:?}",
            state.done.load(Ordering::SeqCst),
            state.queue.lock(),
        );
        assert!(drain_completed_batch(&state).is_empty());
        assert_eq!(state.queue.lock().len(), 1);
        assert_eq!(
            state.queue.lock()[0].as_ref().unwrap().owner.to_string(),
            "example.com."
        );

        // SAFETY: same contract proof as the first callback invocation above.
        unsafe {
            query_record_callback::<ServiceBindingRecord, Parser>(
                ptr::null_mut(),
                0,
                0,
                ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                fullname.as_ptr(),
                RecordType::SVCB.into(),
                ffi::K_DNS_SERVICE_CLASS_IN,
                malformed.len() as u16,
                malformed.as_ptr().cast(),
                60,
                ptr::from_mut(&mut state).cast(),
            );
        }

        // A callback already queued by DNSServiceProcessResult after the
        // malformed member must observe the terminal latch and do nothing.
        // SAFETY: same contract proof as the first callback invocation above.
        unsafe {
            query_record_callback::<ServiceBindingRecord, Parser>(
                ptr::null_mut(),
                0,
                0,
                ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                fullname.as_ptr(),
                RecordType::SVCB.into(),
                ffi::K_DNS_SERVICE_CLASS_IN,
                valid.len() as u16,
                valid.as_ptr().cast(),
                60,
                ptr::from_mut(&mut state).cast(),
            );
        }

        let items = drain_completed_batch(&state);
        assert_eq!(items.len(), 1);
        items[0]
            .as_ref()
            .expect_err("malformed RRset must yield an error");
        assert!(state.done.load(Ordering::SeqCst));
        assert!(!state.more_coming.load(Ordering::SeqCst));
    }

    type AParser = fn(u32, &[u8], &[u8], &mut dyn FnMut(Ipv4Addr)) -> Result<(), BoxError>;

    fn a_query() -> QueryState<Ipv4Addr, AParser> {
        QueryState {
            queue: Mutex::new(VecDeque::new()),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(false),
            rrtype: ffi::K_DNS_SERVICE_TYPE_A,
            parser: parse_a,
        }
    }

    /// One callback for `state`, as `DNSServiceProcessResult` dispatches it.
    fn callback(
        state: &mut QueryState<Ipv4Addr, AParser>,
        flags: ffi::DNSServiceFlags,
        error: ffi::DNSServiceErrorType,
        rrtype: u16,
        rdata: &[u8],
    ) {
        // SAFETY: `query_record_callback` contract: `context` is `state`, whose
        // `&mut` is only used to form the pointer; `fullname` is a static C
        // string and `rdata` a live slice of `rdlen` bytes.
        unsafe {
            query_record_callback::<Ipv4Addr, AParser>(
                ptr::null_mut(),
                flags,
                0,
                error,
                c"example.com.".as_ptr(),
                rrtype,
                ffi::K_DNS_SERVICE_CLASS_IN,
                rdata.len() as u16,
                rdata.as_ptr().cast(),
                60,
                ptr::from_mut(state).cast(),
            );
        }
    }

    #[test]
    fn callback_errors_ignore_undefined_record_fields() {
        for (error, empty) in [
            (ffi::K_DNS_SERVICE_ERR_NO_SUCH_NAME, true),
            (ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD, true),
            (-1, false),
        ] {
            let mut state = a_query();
            // On error dns_sd.h defines only `error_code` and `context`.
            // Other fields deliberately disagree with the requested record.
            // SAFETY: `context` points to the live local state. Null fullname
            // and rdata meet the callback contract for an error result.
            unsafe {
                query_record_callback::<Ipv4Addr, AParser>(
                    ptr::null_mut(),
                    ffi::K_DNS_SERVICE_FLAGS_MORE_COMING,
                    0,
                    error,
                    ptr::null(),
                    0,
                    0,
                    0,
                    ptr::null(),
                    0,
                    ptr::from_mut(&mut state).cast(),
                );
            }
            assert!(state.done.load(Ordering::SeqCst));
            assert!(!state.more_coming.load(Ordering::SeqCst));
            let results = drain_completed_batch(&state);
            if empty {
                assert!(results.is_empty());
            } else {
                assert_eq!(results.len(), 1);
                let err = results[0].as_ref().expect_err("expected DNSService error");
                assert_eq!(
                    err.to_string(),
                    format!("query callback failed with DNSService error code {error}")
                );
            }
        }
    }

    #[test]
    fn callback_rejects_unexpected_record_class() {
        let mut state = a_query();
        let rdata = [127_u8, 0, 0, 1];
        // SAFETY: all pointers refer to live values for the callback call.
        unsafe {
            query_record_callback::<Ipv4Addr, AParser>(
                ptr::null_mut(),
                0,
                0,
                ffi::K_DNS_SERVICE_ERR_NO_ERROR,
                c"example.com.".as_ptr(),
                ffi::K_DNS_SERVICE_TYPE_A,
                3,
                rdata.len() as u16,
                rdata.as_ptr().cast(),
                60,
                ptr::from_mut(&mut state).cast(),
            );
        }
        assert!(state.done.load(Ordering::SeqCst));
        let results = drain_completed_batch(&state);
        assert_eq!(results.len(), 1);
        let err = results[0]
            .as_ref()
            .expect_err("expected record class error");
        assert_eq!(
            err.to_string(),
            "query callback received unexpected record class"
        );
    }

    #[test]
    fn cnames_followed_on_the_way_are_skipped() {
        const CNAME: u16 = 5;
        let (a, ok, more) = (
            ffi::K_DNS_SERVICE_TYPE_A,
            ffi::K_DNS_SERVICE_ERR_NO_ERROR,
            ffi::K_DNS_SERVICE_FLAGS_MORE_COMING,
        );
        let target = [3, b'w', b'w', b'w', 0];
        let loopback = [127, 0, 0, 1];

        // a batch of just the CNAME: its target's answers are still to come
        let mut state = a_query();
        callback(&mut state, 0, ok, CNAME, &target);
        assert!(!state.done.load(Ordering::SeqCst));
        callback(&mut state, 0, ok, a, &loopback);
        assert!(state.done.load(Ordering::SeqCst));
        assert_matches!(
            drain_completed_batch(&state).as_slice(),
            [Ok(addr)] if addr.is_loopback(),
        );

        // a CNAME closing the batch closes its answers too
        let mut state = a_query();
        callback(&mut state, more, ok, a, &loopback);
        callback(&mut state, 0, ok, CNAME, &target);
        assert!(state.done.load(Ordering::SeqCst));
        assert_eq!(drain_completed_batch(&state).len(), 1);

        // Error callbacks have no defined record type. Even a callback whose
        // rrtype field says CNAME terminates the query as empty.
        let mut state = a_query();
        callback(
            &mut state,
            0,
            ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD,
            CNAME,
            &[],
        );
        assert!(state.done.load(Ordering::SeqCst));
        assert!(drain_completed_batch(&state).is_empty());
    }

    #[test]
    fn observed_intermediate_sequences_end_with_the_query() {
        // A negative answer carries the queried type and ends the query, also after a CNAME chain.
        const CNAME: u16 = 5;
        let (a, ok, none, more) = (
            ffi::K_DNS_SERVICE_TYPE_A,
            ffi::K_DNS_SERVICE_ERR_NO_ERROR,
            ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD,
            ffi::K_DNS_SERVICE_FLAGS_MORE_COMING,
        );
        let target = [3, b'w', b'w', b'w', 0];
        let address = [192, 0, 2, 1];

        // One CNAME, then the address in the same batch.
        let mut state = a_query();
        callback(&mut state, more, ok, CNAME, &target);
        callback(&mut state, 0, ok, a, &address);
        assert!(state.done.load(Ordering::SeqCst));
        assert_matches!(
            drain_completed_batch(&state).as_slice(),
            [Ok(addr)] if *addr == Ipv4Addr::from(address),
        );

        // A CNAME closing its own batch, then a negative answer for its target.
        let mut state = a_query();
        callback(&mut state, 0, ok, CNAME, &target);
        assert!(!state.done.load(Ordering::SeqCst));
        callback(&mut state, 0, none, a, &[]);
        assert!(state.done.load(Ordering::SeqCst));
        assert!(drain_completed_batch(&state).is_empty());

        // A CNAME chain closing its batch, its addresses in the next one.
        let mut state = a_query();
        callback(&mut state, more, ok, CNAME, &target);
        callback(&mut state, more, ok, CNAME, &target);
        callback(&mut state, 0, ok, CNAME, &target);
        assert!(!state.done.load(Ordering::SeqCst));
        callback(&mut state, more, ok, a, &address);
        assert!(!state.done.load(Ordering::SeqCst));
        callback(&mut state, 0, ok, a, &address);
        assert!(state.done.load(Ordering::SeqCst));
        assert_matches!(
            drain_completed_batch(&state).as_slice(),
            [Ok(first), Ok(second)] if *first == Ipv4Addr::from(address) && *second == Ipv4Addr::from(address),
        );

        // No such name or no such record: one negative answer.
        let mut state = a_query();
        callback(&mut state, 0, none, a, &[]);
        assert!(state.done.load(Ordering::SeqCst));
        assert!(drain_completed_batch(&state).is_empty());
    }

    #[tokio::test]
    async fn answered_lookups_free_their_burst_place() {
        let resolver = AppleDnsResolver::new()
            .with_burst_limit(1)
            .with_burst_window(Duration::from_mins(1))
            .with_timeout(Duration::from_secs(2));
        // a place kept for the window would time the next lookup out
        for _ in 0..3 {
            let addrs: Vec<_> = resolver
                .lookup_ipv4(Domain::from_static("localhost"))
                .collect()
                .await;
            assert!(
                addrs.iter().all(Result::is_ok) && !addrs.is_empty(),
                "{addrs:?}"
            );
        }
    }

    #[tokio::test]
    async fn negative_answers_end_the_lookup_at_once() {
        // asked of this host's own records: nothing leaves it
        let timeout = Duration::from_secs(2);
        let started = Instant::now();
        let records: Vec<_> = query_record_stream(
            Domain::from_static("absent.rama-dns.test"),
            deadline_after(timeout),
            timeout,
            ffi::K_DNS_SERVICE_TYPE_AAAA,
            ffi::K_DNS_SERVICE_INTERFACE_INDEX_LOCAL_ONLY,
            parse_aaaa,
        )
        .collect()
        .await;
        assert!(records.is_empty(), "{records:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn localhost_non_address_lookups_answer_locally() {
        // macOS 15's mDNSResponder never answers these, so they must not reach it
        let resolver = AppleDnsResolver::new().with_timeout(Duration::from_secs(3));
        for name in ["localhost", "localhost.", "api.localhost"] {
            let domain = Domain::from_static(name);
            let started = Instant::now();
            let cnames: Vec<_> = resolver.lookup_cname(domain.clone()).collect().await;
            let txts: Vec<_> = resolver.lookup_txt(domain.clone()).collect().await;
            let svcbs: Vec<_> = resolver.lookup_svcb(domain.clone()).collect().await;
            let https: Vec<_> = resolver.lookup_https(domain).collect().await;
            assert!(cnames.is_empty(), "{name}: {cnames:?}");
            assert!(txts.is_empty(), "{name}: {txts:?}");
            assert!(svcbs.is_empty(), "{name}: {svcbs:?}");
            assert!(https.is_empty(), "{name}: {https:?}");
            assert!(started.elapsed() < Duration::from_secs(1), "{name}");
        }
    }

    #[test]
    fn terminal_callback_outcomes_discard_pending_records() {
        type Parser =
            fn(u32, &[u8], &[u8], &mut dyn FnMut(ServiceBindingRecord)) -> Result<(), BoxError>;

        let pending = || ServiceBindingRecord {
            owner: Name::from(&Domain::example()),
            binding: ServiceBinding::parse_rdata(&[0, 1, 0, 0, 3, 0, 2, 0x20, 0xfb])
                .expect("valid pending record"),
        };
        let state = QueryState::<ServiceBindingRecord, Parser> {
            queue: Mutex::new(VecDeque::from([Ok(pending())])),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(true),
            rrtype: RecordType::SVCB.into(),
            parser: parse_service_binding,
        };
        queue_error(&state, AppleDnsResolverError::message("callback failed"));
        let items = drain_completed_batch(&state);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0]
                .as_ref()
                .expect_err("callback failure must replace pending records")
                .to_string(),
            "callback failed"
        );
        assert!(state.done.load(Ordering::SeqCst));
        assert!(!state.more_coming.load(Ordering::SeqCst));

        let state = QueryState::<ServiceBindingRecord, Parser> {
            queue: Mutex::new(VecDeque::from([Ok(pending())])),
            done: AtomicBool::new(false),
            more_coming: AtomicBool::new(true),
            rrtype: RecordType::SVCB.into(),
            parser: parse_service_binding,
        };
        finish_empty(&state, "test", ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD);
        assert!(drain_completed_batch(&state).is_empty());
        assert!(state.done.load(Ordering::SeqCst));
        assert!(!state.more_coming.load(Ordering::SeqCst));
    }

    #[test]
    fn empty_result_errors_are_classified() {
        assert!(is_empty_result_error(ffi::K_DNS_SERVICE_ERR_NO_SUCH_NAME));
        assert!(is_empty_result_error(ffi::K_DNS_SERVICE_ERR_NO_SUCH_RECORD));
        assert!(!is_empty_result_error(ffi::K_DNS_SERVICE_ERR_NO_ERROR));
    }
}
