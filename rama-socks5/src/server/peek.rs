use std::num::NonZeroUsize;

use rama_core::{
    Service,
    error::{BoxError, ErrorContext},
    extensions::ExtensionsRef,
    io::{
        PeekIoProvider, PrefixedIo, StackReader,
        peek::{
            ClientFirstEgress, DEFAULT_EGRESS_PEEK_MAX_SIZE, PeekMapped, PeekOptions, PeekOutput,
            PeekPolicy, PeekPolicyProvider, PeekRead, PeekStopReason, PeekVerdict, PeekWaiter,
            replay_peeked,
        },
    },
    service::RejectService,
    telemetry::tracing,
};
use tokio::io::AsyncRead;

use crate::proto::ProtocolVersion;

/// A [`Service`] router that can be used to support
/// socks5 traffic as well as non-socks5 traffic.
///
/// By default non-socks5 traffic is rejected using [`RejectService`].
/// Use [`Socks5PeekRouter::with_fallback`] to configure the fallback service.
/// The SOCKS5 service is selected only for a complete greeting with at least
/// one advertised method and without `0xff`, which is reserved for the server's
/// `NO ACCEPTABLE METHODS` response. A definitive non-SOCKS5 prefix or malformed
/// greeting invokes the fallback under any policy; an inconclusive cutoff is
/// handled by the [`PeekPolicy`], see [`Socks5PeekRouter::with_peek_policy`].
///
/// On a [`BridgeIo`] any byte the server sends first is a mismatch, see
/// [`ClientFirstEgress`]: a server only replies to a client greeting (RFC 1928
/// section 3).
///
/// [`BridgeIo`]: rama_core::io::BridgeIo
///
/// This kind of router can be useful in case you want to have a proxy
/// which supports for example both HTTP proxy requests as well socks5 proxy requests.
#[derive(Debug, Clone)]
pub struct Socks5PeekRouter<T, F = RejectService<(), NoSocks5RejectError>, Pol = PeekPolicy> {
    socks5_acceptor: T,
    fallback: F,
    peek_policy: Pol,
    max_egress_peek_size: NonZeroUsize,
}

rama_utils::macros::error::static_str_error! {
    #[doc = "non-socks5 connection is rejected"]
    pub struct NoSocks5RejectError;
}

impl<T> Socks5PeekRouter<T> {
    /// Create a new [`Socks5PeekRouter`].
    pub fn new(socks5_acceptor: T) -> Self {
        Self {
            socks5_acceptor,
            fallback: RejectService::new(NoSocks5RejectError),
            peek_policy: PeekPolicy::FAIL_OPEN,
            max_egress_peek_size: DEFAULT_EGRESS_PEEK_MAX_SIZE,
        }
    }
}

impl<T, Pol> Socks5PeekRouter<T, RejectService<(), NoSocks5RejectError>, Pol> {
    /// Attach a fallback [`Service`] tp this [`Socks5PeekRouter`].
    pub fn with_fallback<F>(self, fallback: F) -> Socks5PeekRouter<T, F, Pol> {
        Socks5PeekRouter {
            socks5_acceptor: self.socks5_acceptor,
            fallback,
            peek_policy: self.peek_policy,
            max_egress_peek_size: self.max_egress_peek_size,
        }
    }
}

impl<T, F, Pol> Socks5PeekRouter<T, F, Pol> {
    rama_utils::macros::generate_set_and_with! {
        /// Set the byte limit for peeking the egress.
        pub fn max_egress_peek_size(mut self, max_egress_peek_size: NonZeroUsize) -> Self {
            self.max_egress_peek_size = max_egress_peek_size;
            self
        }
    }

    /// Set how a peek cutoff is handled, using a
    /// static [`PeekPolicy`] or a [`PeekPolicyProvider`] that selects one per input.
    ///
    /// Defaults to [`PeekPolicy::FAIL_OPEN`]. A definitive non-SOCKS5
    /// prefix invokes the fallback under any policy.
    pub fn with_peek_policy<Pol2>(self, peek_policy: Pol2) -> Socks5PeekRouter<T, F, Pol2> {
        Socks5PeekRouter {
            socks5_acceptor: self.socks5_acceptor,
            fallback: self.fallback,
            peek_policy,
            max_egress_peek_size: self.max_egress_peek_size,
        }
    }
}

async fn peek_socks5_greeting<R>(
    reader: &mut R,
    buffer: &mut [u8; SOCKS5_GREETING_PEEK_LEN],
    waiter: &mut PeekWaiter<'_>,
) -> PeekOutput<()>
where
    R: AsyncRead + Unpin,
{
    let mut peek_size = 0;

    loop {
        match socks5_greeting_verdict(&buffer[..peek_size]) {
            PeekVerdict::Match(data) => {
                return PeekOutput {
                    data: Some(data),
                    peek_size,
                    stop_reason: PeekStopReason::Match,
                };
            }
            PeekVerdict::Reject => {
                return PeekOutput {
                    data: None,
                    peek_size,
                    stop_reason: PeekStopReason::Rejected,
                };
            }
            PeekVerdict::NeedMore => {}
        }

        // Before NMETHODS is known, buffer[1] is zero-initialized and this
        // requests only VER + NMETHODS. AsyncRead may still return only VER,
        // allowing an invalid version to fall back immediately.
        let target_size = 2 + usize::from(buffer[1]);
        debug_assert!(peek_size < target_size);
        let read = waiter
            .read(reader, &mut buffer[peek_size..target_size], peek_size)
            .await;

        match read {
            PeekRead::Read(0) => {
                return PeekOutput {
                    data: None,
                    peek_size,
                    stop_reason: PeekStopReason::Eof,
                };
            }
            PeekRead::Read(n) => peek_size += n,
            PeekRead::Cutoff(cutoff) => {
                return PeekOutput {
                    data: None,
                    peek_size,
                    stop_reason: cutoff.into(),
                };
            }
            PeekRead::Error(err) => {
                tracing::debug!("SOCKS5 greeting peek read error: {err}");
                return PeekOutput {
                    data: None,
                    peek_size,
                    stop_reason: PeekStopReason::ReadError,
                };
            }
        }
    }
}

fn socks5_greeting_verdict(buffer: &[u8]) -> PeekVerdict<()> {
    let Some(&version) = buffer.first() else {
        return PeekVerdict::NeedMore;
    };
    if ProtocolVersion::try_from(version).is_err() {
        return PeekVerdict::Reject;
    }

    let Some(&nmethods) = buffer.get(1) else {
        return PeekVerdict::NeedMore;
    };
    if nmethods == 0 {
        return PeekVerdict::Reject;
    }
    if buffer[2..].contains(&u8::MAX) {
        // 0xff is a server selection result, not a method a client can offer.
        return PeekVerdict::Reject;
    }
    if buffer.len() < 2 + usize::from(nmethods) {
        return PeekVerdict::NeedMore;
    }

    // Unassigned and private method values are valid offers. The acceptor
    // decides whether any advertised method is usable.
    PeekVerdict::Match(())
}

impl<PeekableInput, Output, T, F, Pol> Service<PeekableInput> for Socks5PeekRouter<T, F, Pol>
where
    PeekableInput: PeekIoProvider<PeekIo: Unpin, PeekEgressIo: Unpin> + ExtensionsRef,
    Output: Send + 'static,
    Pol: PeekPolicyProvider<PeekableInput>,
    T: Service<
            PeekMapped<PeekableInput, Socks5PrefixedIo<PeekableInput::PeekIo>>,
            Output = Output,
            Error: Into<BoxError>,
        >,
    F: Service<
            PeekMapped<PeekableInput, Socks5PrefixedIo<PeekableInput::PeekIo>>,
            Output = Output,
            Error: Into<BoxError>,
        >,
{
    type Output = Output;
    type Error = BoxError;

    async fn serve(&self, mut input: PeekableInput) -> Result<Self::Output, Self::Error> {
        let options = PeekOptions::from_input(&input, &self.peek_policy, self.max_egress_peek_size);
        let mut peek_buf = [0u8; SOCKS5_GREETING_PEEK_LEN];
        // Stricter than a client: a server pre-sending `05 00` steers the flow away.
        let egress_predicate = ClientFirstEgress::default();
        let (peekable_io, egress) = input.peek_ios_mut();
        let mut waiter = options.waiter(egress, &egress_predicate);

        let PeekOutput {
            data: socks5_prefix,
            peek_size,
            ..
        } = peek_socks5_greeting(peekable_io, &mut peek_buf, &mut waiter).await;
        let egress_prefix = waiter.finish::<BoxError>()?;

        let is_socks5 = socks5_prefix.is_some();
        tracing::trace!(%peek_size, "socks5 prefix header read (is socks5: {is_socks5})");

        let peeked_input = replay_peeked(
            input,
            StackReader::from_prefix(peek_buf, peek_size),
            egress_prefix,
        );

        if is_socks5 {
            // Boxed so a full SOCKS5 server stack does not size the future
            // (and so the task) of every connection that takes the fallback.
            Box::pin(self.socks5_acceptor.serve(peeked_input))
                .await
                .into_box_error()
        } else {
            self.fallback.serve(peeked_input).await.into_box_error()
        }
    }
}

// VER + NMETHODS + the RFC 1928 maximum of 255 method octets.
const SOCKS5_GREETING_PEEK_LEN: usize = 257;

/// [`PrefixedIo`] alias used by [`Socks5PeekRouter`].
pub type Socks5PrefixedIo<S> = PrefixedIo<StackReader<SOCKS5_GREETING_PEEK_LEN>, S>;

#[cfg(test)]
mod test {
    use rama_core::{ServiceInput, io::Io, service::service_fn};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use std::{
        collections::VecDeque,
        convert::Infallible,
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use super::*;
    use rama_core::{
        extensions::ExtensionsRef,
        graceful::{Scope, attach_scope},
        io::{
            Bridge, BridgeIo,
            peek::{PeekCutoff, PeekCutoffError, PeekPrefixedIo},
        },
    };

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

    fn scoped<I: ExtensionsRef>(input: I) -> I {
        attach_scope(
            input.extensions(),
            &Scope::new().with_timeout(Duration::from_millis(10)),
        );
        input
    }

    #[tokio::test]
    async fn test_peek_router() {
        let socks5_service = service_fn(async || Ok::<_, Infallible>("socks5"));
        let other_service = service_fn(async || Ok::<_, Infallible>("other"));

        let peek_socks5_svc = Socks5PeekRouter::new(socks5_service).with_fallback(other_service);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(b"".to_vec())))
            .await
            .unwrap();
        assert_eq!("other", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(
                b"\x05\x01\x00".to_vec(),
            )))
            .await
            .unwrap();
        assert_eq!("socks5", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(
                b"\x05\x01\x00foobar".to_vec(),
            )))
            .await
            .unwrap();
        assert_eq!("socks5", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(
                b"\x05\x02\x01\x00".to_vec(),
            )))
            .await
            .unwrap();
        assert_eq!("socks5", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(b"fo".to_vec())))
            .await
            .unwrap();
        assert_eq!("other", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(b"foo".to_vec())))
            .await
            .unwrap();
        assert_eq!("other", response);

        let response = peek_socks5_svc
            .serve(ServiceInput::new(std::io::Cursor::new(b"foobar".to_vec())))
            .await
            .unwrap();
        assert_eq!("other", response);
    }

    #[tokio::test]
    async fn routing_does_not_interpret_nmethods_as_a_method() {
        for nmethods in 1..=u8::MAX {
            let socks5_service = service_fn(async || Ok::<_, Infallible>("socks5"));
            let other_service = service_fn(async || Ok::<_, Infallible>("other"));
            let router = Socks5PeekRouter::new(socks5_service).with_fallback(other_service);

            let mut greeting = vec![5, nmethods];
            greeting.resize(2 + usize::from(nmethods), 0);
            let response = router
                .serve(ServiceInput::new(std::io::Cursor::new(greeting)))
                .await
                .unwrap();

            assert_eq!("socks5", response, "NMETHODS={nmethods}");
        }
    }

    #[tokio::test]
    async fn complete_greetings_are_replayed_unchanged() {
        const GREETINGS: &[&[u8]] = &[
            b"\x05\x01\x00",
            b"\x05\x04\x00\x01\x02\x03",
            b"\x05\x02\x7e\x7f",
            b"\x05\x01\xfe",
        ];

        for &greeting in GREETINGS {
            async fn collect(mut stream: impl Io + Unpin) -> Result<Vec<u8>, io::Error> {
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await?;
                Ok(bytes)
            }

            let router = Socks5PeekRouter::new(service_fn(collect)).with_fallback(service_fn(
                |_stream| async { Err::<Vec<u8>, _>(io::Error::other("unexpected fallback")) },
            ));

            let response = router
                .serve(ServiceInput::new(std::io::Cursor::new(greeting.to_vec())))
                .await
                .unwrap();

            assert_eq!(greeting, response);
        }
    }

    // The router's future is part of the task of every connection, also the ones that
    // take the fallback, so a large SOCKS5 server stack must not sit inline in it.
    #[test]
    fn acceptor_future_is_not_held_inline() {
        let acceptor = service_fn(async || {
            let state = [1u8; 16 * 1024];
            tokio::task::yield_now().await;
            Ok::<_, Infallible>(state.iter().map(|byte| usize::from(*byte)).sum::<usize>())
        });
        let router = Socks5PeekRouter::new(acceptor)
            .with_fallback(service_fn(async || Ok::<_, Infallible>(0usize)));

        let size = size_of_val(&router.serve(ServiceInput::new(std::io::Cursor::new(Vec::new()))));
        assert!(size < 4 * 1024, "router future is {size} bytes");
    }

    #[tokio::test]
    async fn boxed_acceptor_still_serves_socks5() {
        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_fallback(service_fn(async || Ok::<_, Infallible>("fallback")));
        let response = router
            .serve(ServiceInput::new(std::io::Cursor::new(
                b"\x05\x01\x00".to_vec(),
            )))
            .await
            .unwrap();
        assert_eq!(response, "socks5");
    }

    #[tokio::test]
    async fn invalid_greetings_reach_fallback_without_waiting() {
        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_fallback(service_fn(async || Ok::<_, Infallible>("fallback")));

        for invalid in [b"\x05\x00".as_slice(), b"\x05\x04\xff".as_slice()] {
            let stream = ScriptedReader::new([invalid], true);
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                router.serve(ServiceInput::new(stream)),
            )
            .await
            .expect("a structurally invalid greeting must fail fast")
            .unwrap();

            assert_eq!("fallback", response);
        }
    }

    #[test]
    fn zero_nmethods_and_ff_in_every_method_position_fall_back() {
        assert_eq!(
            PeekVerdict::Reject,
            socks5_greeting_verdict(b"\x05\x00"),
            "NMETHODS=0"
        );

        for nmethods in 1..=u8::MAX {
            for method_index in 0..usize::from(nmethods) {
                let mut greeting = vec![0; 2 + usize::from(nmethods)];
                greeting[0] = 5;
                greeting[1] = nmethods;
                greeting[2 + method_index] = u8::MAX;

                assert_eq!(
                    PeekVerdict::Reject,
                    socks5_greeting_verdict(&greeting),
                    "NMETHODS={nmethods}, 0xff method index={method_index}"
                );
            }
        }
    }

    #[tokio::test]
    async fn invalid_greetings_are_replayed_unchanged() {
        const INVALID: &[&[u8]] = &[
            b"\x05\x00",
            b"\x05\x04\xff\x00\x01\x02",
            b"\x05\x04\x00\xff\x01\x02",
        ];

        for &greeting in INVALID {
            async fn collect(mut stream: impl Io + Unpin) -> Result<Vec<u8>, io::Error> {
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await?;
                Ok(bytes)
            }

            let router = Socks5PeekRouter::new(service_fn(|_stream| async {
                Err::<Vec<u8>, _>(io::Error::other("unexpected SOCKS5 route"))
            }))
            .with_fallback(service_fn(collect));

            let response = router
                .serve(ServiceInput::new(std::io::Cursor::new(greeting.to_vec())))
                .await
                .unwrap();

            assert_eq!(greeting, response);
        }
    }

    #[tokio::test]
    async fn fragmented_greeting_is_replayed_at_every_boundary() {
        const GREETING: &[u8] = b"\x05\x04\x00\x01\x02\x03";

        for boundary in 1..GREETING.len() {
            async fn collect(mut stream: impl Io + Unpin) -> Result<Vec<u8>, io::Error> {
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await?;
                Ok(bytes)
            }

            let router = Socks5PeekRouter::new(service_fn(collect)).with_fallback(service_fn(
                |_stream| async { Err::<Vec<u8>, _>(io::Error::other("unexpected fallback")) },
            ));
            let stream = ScriptedReader::new([&GREETING[..boundary], &GREETING[boundary..]], false);

            let response = router.serve(ServiceInput::new(stream)).await.unwrap();

            assert_eq!(GREETING, response, "fragment boundary={boundary}");
        }
    }

    #[tokio::test]
    async fn complete_greeting_does_not_wait_for_request_data() {
        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_fallback(service_fn(async || Ok::<_, Infallible>("fallback")));
        let stream = ScriptedReader::new([b"\x05\x01\x00".as_slice()], true);

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            router.serve(ServiceInput::new(stream)),
        )
        .await
        .expect("a complete greeting must route without waiting for request data")
        .unwrap();

        assert_eq!("socks5", response);
    }

    #[tokio::test]
    async fn test_peek_router_read_no_socks5_eof() {
        let cases = [
            "",
            "a",
            "f",
            "fo",
            "foo",
            "abcd",
            "abcde",
            "foobarbazbananas",
        ];
        for content in cases {
            async fn socks5_service_fn() -> Result<Vec<u8>, BoxError> {
                Ok("socks5".as_bytes().to_vec())
            }
            let socks5_service = service_fn(socks5_service_fn);

            async fn other_service_fn(mut stream: impl Io + Unpin) -> Result<Vec<u8>, BoxError> {
                let mut v = Vec::default();
                _ = stream.read_to_end(&mut v).await?;
                Ok(v)
            }
            let other_service = service_fn(other_service_fn);

            let peek_socks5_svc =
                Socks5PeekRouter::new(socks5_service).with_fallback(other_service);

            let response = peek_socks5_svc
                .serve(ServiceInput::new(std::io::Cursor::new(
                    content.as_bytes().to_vec(),
                )))
                .await
                .unwrap();

            assert_eq!(content.as_bytes(), &response[..]);
        }
    }

    #[tokio::test]
    async fn non_socks5_prefix_then_idle_falls_back_without_blocking() {
        // A peer that opens with a non-SOCKS5 byte and then stays connected
        // without sending a second byte must fall through to the fallback, not
        // block while the router waits for the greeting's method byte.
        let socks5_service = service_fn(async || Ok::<_, Infallible>("socks5"));
        let other_service = service_fn(async || Ok::<_, Infallible>("other"));
        let peek_socks5_svc = Socks5PeekRouter::new(socks5_service).with_fallback(other_service);

        let stream = ScriptedReader::new([b"f".as_slice()], true);

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            peek_socks5_svc.serve(ServiceInput::new(stream)),
        )
        .await
        .expect("socks5 peek must fail fast on a non-SOCKS5 prefix, not block")
        .unwrap();
        assert_eq!("other", response);
    }

    #[tokio::test]
    async fn fragmented_socks5_greeting_is_detected() {
        // A complete greeting arriving one byte per read must still be routed
        // to the SOCKS5 service.
        let socks5_service = service_fn(async || Ok::<_, Infallible>("socks5"));
        let other_service = service_fn(async || Ok::<_, Infallible>("other"));
        let peek_socks5_svc = Socks5PeekRouter::new(socks5_service).with_fallback(other_service);

        let stream = ScriptedReader::new(
            [b"\x05".as_slice(), b"\x01".as_slice(), b"\x00".as_slice()],
            false,
        );

        let response = peek_socks5_svc
            .serve(ServiceInput::new(stream))
            .await
            .unwrap();
        assert_eq!("socks5", response);
    }

    #[tokio::test]
    async fn partial_socks5_greeting_cancel_defaults_to_fail_open_and_replays() {
        async fn fallback_service_fn(
            mut stream: impl Io + Unpin,
        ) -> Result<&'static str, io::Error> {
            let mut prefix = [0_u8; 1];
            stream.read_exact(&mut prefix).await?;
            assert_eq!(b"\x05", &prefix);
            Ok("fallback")
        }

        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_fallback(service_fn(fallback_service_fn));
        let input = scoped(ServiceInput::new(ScriptedReader::new(
            [b"\x05".as_slice()],
            true,
        )));

        let response = tokio::time::timeout(Duration::from_secs(5), router.serve(input))
            .await
            .expect("timed-out peeking must replay the partial greeting to the fallback")
            .unwrap();
        assert_eq!("fallback", response);
    }

    #[derive(Debug, Clone, rama_core::extensions::Extension)]
    struct Strict;

    #[tokio::test]
    async fn peek_policy_is_selected_per_input() {
        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_peek_policy(|input: &ServiceInput<ScriptedReader>| {
                if input.extensions().contains::<Strict>() {
                    PeekPolicy::FAIL_CLOSED
                } else {
                    PeekPolicy::FAIL_OPEN
                }
            })
            .with_fallback(service_fn(async || Ok::<_, Infallible>("fallback")));
        let partial = || {
            scoped(ServiceInput::new(ScriptedReader::new(
                [b"\x05".as_slice()],
                true,
            )))
        };

        assert_eq!("fallback", router.serve(partial()).await.unwrap());
        let strict = partial();
        strict.extensions().insert(Strict);
        let error = router.serve(strict).await.unwrap_err();
        assert_eq!(
            Some(PeekCutoff::Cancelled),
            error
                .downcast_ref::<PeekCutoffError>()
                .map(PeekCutoffError::cutoff)
        );
    }

    #[tokio::test]
    async fn partial_socks5_greeting_fail_closed_returns_error_without_fallback() {
        let fallback_calls = Arc::new(AtomicUsize::new(0));
        let fallback_calls_for_service = Arc::clone(&fallback_calls);
        let fallback = service_fn(move || {
            fallback_calls_for_service.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, Infallible>("fallback") }
        });
        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
            .with_peek_policy(PeekPolicy::FAIL_CLOSED)
            .with_fallback(fallback);
        let input = scoped(ServiceInput::new(ScriptedReader::new(
            [b"\x05".as_slice()],
            true,
        )));

        let error = router.serve(input).await.unwrap_err();
        assert_eq!(
            Some(PeekCutoff::Cancelled),
            error
                .downcast_ref::<PeekCutoffError>()
                .map(PeekCutoffError::cutoff)
        );
        assert_eq!(0, fallback_calls.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn server_first_bytes_fall_back_and_replay_both_sides() {
        let (mut client, ingress) = tokio::io::duplex(64);
        let (mut server, egress) = tokio::io::duplex(64);
        server.write_all(b"\x05\x00").await.unwrap();
        let (fell_back, client_may_write) = tokio::sync::oneshot::channel();
        let fell_back = parking_lot::Mutex::new(Some(fell_back));

        let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>(Vec::new())))
            .with_fallback(service_fn(
                move |Bridge {
                          mut ingress,
                          mut egress,
                      }: BridgeIo<
                    Socks5PrefixedIo<ServiceInput<DuplexStream>>,
                    PeekPrefixedIo<DuplexStream>,
                >| {
                    let fell_back = fell_back.lock().take();
                    async move {
                        let mut bytes = [0_u8; 5];
                        egress.read_exact(&mut bytes[..2]).await?;
                        if let Some(fell_back) = fell_back {
                            fell_back.send(()).unwrap();
                        }
                        ingress.read_exact(&mut bytes[2..]).await?;
                        Ok::<_, io::Error>(bytes.to_vec())
                    }
                },
            ));
        let serve = tokio::spawn(async move {
            router
                .serve(Bridge::io(ServiceInput::new(ingress), egress))
                .await
                .unwrap()
        });
        // the client only speaks once the server-first bytes settled the peek
        client_may_write.await.unwrap();
        client.write_all(b"\x05\x01\x00").await.unwrap();

        let response = tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("a server-first byte must settle the peek")
            .unwrap();
        assert_eq!(b"\x05\x00\x05\x01\x00".as_slice(), response.as_slice());
    }

    #[tokio::test]
    async fn definitive_non_socks5_prefix_falls_back_under_both_policies() {
        for policy in [PeekPolicy::FAIL_OPEN, PeekPolicy::FAIL_CLOSED] {
            let router = Socks5PeekRouter::new(service_fn(async || Ok::<_, Infallible>("socks5")))
                .with_peek_policy(policy)
                .with_fallback(service_fn(async || Ok::<_, Infallible>("fallback")));

            let response = router
                .serve(ServiceInput::new(std::io::Cursor::new(vec![4])))
                .await
                .unwrap();
            assert_eq!("fallback", response);
        }
    }

    /// A test stream that yields scripted chunks (one per read), then either
    /// EOFs or idles forever (pending) — modelling a peer that sends a prefix
    /// and then either closes or stays connected without sending more.
    struct ScriptedReader {
        chunks: VecDeque<&'static [u8]>,
        idle_after: bool,
    }

    impl ScriptedReader {
        fn new(chunks: impl IntoIterator<Item = &'static [u8]>, idle_after: bool) -> Self {
            Self {
                chunks: chunks.into_iter().collect(),
                idle_after,
            }
        }
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(chunk) = self.chunks.pop_front() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.chunks.push_front(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            } else if self.idle_after {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    impl AsyncWrite for ScriptedReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}
