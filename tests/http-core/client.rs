#![deny(warnings)]
#![warn(rust_2018_idioms)]

use std::{
    convert::Infallible,
    fmt,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    pin::Pin,
    thread,
    time::Duration,
};

use futures_channel::oneshot;
use rama::{
    ServiceInput,
    bytes::{BufMut, Bytes, BytesMut},
    extensions::{Extension, ExtensionsRef},
    futures::future::{self, FutureExt, TryFuture, TryFutureExt, poll_fn},
    http::{
        Method, Request, StatusCode, StreamingBody, Version,
        body::util::{BodyExt, StreamBody},
        core::body::Frame,
        header::{HeaderMap, HeaderName, HeaderValue},
    },
    net::{stream::Socket, uri::Uri},
};
use rama_net::address::SocketAddress;
use tokio::net::TcpStream;

use super::{support, support::trailers::StreamBodyWithTrailers};

fn s(buf: &[u8]) -> &str {
    std::str::from_utf8(buf).expect("from_utf8")
}

// Accumulate frames by hand (rather than via `BodyExt::collect`) so the body's
// native error type is preserved — these helpers feed `TryFuture` chains that
// unify on it.
async fn concat<B>(b: B) -> Result<Bytes, B::Error>
where
    B: StreamingBody,
{
    let mut b = std::pin::pin!(b);
    let mut acc = BytesMut::new();
    while let Some(frame) = poll_fn(|cx| b.as_mut().poll_frame(cx)).await {
        if let Ok(data) = frame?.into_data() {
            acc.put(data);
        }
    }
    Ok(acc.freeze())
}

async fn concat_with_trailers<B>(b: B) -> Result<(Bytes, Option<HeaderMap>), B::Error>
where
    B: StreamingBody,
{
    let mut b = std::pin::pin!(b);
    let mut acc = BytesMut::new();
    let mut trailers: Option<HeaderMap> = None;
    while let Some(frame) = poll_fn(|cx| b.as_mut().poll_frame(cx)).await {
        match frame?.into_data() {
            Ok(data) => acc.put(data),
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    match &mut trailers {
                        Some(existing) => existing.extend(t),
                        None => trailers = Some(t),
                    }
                }
            }
        }
    }
    Ok((acc.freeze(), trailers))
}

async fn tcp_connect(addr: &SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect(*addr).await
}

#[derive(Clone, Debug, Extension)]
struct HttpInfo {
    remote_addr: SocketAddress,
}

#[derive(Debug)]
enum Error {
    Io(std::io::Error),
    Core(rama::http::core::Error),
    AbsoluteUriRequired,
    UnsupportedVersion,
}

impl Error {
    fn is_incomplete_message(&self) -> bool {
        match self {
            Self::Core(err) => err.is_incomplete_message(),
            Self::AbsoluteUriRequired | Self::Io(_) | Self::UnsupportedVersion => false,
        }
    }

    fn is_parse(&self) -> bool {
        match self {
            Self::Core(err) => err.is_parse(),
            Self::AbsoluteUriRequired | Self::Io(_) | Self::UnsupportedVersion => false,
        }
    }

    fn is_parse_too_large(&self) -> bool {
        match self {
            Self::Core(err) => err.is_parse_too_large(),
            Self::AbsoluteUriRequired | Self::Io(_) | Self::UnsupportedVersion => false,
        }
    }

    fn is_parse_status(&self) -> bool {
        match self {
            Self::Core(err) => err.is_parse_status(),
            Self::AbsoluteUriRequired | Self::Io(_) | Self::UnsupportedVersion => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(fmt),
            Self::Core(err) => err.fmt(fmt),
            Self::AbsoluteUriRequired => write!(fmt, "client requires absolute-form URIs"),
            Self::UnsupportedVersion => write!(fmt, "request has unsupported HTTP version"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rama::http::core::Error> for Error {
    fn from(err: rama::http::core::Error) -> Self {
        Self::Core(err)
    }
}

macro_rules! test {
    (
        name: $name:ident,
        server:
            expected: $server_expected:expr,
            reply: $server_reply:expr,
        client:
            $(options: {$(
                $c_opt_prop:ident: $c_opt_val:tt,
            )*},)?
            request: {$(
                $c_req_prop:ident: $c_req_val:tt,
            )*},

            response:
                status: $client_status:ident,
                headers: { $($response_header_name:expr => $response_header_val:expr,)* },
                body: $response_body:expr,
                $(trailers: {$(
                    $response_trailer_name:expr => $response_trailer_val:expr,
                )*},)?
    ) => (
        #[test]
        fn $name() {
            let rt = support::runtime();

            let res = test! {
                INNER;
                name: $name,
                runtime: &rt,
                server:
                    expected: $server_expected,
                    reply: $server_reply,
                client:
                    $(options: {$(
                        $c_opt_prop: $c_opt_val,
                    )*},)?
                    request: {$(
                        $c_req_prop: $c_req_val,
                    )*},
            }.expect("test");


            assert_eq!(res.status(), StatusCode::$client_status);
            $(
                assert_eq!(
                    res
                        .headers()
                        .get($response_header_name)
                        .expect(concat!("response header '", stringify!($response_header_name), "'")),
                    $response_header_val,
                    "response header '{}'",
                    stringify!($response_header_name),
                );
            )*

            let (body, _trailers) = rt.block_on(concat_with_trailers(res))
                .expect("body concat wait");

            let expected_res_body = Option::<&[u8]>::from($response_body)
                .unwrap_or_default();
            assert_eq!(body.as_ref(), expected_res_body);

            $($(
                assert_eq!(
                    _trailers.as_ref().expect("trailers is None")
                        .get($response_trailer_name)
                        .expect(concat!("trailer header '", stringify!($response_trailer_name), "'")),
                    $response_trailer_val,
                    "trailer '{}'",
                    stringify!($response_trailer_name),
                );
            )*)?
        }
    );
    (
        name: $name:ident,
        server:
            expected: $server_expected:expr,
            reply: $server_reply:expr,
        client:
            request: {$(
                $c_req_prop:ident: $c_req_val:tt,
            )*},

            error: $err:expr,
    ) => (
        #[test]
        fn $name() {
            let rt = support::runtime();

            let err: Error = test! {
                INNER;
                name: $name,
                runtime: &rt,
                server:
                    expected: $server_expected,
                    reply: $server_reply,
                client:
                    request: {$(
                        $c_req_prop: $c_req_val,
                    )*},
            }.unwrap_err();

            fn infer_closure<F: FnOnce(&Error) -> bool>(f: F) -> F { f }

            let closure = infer_closure($err);
            if !closure(&err) {
                panic!("expected error, unexpected variant: {:?}", err);
            }
        }
    );

    (
        INNER;
        name: $name:ident,
        runtime: $runtime:expr,
        server:
            expected: $server_expected:expr,
            reply: $server_reply:expr,
        client:
            $(options: {$(
                $c_opt_prop:ident: $c_opt_val:tt,
            )*},)?
            request: {$(
                $c_req_prop:ident: $c_req_val:tt,
            )*},
    ) => ({
        let server = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = server.local_addr().expect("local_addr");
        let rt = $runtime;

        #[allow(unused_assignments, unused_mut)]
        let mut body = BodyExt::boxed(rama::http::body::util::Empty::<rama_core::bytes::Bytes>::new());
        let mut req_builder = Request::builder();
        $(
            test!(@client_request; req_builder, body, addr, $c_req_prop: $c_req_val);
        )*
        let mut req = req_builder
            .body(body)
            .expect("request builder");

        let res = async move {
            // Wrapper around hyper::client::conn::Builder with set_host field to mimic
            // rama_http_core::client::Builder.
            struct Builder {
                inner: rama::http::core::client::conn::http1::Builder,
                set_host: bool,
                http09_responses: bool,
            }

            impl Builder {
                fn new() -> Self {
                    Self {
                        inner: rama::http::core::client::conn::http1::Builder::new(),
                        set_host: true,
                        http09_responses: false,
                    }
                }

                rama_utils::macros::generate_set_and_with! {
                    #[allow(unused)]
                    fn host(mut self, val: bool) -> Self {
                        self.set_host = val;
                        self
                    }
                }

                rama_utils::macros::generate_set_and_with! {
                    #[allow(unused)]
                    fn http09_responses(mut self, val: bool) -> Self {
                        self.http09_responses = val;
                        self.inner.set_http09_responses(val);
                        self
                    }
                }
            }

            impl std::ops::Deref for Builder {
                type Target = rama::http::core::client::conn::http1::Builder;

                fn deref(&self) -> &Self::Target {
                    &self.inner
                }
            }

            impl std::ops::DerefMut for Builder {
                fn deref_mut(&mut self) -> &mut Self::Target {
                    &mut self.inner
                }
            }

            #[allow(unused_mut)]
            let mut builder = Builder::new();
            $(builder$(.$c_opt_prop($c_opt_val))*;)?


            if req.version() == Version::HTTP_09 && !builder.http09_responses {
                return Err(Error::UnsupportedVersion);
            }

            if req.version() == Version::HTTP_2 {
                return Err(Error::UnsupportedVersion);
            }

            let host = req.uri().host().ok_or(Error::AbsoluteUriRequired)?;
            let port = req.uri().port_u16().unwrap_or(80);

            let stream = TcpStream::connect(format!("{}:{}", host, port)).await?;
            let stream = ServiceInput::new(stream);

            let extra = HttpInfo {
                remote_addr: stream.peer_addr().unwrap(),
            };

            if builder.set_host {
                let host = req.uri().host().expect("no host in uri");
                let port = req.uri().port_u16().expect("no port in uri");

                let host = format!("{}:{}", host, port);

                req.headers_mut().append("Host", HeaderValue::try_from(host).unwrap());
            }

            let (mut sender, conn) = builder.handshake(stream).await?;

            tokio::task::spawn(async move {
                if let Err(err) = conn.await {
                    panic!("{}", err);
                }
            });

            let new_uri = if req.method() == Method::CONNECT {
                // authority-form (host:port) request-target for CONNECT
                req.uri().as_authority_form().unwrap()
            } else {
                // origin-form (path + query only) request-target
                req.uri().clone().without_scheme().without_authority().without_fragment()
            };
            *req.uri_mut() = new_uri;

            let resp = sender.send_request(req).await?;

            resp.extensions().insert(extra);
            Ok(resp)
        };

        let (tx, rx) = oneshot::channel();

        let thread = thread::Builder::new()
            .name(format!("tcp-server<{}>", stringify!($name)));
        thread.spawn(move || {
            let mut inc = server.accept().expect("accept").0;
            inc.set_read_timeout(Some(Duration::from_secs(5))).expect("set_read_timeout");
            inc.set_write_timeout(Some(Duration::from_secs(5))).expect("set_write_timeout");
            let expected = format!($server_expected, addr=addr);
            let mut buf = [0; 4096];
            let mut n = 0;
            while n < buf.len() && n < expected.len() {
                n += match inc.read(&mut buf[n..]) {
                    Ok(n) => n,
                    Err(e) => panic!("failed to read request, partially read = {:?}, error: {}", s(&buf[..n]), e),
                };
            }
            assert_eq!(s(&buf[..n]), expected);

            inc.write_all($server_reply.as_ref()).expect("write_all");
            _ = tx.send(Ok::<_, Error>(()));
        }).expect("thread spawn");

        let rx = rx.expect("thread panicked");

        rt.block_on(future::try_join(res, rx).map_ok(|r| r.0)).map(move |resp| {
            // Always check that HttpConnector has set the "extra" info...
            let extra = resp
                .extensions()
                .get_ref::<HttpInfo>()
                .expect("HttpConnector should set HttpInfo");

            assert_eq!(extra.remote_addr, SocketAddress::from(addr), "HttpInfo should have server addr");

            resp
        })
    });

    (
        @client_request;
        $req_builder:ident,
        $body:ident,
        $addr:ident,
        $c_req_prop:ident: $c_req_val:tt
    ) => ({
        __client_req_prop!($req_builder, $body, $addr, $c_req_prop: $c_req_val)
    });
}

macro_rules! __client_req_prop {
    ($req_builder:ident, $body:ident, $addr:ident, headers: $map:tt) => {{ __client_req_header!($req_builder, $map) }};

    ($req_builder:ident, $body:ident, $addr:ident, method: $method:ident) => {{
        $req_builder = $req_builder.method(Method::$method);
    }};

    ($req_builder:ident, $body:ident, $addr:ident, version: $version:ident) => {{
        $req_builder = $req_builder.version(rama::http::Version::$version);
    }};

    ($req_builder:ident, $body:ident, $addr:ident, url: $url:expr) => {{
        let url = format!($url, addr = $addr);
        // authority-form (`host:port`, used by CONNECT request-targets) is not
        // accepted by `Uri::parse`, so fall back to the authority-form parser.
        let uri = Uri::parse(url.clone())
            .or_else(|_| Uri::parse_authority_form(url))
            .expect("parse request url");
        $req_builder = $req_builder.uri(uri);
    }};

    ($req_builder:ident, $body:ident, $addr:ident, body: $body_e:expr) => {{
        $body = BodyExt::boxed(rama::http::body::util::Full::from($body_e));
    }};

    ($req_builder:ident, $body:ident, $addr:ident, body_stream: $body_e:expr) => {{
        $body = BodyExt::boxed(StreamBody::new(rama::futures::TryStreamExt::map_ok(
            $body_e,
            Frame::data,
        )));
    }};

    ($req_builder:ident, $body:ident, $addr:ident, body_stream_with_trailers: $body_e:expr) => {{
        let (body, trailers) = $body_e;
        $body = BodyExt::boxed(StreamBodyWithTrailers::with_trailers(
            rama::futures::TryStreamExt::map_ok(body, Frame::data),
            trailers,
        ));
    }};
}

macro_rules! __client_req_header {
    ($req_builder:ident, { $($name:expr => $val:expr,)* }) => {{
        $(
        $req_builder = $req_builder.header($name, $val);
        )*
    }}
}

static REPLY_OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

test! {
    name: client_get,

    server:
        expected: "GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
        },
        response:
            status: OK,
            headers: {
                "Content-Length" => "0",
            },
            body: None,
}

test! {
    name: client_get_query,

    server:
        expected: "GET /foo?key=val HTTP/1.1\r\nHost: {addr}\r\n\r\n",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/foo?key=val#dont_send_me",
        },
        response:
            status: OK,
            headers: {
                "Content-Length" => "0",
            },
            body: None,
}

test! {
    name: client_get_req_body_implicitly_empty,

    server:
        expected: "GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            body: "", // not Body::empty
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_get_req_body_chunked,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            transfer-encoding: chunked\r\n\
            Host: {addr}\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "transfer-encoding" => "chunked",
            },
            body: "hello", // not Body::empty
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_transfer_encoding_repair,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            transfer-encoding: foo, chunked\r\n\
            Host: {addr}\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "transfer-encoding" => "foo",
            },
            body: "hello", // not Body::empty
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_get_req_body_chunked_http10,

    server:
        expected: "\
            GET / HTTP/1.0\r\n\
            Host: {addr}\r\n\
            content-length: 5\r\n\
            \r\n\
            hello\
            ",
        reply: "HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "transfer-encoding" => "chunked",
            },
            version: HTTP_10,
            body: "hello",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_get_req_body_chunked_with_trailer,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            Trailer: value\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
        },
        response:
            status: OK,
            headers: {},
            body: &b"hello"[..],
}

test! {
    name: client_get_req_body_chunked_with_multiple_trailers,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            Trailer: value\r\n\
            another-trainer: another-value\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
        },
        response:
            status: OK,
            headers: {},
            body: &b"hello"[..],
}

test! {
    name: client_post_req_body_chunked_with_trailer,

    server:
        expected: "\
            POST / HTTP/1.1\r\n\
            trailer: chunky-trailer\r\n\
            Host: {addr}\r\n\
            transfer-encoding: chunked\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            chunky-trailer: header data\r\n\
            \r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: POST,
            url: "http://{addr}/",
            headers: {
                "trailer" => "chunky-trailer",
            },
            body_stream_with_trailers: (
                (rama::futures::stream::once(async { Ok::<_, Infallible>(Bytes::from("hello"))})),
                HeaderMap::from_iter(vec![(
                    HeaderName::from_static("chunky-trailer"),
                    HeaderValue::from_static("header data")
                )].into_iter())),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

// Each line keeps its spelling, with the first letter of every word uppercased; trailers keep
// their order, a repeated name split by others included.
test! {
    name: client_post_req_body_chunked_with_trailer_titlecase,

    server:
        expected: "\
            POST / HTTP/1.1\r\n\
            Trailer: chunky-Trailer, x-zeta\r\n\
            X-MIxEd-Case: 1\r\n\
            Host: {addr}\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            Chunky-Trailer: header data\r\n\
            X-Zeta: 1\r\n\
            Foo: bar\r\n\
            X-ZETA: 2\r\n\
            \r\n\
            ",
        reply: REPLY_OK,

    client:
        options: {
            set_title_case_headers: true,
        },
        request: {
            method: POST,
            url: "http://{addr}/",
            headers: {
                "Trailer" => "chunky-Trailer, x-zeta",
                "x-mIxEd-case" => "1",
            },
            body_stream_with_trailers: (
                (rama::futures::stream::once(async { Ok::<_, Infallible>(Bytes::from("hello"))})),
                HeaderMap::from_iter([
                    ("chunky-trailer", "header data"),
                    ("X-zeta", "1"),
                    // Invalid trailer field that should not be sent
                    ("Host", "www.example.com"),
                    // Not declared in `Trailer`, still sent: declaring is only a SHOULD
                    ("foo", "bar"),
                    ("x-ZETA", "2"),
                ].map(|(name, value)| {
                    (HeaderName::from_static(name), HeaderValue::from_static(value))
                }))),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_res_body_chunked_with_trailer,

    server:
        expected: "GET / HTTP/1.1\r\nte: trailers\r\nHost: {addr}\r\n\r\n",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            transfer-encoding: chunked\r\n\
            trailer: chunky-trailer\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            chunky-trailer: header data\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "te" => "trailers",
            },
        },
        response:
            status: OK,
            headers: {
                "Transfer-Encoding" => "chunked",
            },
            body: &b"hello"[..],
            trailers: {
                "chunky-trailer" => "header data",
            },
}

test! {
    name: client_res_body_chunked_with_trailer_titlecase,

    server:
        expected: "GET / HTTP/1.1\r\nte: trailers\r\nHost: {addr}\r\n\r\n",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            transfer-encoding: chunked\r\n\
            trailer: Chunky-Trailer\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            chunky-trailer: header data\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "te" => "trailers",
            },
        },
        response:
            status: OK,
            headers: {
                "Transfer-Encoding" => "chunked",
            },
            body: &b"hello"[..],
            trailers: {
                "chunky-trailer" => "header data",
            },
}

test! {
    name: client_res_body_chunked_with_pathological_trailers,

    server:
        expected: "GET / HTTP/1.1\r\nte: trailers\r\nHost: {addr}\r\n\r\n",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            transfer-encoding: chunked\r\n\
            trailer: chunky-trailer1, chunky-trailer2, chunky-trailer3, chunky-trailer4, chunky-trailer5\r\n\
            \r\n\
            5\r\n\
            hello\r\n\
            0\r\n\
            chunky-trailer1: header data1\r\n\
            chunky-trailer2: header data2\r\n\
            chunky-trailer3: header data3\r\n\
            chunky-trailer4: header data4\r\n\
            chunky-trailer5: header data5\r\n\
            sneaky-trailer: not in trailer header\r\n\
            transfer-encoding: chunked\r\n\
            Content-Length: 5\r\n\
            trailer: foo\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "te" => "trailers",
            },
        },
        response:
            status: OK,
            headers: {
                "Transfer-Encoding" => "chunked",
            },
            body: &b"hello"[..],
            // RFC 9110 §6.5.1: framing/control fields MUST NOT appear in
            // trailers. `decode_trailers` drops them so they cannot be
            // smuggled past a downstream peer that merges trailers into
            // the header section. `sneaky-trailer` is not in the Trailer
            // header but is otherwise a legal trailer name and is kept.
            trailers: {
                "chunky-trailer1" => "header data1",
                "chunky-trailer2" => "header data2",
                "chunky-trailer3" => "header data3",
                "chunky-trailer4" => "header data4",
                "chunky-trailer5" => "header data5",
                "sneaky-trailer" => "not in trailer header",
            },
}

test! {
    name: client_get_req_body_sized,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Content-Length: 5\r\n\
            Host: {addr}\r\n\
            \r\n\
            hello\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "Content-Length" => "5",
            },
            // use a "stream" (where Body doesn't know length) with a
            // content-length header
            body_stream: (rama::futures::stream::once(async {
                Ok::<_, Infallible>(Bytes::from("hello"))
            })),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_get_req_body_unknown,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            // steam means we don't know the content-length,
            // but we're wrapping a non-empty stream.
            //
            // But since the headers cannot tell us, and the method typically
            // doesn't have a body, the body must be ignored.
            body_stream: (rama::futures::stream::once(async {
                Ok::<_, Infallible>(Bytes::from("hello"))
            })),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_get_req_body_unknown_http10,

    server:
        expected: "\
            GET / HTTP/1.0\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "transfer-encoding" => "chunked",
            },
            version: HTTP_10,
            // steam means we don't know the content-length,
            // but we're wrapping a non-empty stream.
            //
            // But since the headers cannot tell us, the body must be ignored.
            body_stream: (rama::futures::stream::once(async {
                Ok::<_, Infallible>(Bytes::from("hello"))
            })),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_post_sized,

    server:
        expected: "\
            POST /length HTTP/1.1\r\n\
            Content-Length: 7\r\n\
            Host: {addr}\r\n\
            \r\n\
            foo bar\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: POST,
            url: "http://{addr}/length",
            headers: {
                "Content-Length" => "7",
            },
            body: "foo bar",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_post_chunked,

    server:
        expected: "\
            POST /chunks HTTP/1.1\r\n\
            Transfer-Encoding: chunked\r\n\
            Host: {addr}\r\n\
            \r\n\
            B\r\n\
            foo bar baz\r\n\
            0\r\n\r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: POST,
            url: "http://{addr}/chunks",
            headers: {
                "Transfer-Encoding" => "chunked",
            },
            body: "foo bar baz",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_post_unknown,

    server:
        expected: "\
            POST /chunks HTTP/1.1\r\n\
            Host: {addr}\r\n\
            transfer-encoding: chunked\r\n\
            \r\n\
            B\r\n\
            foo bar baz\r\n\
            0\r\n\r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: POST,
            url: "http://{addr}/chunks",
            // use a stream to "hide" that the full amount is known
            body_stream: (rama::futures::stream::once(async {
                Ok::<_, Infallible>(Bytes::from("foo bar baz"))
            })),
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_post_empty,

    server:
        expected: "\
            POST /empty HTTP/1.1\r\n\
            Content-Length: 0\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: POST,
            url: "http://{addr}/empty",
            headers: {
                "Content-Length" => "0",
            },
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_head_ignores_body,

    server:
        expected: "\
            HEAD /head HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            content-Length: 11\r\n\
            \r\n\
            Hello World\
            ",

    client:
        request: {
            method: HEAD,
            url: "http://{addr}/head",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_response_transfer_encoding_not_chunked,

    server:
        expected: "\
            GET /te-not-chunked HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            transfer-encoding: yolo\r\n\
            \r\n\
            hallo\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/te-not-chunked",
        },
        response:
            status: OK,
            headers: {
                "transfer-encoding" => "yolo",
            },
            body: &b"hallo"[..],
}

test! {
    name: client_pipeline_responses_extra,

    server:
        expected: "\
            GET /pipe HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            \r\n\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/pipe",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_requires_absolute_uri,

    server:
        expected: "won't get here {addr}",
        reply: "won't reply",

    client:
        request: {
            method: GET,
            url: "/relative-{addr}",
        },
        error: |err| err.to_string() == "client requires absolute-form URIs",
}

test! {
    name: client_error_unexpected_eof,

    server:
        expected: "\
            GET /err HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            ", // unexpected eof before double CRLF

    client:
        request: {
            method: GET,
            url: "http://{addr}/err",
        },
        error: |err| err.is_incomplete_message(),
}

test! {
    name: client_error_parse_version,

    server:
        expected: "\
            GET /err HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HEAT/1.1 200 OK\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/err",
        },
        // should get a Parse(Version) error
        error: |err| err.is_parse(),

}

test! {
    name: client_error_parse_too_large,

    server:
        expected: "\
            GET /err HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: {
            let long_header = "A".repeat(500_000);
            format!("\
                HTTP/1.1 200 OK\r\n\
                {long_header}: {long_header}\r\n\
                \r\n\
                ",
            )
        },

    client:
        request: {
            method: GET,
            url: "http://{addr}/err",
        },
        // should get a Parse(TooLarge) error
        error: |err| err.is_parse() && err.is_parse_too_large(),

}

test! {
    name: client_error_parse_status_out_of_range,

    server:
        expected: "\
            GET /err HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 001 OK\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/err",
        },
        // should get a Parse(Status) error
        error: |err| err.is_parse() && err.is_parse_status(),
}

test! {
    name: client_error_parse_status_syntactically_invalid,

    server:
        expected: "\
            GET /err HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 1 OK\r\n\
            \r\n\
            ",

    client:
        request: {
            method: GET,
            url: "http://{addr}/err",
        },
        // should get a Parse(Status) error
        error: |err| err.is_parse() && err.is_parse_status(),
}

test! {
    name: client_100_continue,

    server:
        expected: "\
            POST /continue HTTP/1.1\r\n\
            Content-Length: 7\r\n\
            Host: {addr}\r\n\
            \r\n\
            foo bar\
            ",
        reply: "\
            HTTP/1.1 100 Continue\r\n\
            \r\n\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            \r\n\
            ",

    client:
        request: {
            method: POST,
            url: "http://{addr}/continue",
            headers: {
                "Content-Length" => "7",
            },
            body: "foo bar",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_connect_method,

    server:
        expected: "\
            CONNECT {addr} HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            \r\n\
            ",

    client:
        request: {
            method: CONNECT,
            url: "{addr}",
        },
        response:
            status: OK,
            headers: {},
            body: None,

}

test! {
    name: client_connect_method_with_absolute_uri,

    server:
        expected: "\
            CONNECT {addr} HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            \r\n\
            ",

    client:
        request: {
            method: CONNECT,
            url: "http://{addr}",
        },
        response:
            status: OK,
            headers: {},
            body: None,

}

test! {
    name: client_set_host_false,

    server:
        // {addr} is here because format! requires it to exist in the string
        expected: "\
            GET /no-host/{addr} HTTP/1.1\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            \r\n\
            ",

    client:
        options: {
            set_host: false,
        },
        request: {
            method: GET,
            url: "http://{addr}/no-host/{addr}",
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_set_http1_title_case_headers,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            X-Test-Header: test\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            \r\n\
            ",

    client:
        options: {
            set_title_case_headers: true,
        },
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "X-Test-Header" => "test",
            },
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

test! {
    name: client_h1_rejects_http2,

    server:
        expected: "won't get here {addr}",
        reply: "won't reply",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            version: HTTP_2,
        },
        error: |err| err.to_string() == "request has unsupported HTTP version",
}

test! {
    name: client_always_rejects_http09,

    server:
        expected: "won't get here {addr}",
        reply: "won't reply",

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            version: HTTP_09,
        },
        error: |err| err.to_string() == "request has unsupported HTTP version",
}

test! {
    name: client_handles_contentlength_values_on_same_line,

    server:
        expected: "GET /foo HTTP/1.1\r\nHost: {addr}\r\n\r\n",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 3,3\r\n\
            Content-Length: 3,3\r\n\
            \r\n\
            abc\r\n",

    client:
        request: {
            method: GET,
            url: "http://{addr}/foo",
        },
        response:
            status: OK,
            headers: {
            },
            body: &b"abc"[..],
}

test! {
    name: client_allows_http09_when_requested,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "Mmmmh, baguettes.",

    client:
        options: {
            set_http09_responses: true,
        },
        request: {
            method: GET,
            url: "http://{addr}/",
        },
        response:
            status: OK,
            headers: {},
            body: &b"Mmmmh, baguettes."[..],
}

test! {
    name: client_obs_fold_headers,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: "\
            HTTP/1.1 200 OK\r\n\
            Content-Length: 0\r\n\
            Fold: just\r\n some\r\n\t folding\r\n\
            \r\n\
            ",

    client:
        options: {
            set_allow_obsolete_multiline_headers_in_responses: true,
        },
        request: {
            method: GET,
            url: "http://{addr}/",
        },
        response:
            status: OK,
            headers: {
                "fold" => "just some folding",
            },
            body: None,
}

// Closing the connection must keep the hop-by-hop fields the request nominates.
test! {
    name: client_hop_by_hop_headers,

    server:
        expected: "\
            GET / HTTP/1.1\r\n\
            connection: close, x-hop\r\n\
            x-hop: ...\r\n\
            Host: {addr}\r\n\
            \r\n\
            ",
        reply: REPLY_OK,

    client:
        request: {
            method: GET,
            url: "http://{addr}/",
            headers: {
                "connection" => "close, x-hop",
                "x-hop" => "...",
            },
        },
        response:
            status: OK,
            headers: {},
            body: None,
}

mod conn {
    use std::{
        assert_matches,
        convert::Infallible,
        error::Error as _,
        io::{self, Read, Write},
        net::{SocketAddr, TcpListener},
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        thread,
        time::Duration,
    };

    use futures_channel::{mpsc, oneshot};
    use rama::{
        ServiceInput,
        bytes::{Buf, Bytes},
        error::BoxError,
        extensions::{Extensions, ExtensionsRef},
        futures::{
            future::{self, FutureExt, TryFutureExt, poll_fn},
            stream::iter,
        },
        graceful::WeakScope,
        http::{
            Method, Request, Response, StatusCode, Version,
            body::util::{BodyExt, Empty, StreamBody},
            core::{body::Frame, client::conn, server::conn::http2, service::RamaHttpService},
            proto::ext::Protocol,
        },
        io::AbortIo,
        net::uri::Uri,
        service::service_fn,
    };
    use rama_http::{
        Body, StreamingBody,
        body::{
            SizeHint,
            util::{Full, combinators::BoxBody},
        },
        header::{HeaderMap, HeaderName, HeaderValue},
        proto::h1::ext::{ReasonPhrase, informational::OnInformational},
    };
    use rama_http_core::h2::{Error as H2Error, Reason, server::handshake as h2_handshake};
    use rama_net::{
        address::{HostWithPort, ProxyAddress, ProxyProtocol},
        client::EstablishedProxyRoute,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf},
        net::{TcpListener as TkTcpListener, TcpStream},
        task::spawn,
        time::timeout,
    };

    use super::{FutureExpectMsgExt, concat, s, support, tcp_connect};

    fn setup_duplex_test_server() -> (DuplexStream, DuplexStream, SocketAddr) {
        use std::net::{IpAddr, Ipv6Addr};

        const BUF_SIZE: usize = 1024;
        let (ioa, iob) = tokio::io::duplex(BUF_SIZE);

        /// A test address inside the 'documentation' address range.
        /// See: <https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml>
        const TEST_ADDR: IpAddr = IpAddr::V6(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1));
        const TEST_SOCKET: SocketAddr = SocketAddr::new(TEST_ADDR, 8080);

        (ioa, iob, TEST_SOCKET)
    }

    async fn setup_tk_test_server() -> (TkTcpListener, SocketAddr) {
        let listener = TkTcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    fn setup_std_test_server() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    #[tokio::test]
    async fn get() {
        let (client_io, mut server_io, _addr) = setup_duplex_test_server();

        let server = async move {
            let mut buf = [0; 4096];
            let n = server_io.read(&mut buf).await.expect("read 1");

            // Notably:
            // - Just a path, since just a path was set
            // - No host, since no host was set
            let expected = "GET /a HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };

        let client = async move {
            let io = ServiceInput::new(client_io);
            let (mut client, conn) = conn::http1::handshake(io).await.expect("handshake");

            tokio::task::spawn(async move {
                conn.await.expect("http conn");
            });

            let req = Request::builder()
                .uri("/a")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let mut res = client.send_request(req).await.expect("send_request");
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            assert!(res.body_mut().frame().await.is_none());
        };

        future::join(server, client).await;
    }

    /// The request head a client sends for `lines`, each name sent with its own spelling.
    async fn sent_head(lines: &[(&'static str, &'static str)]) -> Box<str> {
        let (client_io, mut server_io, _addr) = setup_duplex_test_server();

        let server = async move {
            let mut buf = [0; 4096];
            let n = server_io.read(&mut buf).await.expect("read 1");
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            Box::<str>::from(s(&buf[..n]))
        };

        let mut req = Request::builder()
            .uri("http://example.test/a")
            .body(Empty::<Bytes>::new())
            .unwrap();
        for (name, value) in lines {
            req.headers_mut().append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        let client = async move {
            let (mut client, conn) = conn::http1::handshake(ServiceInput::new(client_io))
                .await
                .expect("handshake");
            tokio::task::spawn(async move {
                conn.await.expect("http conn");
            });
            let res = client.send_request(req).await.expect("send_request");
            assert_eq!(res.status(), StatusCode::OK);
        };

        future::join(server, client).await.0
    }

    // A nominated Host would be stripped by the next intermediary, so it is never sent nominated.
    #[tokio::test]
    async fn host_is_never_sent_as_a_connection_option() {
        for (lines, expected) in [
            (
                &[
                    ("Host", "example.test"),
                    ("Connection", "Host"),
                    ("X-End", "1"),
                ][..],
                "GET /a HTTP/1.1\r\nHost: example.test\r\nX-End: 1\r\n\r\n",
            ),
            (
                &[("Connection", "keep-alive, Host"), ("Host", "example.test")],
                "GET /a HTTP/1.1\r\nConnection: keep-alive\r\nHost: example.test\r\n\r\n",
            ),
            (
                &[
                    ("Connection", "keep-alive"),
                    ("Host", "example.test"),
                    ("CONNECTION", "HOST"),
                    ("X-End", "1"),
                ],
                "GET /a HTTP/1.1\r\nConnection: keep-alive\r\nHost: example.test\r\nX-End: 1\r\n\r\n",
            ),
            (
                &[
                    ("connection", "Keep-Alive"),
                    ("Host", "example.test"),
                    ("Connection", "Host , X-Hop"),
                    ("X-Hop", "1"),
                ],
                "GET /a HTTP/1.1\r\nconnection: Keep-Alive\r\nHost: example.test\r\nConnection: X-Hop\r\nX-Hop: 1\r\n\r\n",
            ),
            (
                &[
                    ("Connection", "Host"),
                    ("Host", "example.test"),
                    ("X-Mid", "1"),
                    ("connection", "keep-alive"),
                    ("X-End", "1"),
                ],
                "GET /a HTTP/1.1\r\nHost: example.test\r\nX-Mid: 1\r\nconnection: keep-alive\r\nX-End: 1\r\n\r\n",
            ),
            (
                &[
                    ("Connection", "keep-alive, X-Hop"),
                    ("Host", "example.test"),
                    ("X-Hop", "1"),
                ],
                "GET /a HTTP/1.1\r\nConnection: keep-alive, X-Hop\r\nHost: example.test\r\nX-Hop: 1\r\n\r\n",
            ),
        ] {
            assert_eq!(&*sent_head(lines).await, expected, "{lines:?}");
        }
    }

    #[tokio::test]
    async fn get_custom_reason_phrase() {
        let (listener, addr) = setup_tk_test_server().await;

        let server = async move {
            let mut sock = listener.accept().await.unwrap().0;
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).await.expect("read 1");

            // Notably:
            // - Just a path, since just a path was set
            // - No host, since no host was set
            let expected = "GET /a HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            sock.write_all(b"HTTP/1.1 200 Alright\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };

        let client = async move {
            let tcp = tcp_connect(&addr).await.expect("connect");
            let tcp = ServiceInput::new(tcp);
            let (mut client, conn) = conn::http1::handshake(tcp).await.expect("handshake");

            tokio::task::spawn(async move {
                conn.await.expect("http conn");
            });

            let req = Request::builder()
                .uri("/a")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let mut res = client.send_request(req).await.expect("send_request");
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            assert_eq!(
                res.extensions()
                    .get_ref::<ReasonPhrase>()
                    .expect("custom reason phrase is present")
                    .as_bytes(),
                &b"Alright"[..]
            );
            assert_eq!(res.headers().len(), 1);
            assert_eq!(
                res.headers()
                    .get(rama::http::header::CONTENT_LENGTH)
                    .unwrap(),
                "0"
            );
            assert!(res.body_mut().frame().await.is_none());
        };

        future::join(server, client).await;
    }

    #[test]
    fn incoming_content_length() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).expect("read 1");

            let expected = "GET / HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .unwrap();
            _ = tx1.send(());
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = rt.block_on(conn::http1::handshake(tcp)).unwrap();

        rt.spawn(conn.map_err(|e| panic!("conn error: {e}")).map(drop));

        let req = Request::builder()
            .uri("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res = client.send_request(req).and_then(move |mut res| {
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            assert_eq!(res.body().size_hint().exact(), Some(5));
            assert!(!res.body().is_end_stream());
            poll_fn(move |ctx| Pin::new(res.body_mut()).poll_frame(ctx)).map(Option::unwrap)
        });

        let rx = rx1.expect("thread panicked");
        let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
        let chunk = rt.block_on(future::join(res, rx).map(|r| r.0)).unwrap();
        assert_eq!(chunk.data_ref().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn dropped_conn_sends_incomplete_body_error() {
        let (listener, addr) = setup_tk_test_server().await;
        let (release_tx, release_rx) = oneshot::channel();

        let server = async move {
            let mut sock = listener.accept().await.unwrap().0;
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).await.expect("read 1");

            let expected = "GET / HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                .await
                .unwrap();

            release_rx.await.expect("release server");
        };

        let client = async move {
            let tcp = tcp_connect(&addr).await.expect("connect");
            let tcp = ServiceInput::new(tcp);

            let (mut client, conn) = conn::http1::handshake(tcp).await.expect("handshake");

            let conn = tokio::task::spawn(async move {
                conn.await.expect("http conn");
            });

            let req = Request::builder()
                .uri("/")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let mut res = client.send_request(req).await.expect("send_request");
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.body().size_hint().exact(), Some(5));
            assert!(!res.body().is_end_stream());

            conn.abort();
            let err = conn.await.expect_err("conn task should be aborted");
            assert!(err.is_cancelled(), "{err:?}");

            let err = res
                .body_mut()
                .frame()
                .await
                .expect("body frame")
                .unwrap_err();
            assert!(err.is_incomplete_message(), "{err:?}");

            release_tx.send(()).expect("release server");
        };

        future::join(server, client).await;
    }

    #[test]
    fn aborted_body_isnt_completed() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx, rx) = oneshot::channel();
        let server = thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let expected = "POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n";
            let mut buf = vec![0; expected.len()];
            sock.read_exact(&mut buf).expect("read 1");
            assert_eq!(s(&buf), expected);

            _ = tx.send(());

            assert_eq!(sock.read(&mut buf).expect("read 2"), 0);
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = rt.block_on(conn::http1::handshake(tcp)).unwrap();

        rt.spawn(conn.map_err(|e| panic!("conn error: {e}")).map(drop));

        let (mut sender, recv) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(0);

        let sender = thread::spawn(move || {
            sender
                .try_send(Ok(Frame::data("hello".into())))
                .expect("try_send_data");
            support::runtime().block_on(rx).unwrap();

            // Aborts the body in an abnormal fashion.
            _ = sender.try_send(Err(Box::new(std::io::Error::other("body write aborted"))));
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/")
            .body(StreamBody::new(recv))
            .unwrap();
        let res = client.send_request(req);
        rt.block_on(res).unwrap_err();

        server.join().expect("server thread panicked");
        sender.join().expect("sender thread panicked");
    }

    #[test]
    fn uri_absolute_form() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).expect("read 1");

            // Notably:
            // - absolute-form on the wire, because the connection is explicitly
            //   identified as an established HTTP forward-proxy connection below.
            //   The h1 encoder owns the wire request-target (the h1 analog of
            //   `Pseudo::request`) and selects absolute-form so the proxy learns
            //   the origin.
            // - Still no Host header, since it wasn't set
            let expected = "GET http://rama.local/a HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            _ = tx1.send(());
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = rt.block_on(conn::http1::handshake(tcp)).unwrap();

        rt.spawn(conn.map_err(|e| panic!("conn error: {e}")).map(drop));

        let req = Request::builder()
            .uri("http://rama.local/a")
            .body(Empty::<Bytes>::new())
            .unwrap();
        // A low-level h1 client has no connector to publish the established
        // route, so its caller must supply that connection fact explicitly.
        req.extensions()
            .insert(EstablishedProxyRoute::Forward(ProxyAddress {
                address: HostWithPort::example_domain_http().into(),
                credential: None,
                protocol: ProxyProtocol::HTTP,
            }));

        let res = client.send_request(req).and_then(move |res| {
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            concat(res)
        });
        let rx = rx1.expect("thread panicked");
        let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
        rt.block_on(future::join(res, rx).map(|r| r.0)).unwrap();
    }

    #[test]
    fn http1_conn_coerces_http2_request() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).expect("read 1");

            // Not HTTP/2, nor panicked
            let expected = "GET /a HTTP/1.1\r\n\r\n";
            assert_eq!(s(&buf[..n]), expected);

            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            _ = tx1.send(());
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = rt.block_on(conn::http1::handshake(tcp)).unwrap();

        rt.spawn(conn.map_err(|e| panic!("conn error: {e}")).map(drop));

        let req = Request::builder()
            .uri("/a")
            .version(rama::http::Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .unwrap();

        let res = client.send_request(req).and_then(move |res| {
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            concat(res)
        });
        let rx = rx1.expect("thread panicked");
        let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
        rt.block_on(future::join(res, rx).map(|r| r.0)).unwrap();
    }

    #[tokio::test]
    async fn http1_conn_coerces_http2_request_with_a_streamed_body_to_chunked() {
        let (client_io, mut server_io, _addr) = setup_duplex_test_server();

        let server = async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(server_io.read_u8().await.expect("read head"));
            }
            // HTTP/1.1 framing, so the body of unknown length is chunked rather than dropped.
            assert_eq!(
                s(&head),
                "POST /a HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n"
            );
            let expected = "5\r\nhello\r\n0\r\n\r\n";
            let mut body = vec![0; expected.len()];
            server_io.read_exact(&mut body).await.expect("read body");
            assert_eq!(s(&body), expected);

            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };

        let client = async move {
            let io = ServiceInput::new(client_io);
            let (mut client, conn) = conn::http1::handshake(io).await.expect("handshake");

            spawn(async move {
                conn.await.expect("http conn");
            });

            let body = StreamBody::new(iter([Ok::<_, Infallible>(Frame::data(
                Bytes::from_static(b"hello"),
            ))]));
            let req = Request::builder()
                .method(Method::POST)
                .uri("/a")
                .version(Version::HTTP_2)
                .body(body)
                .unwrap();
            let res = client.send_request(req).await.expect("send_request");
            assert_eq!(res.status(), StatusCode::OK);
        };

        timeout(Duration::from_secs(5), future::join(server, client))
            .await
            .expect("request exchanged");
    }

    #[test]
    fn pipeline() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            _ = sock.read(&mut buf).expect("read 1");
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();

            _ = tx1.send(Ok::<_, ()>(()));
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = rt.block_on(conn::http1::handshake(tcp)).unwrap();

        rt.spawn(conn.map_err(|e| panic!("conn error: {e}")).map(drop));

        let req = Request::builder()
            .uri("/a")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res1 = client.send_request(req).and_then(move |res| {
            assert_eq!(res.status(), rama::http::StatusCode::OK);
            concat(res)
        });

        // pipelined request will hit NotReady, and thus should return an Error::Cancel
        let req = Request::builder()
            .uri("/b")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res2 = client.send_request(req).map(|result| {
            let err = result.expect_err("res2");
            assert!(err.is_canceled(), "err not canceled, {err:?}");
            Ok::<_, ()>(())
        });

        let rx = rx1.expect("thread panicked");
        let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
        rt.block_on(future::join3(res1, res2, rx).map(|r| r.0))
            .unwrap();
    }

    #[test]
    fn upgrade() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            _ = sock.read(&mut buf).expect("read 1");
            sock.write_all(
                b"\
                HTTP/1.1 101 Switching Protocols\r\n\
                Upgrade: foobar\r\n\
                \r\n\
                foobar=ready\
            ",
            )
            .unwrap();
            _ = tx1.send(());

            let n = sock.read(&mut buf).expect("read 2");
            assert_eq!(&buf[..n], b"foo=bar");
            sock.write_all(b"bar=foo").expect("write 2");
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();

        let io = DebugStream::new(tcp);

        let (mut client, mut conn) = rt.block_on(conn::http1::handshake(io)).unwrap();

        {
            let until_upgrade = poll_fn(|ctx| conn.poll_without_shutdown(ctx));

            let req = Request::builder()
                .uri("/a")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let res = client.send_request(req).and_then(move |res| {
                assert_eq!(res.status(), rama::http::StatusCode::SWITCHING_PROTOCOLS);
                assert_eq!(res.headers()["Upgrade"], "foobar");
                concat(res)
            });

            let rx = rx1.expect("thread panicked");
            let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
            rt.block_on(future::join3(until_upgrade, res, rx).map(|r| r.0))
                .unwrap();

            // should not be ready now
            rt.block_on(poll_fn(|ctx| {
                assert!(client.poll_ready(ctx).is_pending());
                Poll::Ready(Ok::<_, ()>(()))
            }))
            .unwrap();
        }

        let parts = conn.into_parts();
        let io = parts.io;
        let buf = parts.read_buf;

        assert_eq!(buf, b"foobar=ready"[..]);
        assert!(!io.shutdown_called, "upgrade shouldn't shutdown AsyncWrite");
        rt.block_on(poll_fn(|ctx| {
            let ready = client.poll_ready(ctx);
            assert_matches!(ready, Poll::Ready(Err(_)));
            ready
        }))
        .unwrap_err();

        let mut io = io.tcp;
        let mut vec = vec![];
        rt.block_on(io.write_all(b"foo=bar")).unwrap();
        rt.block_on(io.read_to_end(&mut vec)).unwrap();
        assert_eq!(vec, b"bar=foo");
    }

    #[test]
    fn connect_method() {
        let (server, addr) = setup_std_test_server();
        let rt = support::runtime();

        let (tx1, rx1) = oneshot::channel();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            _ = sock.read(&mut buf).expect("read 1");
            sock.write_all(
                b"\
                HTTP/1.1 200 OK\r\n\
                \r\n\
                foobar=ready\
            ",
            )
            .unwrap();
            _ = tx1.send(Ok::<_, ()>(()));

            let n = sock.read(&mut buf).expect("read 2");
            assert_eq!(&buf[..n], b"foo=bar", "sock read 2 bytes");
            sock.write_all(b"bar=foo").expect("write 2");
        });

        let tcp = rt.block_on(tcp_connect(&addr)).unwrap();

        let io = DebugStream::new(tcp);

        let (mut client, mut conn) = rt.block_on(conn::http1::handshake(io)).unwrap();

        {
            let until_tunneled = poll_fn(|ctx| conn.poll_without_shutdown(ctx));

            let req = Request::builder()
                .method("CONNECT")
                // CONNECT request-target is authority-form (`host:port`)
                .uri(Uri::parse_authority_form(addr.to_string()).unwrap())
                .body(Empty::<Bytes>::new())
                .unwrap();
            let res = client
                .send_request(req)
                .and_then(move |res| {
                    assert_eq!(res.status(), rama::http::StatusCode::OK);
                    concat(res)
                })
                .map_ok(|body| {
                    assert_eq!(body.as_ref(), b"");
                });

            let rx = rx1.expect("thread panicked");
            let rx = rx.then(|_| tokio::time::sleep(Duration::from_millis(200)));
            rt.block_on(future::join3(until_tunneled, res, rx).map(|r| r.0))
                .unwrap();

            // should not be ready now
            rt.block_on(poll_fn(|ctx| {
                assert!(client.poll_ready(ctx).is_pending());
                Poll::Ready(Ok::<_, ()>(()))
            }))
            .unwrap();
        }

        let parts = conn.into_parts();
        let io = parts.io;
        let buf = parts.read_buf;

        assert_eq!(buf, b"foobar=ready"[..]);
        assert!(!io.shutdown_called, "tunnel shouldn't shutdown AsyncWrite");

        rt.block_on(poll_fn(|ctx| {
            let ready = client.poll_ready(ctx);
            assert_matches!(ready, Poll::Ready(Err(_)));
            ready
        }))
        .unwrap_err();

        let mut io = io.tcp;
        let mut vec = vec![];
        rt.block_on(io.write_all(b"foo=bar")).unwrap();
        rt.block_on(io.read_to_end(&mut vec)).unwrap();
        assert_eq!(vec, b"bar=foo");
    }

    #[tokio::test]
    async fn client_100_then_http09() {
        let (server, addr) = setup_std_test_server();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            _ = sock.read(&mut buf).expect("read 1");
            sock.write_all(
                b"\
                    HTTP/1.1 100 Continue\r\n\
                    Content-Type: text/plain\r\n\
                    Server: BaseHTTP/0.6 Python/3.12.5\r\n\
                    Date: Mon, 16 Dec 2024 03:08:27 GMT\r\n\
                ",
            )
            .unwrap();
            // That it's separate writes is important to this test
            thread::sleep(Duration::from_millis(50));
            sock.write_all(
                b"\
                    \r\n\
                ",
            )
            .expect("write 2");
            thread::sleep(Duration::from_millis(50));
            sock.write_all(
                b"\
                    This is a sample text/plain document, without final headers.\
                    \n\n\
                ",
            )
            .expect("write 3");
        });

        let tcp = tcp_connect(&addr).await.unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = conn::http1::Builder::new()
            .with_http09_responses(true)
            .handshake(tcp)
            .await
            .unwrap();

        tokio::spawn(async move {
            _ = conn.await;
        });

        let req = Request::builder()
            .uri("/a")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let _res = client.send_request(req).await.expect("send_request");
    }

    #[tokio::test]
    async fn client_max_header_size() {
        for (long_header, accepted) in [(1000, false), (100, true)] {
            let (server, addr) = setup_std_test_server();

            thread::spawn(move || {
                let mut sock = server.accept().unwrap().0;
                let mut buf = [0; 1024];
                _ = sock.read(&mut buf).unwrap();
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Long: ")
                    .unwrap();
                sock.write_all(&vec![b'a'; long_header]).unwrap();
                sock.write_all(b"\r\n\r\n").unwrap();
            });

            let tcp = tcp_connect(&addr).await.unwrap();
            let tcp = ServiceInput::new(tcp);

            let (mut client, conn) = conn::http1::Builder::new()
                .with_max_header_size(512)
                .handshake(tcp)
                .await
                .unwrap();

            tokio::spawn(async move {
                _ = conn.await;
            });

            let req = Request::builder()
                .uri("/a")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let res = client.send_request(req).await;
            if accepted {
                assert_eq!(res.expect("send_request").status(), StatusCode::OK);
            } else {
                let err = res.expect_err("head too large");
                assert!(err.is_parse_too_large(), "{err:?}");
            }
        }
    }

    #[tokio::test]
    async fn client_on_informational_ext() {
        let (server, addr) = setup_std_test_server();

        thread::spawn(move || {
            let mut sock = server.accept().unwrap().0;
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            _ = sock.read(&mut buf).expect("read 1");
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
        });

        let tcp = tcp_connect(&addr).await.unwrap();
        let tcp = ServiceInput::new(tcp);

        let (mut client, conn) = conn::http1::handshake(tcp).await.unwrap();

        tokio::spawn(async move {
            _ = conn.await;
        });

        let req = Request::builder()
            .uri("/a")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let cnt = Arc::new(AtomicUsize::new(0));
        let cnt2 = cnt.clone();
        req.extensions().insert(OnInformational::new_fn(move |res| {
            assert_eq!(res.status(), 100);
            cnt2.fetch_add(1, Ordering::Relaxed);
        }));
        let _res = client.send_request(req).await.expect("send_request");
        assert_eq!(1, cnt.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_try_send_request() {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let (io_srv, io_cli) = tokio_test::io::Builder::new()
            .write(b"GET / HTTP/1.1\r\n\r\n")
            .read(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .build_with_handle();

        tokio::spawn(async move {
            let _io = io_cli;
            _ = done_rx.await;
        });

        // make polling fair by putting both in spawns
        tokio::spawn(async move {
            let io = io_srv;
            let io = ServiceInput::new(io);
            let (mut client, mut conn) = conn::http1::Builder::new()
                .handshake::<_, Empty<Bytes>>(io)
                .await
                .expect("http handshake");

            // get the conn ready
            assert!(
                future::poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll(cx)))
                    .await
                    .is_pending()
            );
            assert!(client.is_ready());

            // use the connection once
            let mut fut1 =
                std::pin::pin!(client.send_request(rama::http::Request::new(Empty::new())));
            #[allow(clippy::never_loop)]
            let _res1 = future::poll_fn(|cx| {
                loop {
                    if let Poll::Ready(res) = fut1.as_mut().poll(cx) {
                        return Poll::Ready(res);
                    }
                    return match Pin::new(&mut conn).poll(cx) {
                        Poll::Ready(_) => panic!("ruh roh"),
                        Poll::Pending => Poll::Pending,
                    };
                }
            })
            .await
            .expect("resp 1");

            assert!(client.is_ready());

            // simulate the server dropping the conn
            _ = done_tx.send(());
            // let the server task die
            tokio::task::yield_now().await;

            let mut fut2 =
                std::pin::pin!(client.try_send_request(rama::http::Request::new(Empty::new())));
            let poll1 = future::poll_fn(|cx| Poll::Ready(fut2.as_mut().poll(cx))).await;
            assert!(poll1.is_pending(), "not already known to error");

            let mut conn_opt = Some(conn);
            // wasn't a known error, req is in queue, and now the next poll, the
            // conn will be noticed as errored
            let mut err = future::poll_fn(|cx| {
                loop {
                    if let Poll::Ready(res) = fut2.as_mut().poll(cx) {
                        return Poll::Ready(res);
                    }
                    if let Some(conn) = &mut conn_opt {
                        match Pin::new(conn).poll(cx) {
                            Poll::Ready(_) => {
                                conn_opt = None;
                            } // ok
                            Poll::Pending => return Poll::Pending,
                        };
                    }
                }
            })
            .await
            .expect_err("resp 2");

            assert!(
                err.take_message().is_some(),
                "request was returned: {err:?}",
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn http2_detect_conn_eof() {
        let (listener, addr) = setup_tk_test_server().await;

        let (shdn_tx, mut shdn_rx) = tokio::sync::watch::channel(false);
        tokio::task::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let (stream, _) = res.unwrap();
                        let stream = ServiceInput::new(stream);

                        let service = RamaHttpService::new(

                            service_fn(|_:Request| future::ok::<_, Infallible>(Response::new(rama::http::Body::empty()))));

                        let mut shdn_rx = shdn_rx.clone();
                        tokio::task::spawn(async move {
                            let mut conn = http2::Builder::new(WeakScope::detached())
                                .serve_connection(stream, service);

                            tokio::select! {
                                res = &mut conn => {
                                    res.unwrap();
                                }
                                _ = shdn_rx.changed() => {
                                    Pin::new(&mut conn).graceful_shutdown();
                                    conn.await.unwrap();
                                }
                            }
                        });
                    }
                    _ = shdn_rx.changed() => {
                        break;
                    }
                }
            }
        });

        let io = tcp_connect(&addr).await.expect("tcp connect");
        let io = ServiceInput::new(io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::task::spawn(async move {
            conn.await.expect("client conn");
        });

        // Sanity check that client is ready
        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect("client poll ready sanity");

        let req = Request::builder()
            .uri(format!("http://{addr}/"))
            .body(Empty::<Bytes>::new())
            .expect("request builder");

        client.send_request(req).await.expect("req1 send");

        // Sanity check that client is STILL ready
        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect("client poll ready after");

        // Trigger the server shutdown...
        _ = shdn_tx.send(true);

        // Allow time for graceful shutdown roundtrips...
        tokio::time::sleep(Duration::from_millis(100)).await;

        // After graceful shutdown roundtrips, the client should be closed...
        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect_err("client should be closed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http2_connect_detect_close() {
        // Regression test for failure to fully close connections when using HTTP2 CONNECT
        // We send 2 requests and then drop them. We should see the connection gracefully close.
        let (listener, addr) = setup_tk_test_server().await;
        let (tx, rxx) = oneshot::channel::<()>();

        tokio::task::spawn(async move {
            let res = listener.accept().await;
            let (stream, _) = res.unwrap();

            let service = RamaHttpService::new(service_fn(move |req: Request| {
                tokio::task::spawn(async move {
                    let io = &mut rama::http::io::upgrade::handle_upgrade(req).await.unwrap();
                    io.write_all(b"hello\n").await.unwrap();
                });

                future::ok::<_, Infallible>(Response::new(rama::http::Body::empty()))
            }));

            tokio::task::spawn(async move {
                let stream = ServiceInput::new(stream);
                let conn =
                    http2::Builder::new(WeakScope::detached()).serve_connection(stream, service);
                _ = conn.await;
                tx.send(()).unwrap();
            });
        });

        let io = tcp_connect(&addr).await.expect("tcp connect");
        let io = ServiceInput::new(io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::task::spawn(async move {
            conn.await.expect("client conn");
        });

        // Sanity check that client is ready
        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect("client poll ready sanity");
        let requests = 2;
        let mut clients = vec![client.clone(), client];
        let (tx, rx) = oneshot::channel::<()>();
        let (tx2, rx2) = oneshot::channel::<()>();
        let mut rxs = vec![rx, rx2];
        for _i in 0..requests {
            let mut client = clients.pop().unwrap();
            let rx = rxs.pop().unwrap();
            let req = Request::builder()
                .method(Method::CONNECT)
                // CONNECT request-target is authority-form (`host:port`)
                .uri(Uri::parse_authority_form(format!("{addr}")).unwrap())
                .body(Empty::<Bytes>::new())
                .expect("request builder");

            let resp = client.send_request(req).await.expect("req1 send");
            assert_eq!(resp.status(), 200);
            let upgrade = rama::http::io::upgrade::handle_upgrade(resp).await.unwrap();
            tokio::task::spawn(async move {
                _ = rx.await;
                drop(upgrade);
            });
        }
        drop(tx);
        drop(tx2);
        tokio::time::timeout(Duration::from_secs(1), rxx)
            .await
            .expect("drop with 1s")
            .expect("tx dropped without sending");
    }

    #[tokio::test]
    async fn http2_keep_alive_detects_unresponsive_server() {
        let (client_io, mut server_io, _) = setup_duplex_test_server();

        // spawn a server that reads but doesn't write
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let n = server_io.read(&mut buf).await.expect("server read");
                if n == 0 {
                    // server closed, lets go!
                    break;
                }
            }
        });

        let io = ServiceInput::new(client_io);
        let (_client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .with_keep_alive_interval(Duration::from_secs(1))
            .with_keep_alive_timeout(Duration::from_secs(1))
            // enable while idle since we aren't sending requests
            .with_keep_alive_while_idle(true)
            .handshake::<_, rama::http::core::body::Incoming>(io)
            .await
            .expect("http handshake");

        conn.await.expect_err("conn should time out");
    }

    #[tokio::test]
    async fn http2_keep_alive_not_while_idle() {
        // This tests that not setting `http2_keep_alive_while_idle(true)`
        // will use the default behavior which will NOT detect the server
        // is unresponsive while no streams are active.

        let (client_io, server_io, _) = setup_duplex_test_server();

        // spawn a server that reads but doesn't write
        tokio::spawn(async move {
            drain_til_eof(server_io).await.expect("server read");
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .with_keep_alive_interval(Duration::from_secs(1))
            .with_keep_alive_timeout(Duration::from_secs(1))
            .handshake::<_, rama::http::core::body::Incoming>(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        // sleep longer than keepalive would trigger
        tokio::time::sleep(Duration::from_secs(4)).await;

        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect("client should be open");
    }

    #[tokio::test]
    async fn http2_keep_alive_closes_open_streams() {
        let (client_io, server_io, _addr) = setup_duplex_test_server();

        // spawn a server that reads but doesn't write
        tokio::spawn(async move {
            drain_til_eof(server_io).await.expect("server read");
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .with_keep_alive_interval(Duration::from_secs(1))
            .with_keep_alive_timeout(Duration::from_secs(1))
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            let err = conn.await.expect_err("client conn should timeout");
            assert!(err.is_timeout());
        });

        let req = rama::http::Request::new(Empty::<Bytes>::new());
        let err = client
            .send_request(req)
            .await
            .expect_err("request should timeout");
        assert!(err.is_timeout());

        let err = future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect_err("client should be closed");
        assert!(
            err.is_closed(),
            "poll_ready error should be closed: {err:?}",
        );
    }

    #[tokio::test]
    async fn http2_keep_alive_with_responsive_server() {
        // Test that a responsive server works just when client keep
        // alive is enabled
        use rama::service::service_fn;

        let (client_io, server_io, _addr) = setup_duplex_test_server();

        // Spawn an HTTP2 server that reads the whole body and responds
        tokio::spawn(async move {
            let sock = ServiceInput::new(server_io);
            rama::http::core::server::conn::http2::Builder::new(WeakScope::detached())
                .serve_connection(
                    sock,
                    RamaHttpService::new(service_fn(async |req: Request| {
                        tokio::spawn(async move {
                            _ = concat(req).await.expect("server req body aggregate");
                        });
                        Ok::<_, Infallible>(rama::http::Response::new(rama::http::Body::empty()))
                    })),
                )
                .await
                .expect("serve_connection");
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .with_keep_alive_interval(Duration::from_secs(1))
            .with_keep_alive_timeout(Duration::from_secs(1))
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        // Use a channel to keep request stream open
        let (_tx, recv) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(0);
        let req = rama::http::Request::new(StreamBody::new(recv));

        let _resp = client.send_request(req).await.expect("send_request");

        // sleep longer than keepalive would trigger
        tokio::time::sleep(Duration::from_secs(4)).await;

        future::poll_fn(|ctx| client.poll_ready(ctx))
            .await
            .expect("client should be open");
    }

    #[tokio::test]
    async fn h2_response_body_reports_no_error_reset_before_end_stream() {
        timeout(Duration::from_secs(5), async {
            for content_length in [None, Some("10"), Some("3")] {
                let (client_io, server_io, _) = setup_duplex_test_server();
                let (reset_tx, reset_rx) = oneshot::channel();
                let server = spawn(async move {
                    let mut server = h2_handshake(ServiceInput::new(server_io)).await.unwrap();
                    let (_request, mut respond) = server.accept().await.unwrap().unwrap();
                    let mut response = Response::builder();
                    if let Some(length) = content_length {
                        response = response.header("content-length", length);
                    }
                    let mut stream = respond
                        .send_response(response.body(()).unwrap(), false)
                        .unwrap();
                    stream.send_data(Bytes::from_static(b"abc"), false).unwrap();

                    let reset = async move {
                        reset_rx.await.unwrap();
                        stream.send_reset(Reason::NO_ERROR);
                    };
                    let ((), result) =
                        future::join(reset, poll_fn(|cx| server.poll_closed(cx))).await;
                    result.unwrap();
                });
                let (mut client, connection) = conn::http2::Builder::new(WeakScope::detached())
                    .handshake(ServiceInput::new(client_io))
                    .await
                    .unwrap();
                let connection = spawn(connection);
                let request = Request::get("https://localhost/")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let mut body = client.send_request(request).await.unwrap().into_body();
                assert_eq!(
                    body.frame().await.unwrap().unwrap().into_data().unwrap(),
                    "abc"
                );
                reset_tx.send(()).unwrap();
                let error = body
                    .frame()
                    .await
                    .expect("reset must reach the response body reader")
                    .unwrap_err();
                assert_eq!(
                    error
                        .source()
                        .and_then(|cause| cause.downcast_ref::<H2Error>())
                        .and_then(H2Error::reason),
                    Some(Reason::NO_ERROR),
                    "Content-Length {content_length:?}",
                );
                connection.abort();
                server.abort();
            }
        })
        .await
        .expect("response body reset test timed out");
    }

    #[tokio::test]
    async fn http2_responds_before_consuming_request_body_no_trailers() {
        // Test that a early-response from server works correctly (request body wasn't fully consumed).
        // https://github.com/hyperium/hyper/issues/2872
        use rama::service::service_fn;

        let (listener, addr) = setup_tk_test_server().await;

        // Spawn an HTTP2 server that responds before reading the whole request body.
        // It's normal case to decline the request due to headers or size of the body.
        tokio::spawn(async move {
            let sock = listener.accept().await.unwrap().0;
            let sock = ServiceInput::new(sock);
            rama::http::core::server::conn::http2::Builder::new(WeakScope::detached())
                .serve_connection(
                    sock,
                    RamaHttpService::new(service_fn(async |_req| {
                        Ok::<_, Infallible>(Response::new(rama::http::Body::from(
                            "No bread for you!",
                        )))
                    })),
                )
                .await
                .expect("serve_connection");
        });

        let io = tcp_connect(&addr).await.expect("tcp connect");
        let io = ServiceInput::new(io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        // Use a channel to keep request stream open
        let (_tx, recv) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(0);
        let req = Request::post("/a").body(StreamBody::new(recv)).unwrap();
        let resp = client.send_request(req).await.expect("send_request");
        assert!(resp.status().is_success());

        let (body, trailers) = crate::client::concat_with_trailers(resp.into_body())
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"No bread for you!");
        assert!(trailers.is_none());
    }

    /// Empty chunks of a body carry nothing: they are not sent as empty DATA frames,
    /// which peers count against the connection's lifetime limit.
    #[tokio::test]
    async fn http2_bodies_send_no_empty_chunks() {
        use rama::service::service_fn;

        // More per connection than a peer takes empty DATA frames, both ways.
        fn body_with_empty_chunks(data: &'static [u8]) -> rama::http::Body {
            let chunks = (0..150)
                .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::new())))
                .chain(std::iter::once(Ok(Frame::data(Bytes::from_static(data)))));
            rama::http::Body::new(StreamBody::new(rama::futures::stream::iter(chunks)))
        }

        let (listener, addr) = setup_tk_test_server().await;
        tokio::spawn(async move {
            let sock = ServiceInput::new(listener.accept().await.unwrap().0);
            rama::http::core::server::conn::http2::Builder::new(WeakScope::detached())
                .serve_connection(
                    sock,
                    RamaHttpService::new(service_fn(async |req: Request| {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(body.as_ref(), b"ping");
                        Ok::<_, Infallible>(Response::new(body_with_empty_chunks(b"pong")))
                    })),
                )
                .await
                .expect("serve_connection");
        });

        let io = ServiceInput::new(tcp_connect(&addr).await.expect("tcp connect"));
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");
        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        for _ in 0..2 {
            let req = Request::post("/")
                .body(body_with_empty_chunks(b"ping"))
                .unwrap();
            let resp = client.send_request(req).await.expect("send_request");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"pong");
        }
    }

    #[tokio::test]
    async fn http2_responds_before_consuming_request_body_with_trailers() {
        // Test that a early-response from server works correctly (request body wasn't fully consumed).
        // https://github.com/hyperium/hyper/issues/2872

        let (listener, addr) = setup_tk_test_server().await;

        /// An `HttpBody` implementation whose `is_end_stream()` will
        /// return `true` after sending trailers.
        struct TrailersBody(Option<HeaderMap>);

        impl StreamingBody for TrailersBody {
            type Data = bytes::Bytes;
            type Error = rama_http_core::Error;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if let Some(trailers) = self.0.take() {
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                } else {
                    Poll::Ready(None)
                }
            }

            fn is_end_stream(&self) -> bool {
                self.0.is_none()
            }

            fn size_hint(&self) -> SizeHint {
                SizeHint::with_exact(0)
            }
        }

        // Spawn an HTTP2 server that responds before reading the whole request body.
        // It's normal case to decline the request due to headers or size of the body.
        tokio::spawn(async move {
            let sock = ServiceInput::new(listener.accept().await.unwrap().0);
            rama::http::core::server::conn::http2::Builder::new(WeakScope::detached())
                .serve_connection(
                    sock,
                    RamaHttpService::new(service_fn(|_req| async move {
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc", HeaderValue::from_static("0"));
                        let body = TrailersBody(Some(trailers));
                        Ok::<_, Infallible>(Response::new(body))
                    })),
                )
                .await
                .expect("serve_connection");
        });

        let io = ServiceInput::new(tcp_connect(&addr).await.expect("tcp connect"));
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        // Use a channel to keep request stream open
        let (_tx, recv) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(0);
        let req = Request::post("/a").body(StreamBody::new(recv)).unwrap();
        let resp = client.send_request(req).await.expect("send_request");
        assert!(resp.status().is_success());

        let (body, trailers) = crate::client::concat_with_trailers(resp.into_body())
            .await
            .unwrap();

        // No body:
        assert!(body.is_empty());

        // Have our `grpc` trailer:
        let trailers = trailers.expect("response has trailers");
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers.get("grpc").unwrap(), "0");
    }

    #[tokio::test]
    async fn h2_connect() {
        let (client_io, server_io, _) = setup_duplex_test_server();

        // Spawn an HTTP2 server that asks for bread and responds with baguette.
        let server_task = tokio::spawn(async move {
            let sock = ServiceInput::new(server_io);
            let mut h2 = rama::http::core::h2::server::handshake(sock).await.unwrap();

            let (req, mut respond) = h2.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                poll_fn(|cx| h2.poll_closed(cx)).await.unwrap();
            });
            assert_eq!(req.method(), Method::CONNECT);

            let mut body = req.into_body();

            respond
                .send_informational(
                    Response::builder()
                        .status(StatusCode::EARLY_HINTS)
                        .header("content-length", "not-a-number")
                        .body(())
                        .unwrap(),
                )
                .unwrap();

            let mut send_stream = respond
                .send_response(
                    Response::builder()
                        .status(StatusCode::CREATED)
                        .header("content-length", "999")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();

            send_stream.send_data("Bread?".into(), true).unwrap();

            let bytes = body.data().await.unwrap().unwrap();
            assert_eq!(&bytes[..], b"Baguette!");
            _ = body.flow_control().release_capacity(bytes.len());

            while let Some(bytes) = body.data().await {
                let bytes = bytes.unwrap();
                assert!(bytes.is_empty(), "unexpected extra CONNECT tunnel data");
                _ = body.flow_control().release_capacity(bytes.len());
            }
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        let req = Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res = client.send_request(req).await.expect("send_request");
        assert_eq!(res.status(), StatusCode::CREATED);

        let mut upgraded = rama::http::io::upgrade::handle_upgrade(res).await.unwrap();

        let mut vec = vec![];
        upgraded.read_to_end(&mut vec).await.unwrap();
        assert_eq!(s(&vec), "Bread?");

        upgraded.write_all(b"Baguette!").await.unwrap();

        upgraded.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    /// RFC 9113 §8.5: a peer reset reaches the tunnel as a `ConnectionReset` carrying its
    /// reason, for a relay to reflect; a reset without error ends it as END_STREAM would.
    #[tokio::test]
    async fn h2_connect_tunnel_reads_a_peer_reset_by_its_reason() {
        use rama::http::core::h2::{Error as H2Error, Reason};
        for reason in [Reason::NO_ERROR, Reason::CANCEL, Reason::CONNECT_ERROR] {
            let (client_io, server_io, _) = setup_duplex_test_server();
            let (reset_tx, reset_rx) = oneshot::channel::<()>();
            let (done_tx, done_rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let sock = ServiceInput::new(server_io);
                let mut h2 = rama::http::core::h2::server::handshake(sock).await.unwrap();
                let (req, mut respond) = h2.accept().await.unwrap().unwrap();
                tokio::spawn(async move {
                    _ = poll_fn(|cx| h2.poll_closed(cx)).await;
                });
                assert_eq!(req.method(), Method::CONNECT);
                let res = Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(res, false).unwrap();
                send.send_data("partial".into(), false).unwrap();
                reset_rx.await.unwrap();
                send.send_reset(reason);
                _ = done_rx.await;
            });

            let io = ServiceInput::new(client_io);
            let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
                .handshake::<_, Empty<Bytes>>(io)
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
                .body(Empty::new())
                .unwrap();
            let res = client.send_request(req).await.unwrap();
            let mut tunnel = rama::http::io::upgrade::handle_upgrade(res).await.unwrap();
            let mut partial = [0; 7];
            tunnel.read_exact(&mut partial).await.unwrap();
            reset_tx.send(()).unwrap();

            let mut rest = [0; 1];
            if reason == Reason::NO_ERROR {
                assert_eq!(tunnel.read(&mut rest).await.unwrap(), 0);
            } else {
                let error = tunnel.read(&mut rest).await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{reason:?}");
                let cause = error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<H2Error>());
                assert_eq!(cause.and_then(H2Error::reason), Some(reason));
            }
            let error = tunnel.write_all(b"late").await.unwrap_err();
            let expected = if reason == Reason::NO_ERROR {
                io::ErrorKind::BrokenPipe
            } else {
                io::ErrorKind::ConnectionReset
            };
            assert_eq!(error.kind(), expected, "{reason:?}");
            done_tx.send(()).unwrap();
        }
    }

    /// A tunnel's `AbortIo` resets it with CONNECT_ERROR for CONNECT (RFC 9113 §8.5) and
    /// with CANCEL for Extended CONNECT (RFC 8441 §5).
    #[tokio::test]
    async fn h2_connect_tunnel_aborts_with_the_code_of_its_kind() {
        for extended in [false, true] {
            let (client_io, server_io, _) = setup_duplex_test_server();
            let server = tokio::spawn(async move {
                let sock = ServiceInput::new(server_io);
                let mut h2 = rama::http::core::h2::server::Builder::new()
                    .with_enable_connect_protocol()
                    .handshake::<_, Bytes>(sock)
                    .await
                    .unwrap();
                let (req, mut respond) = h2.accept().await.unwrap().unwrap();
                tokio::spawn(async move {
                    _ = poll_fn(|cx| h2.poll_closed(cx)).await;
                });
                let res = Response::builder().status(200).body(()).unwrap();
                let _send = respond.send_response(res, false).unwrap();
                let mut body = req.into_body();
                poll_fn(|cx| body.poll_data(cx))
                    .await
                    .unwrap()
                    .unwrap_err()
                    .reason()
            });

            let io = ServiceInput::new(client_io);
            let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
                .handshake::<_, Empty<Bytes>>(io)
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = if extended {
                let req = Request::connect(Uri::parse("https://localhost/tunnel").unwrap())
                    .body(Empty::new())
                    .unwrap();
                req.extensions().insert(Protocol::from_static("relay-test"));
                req
            } else {
                Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
                    .body(Empty::new())
                    .unwrap()
            };
            let res = client.send_request(req).await.unwrap();
            let mut tunnel = rama::http::io::upgrade::handle_upgrade(res).await.unwrap();
            tunnel
                .extensions()
                .get_arc::<AbortIo>()
                .expect("the upgraded tunnel publishes its abort")
                .abort();
            let expected = if extended {
                Reason::CANCEL
            } else {
                Reason::CONNECT_ERROR
            };
            assert_eq!(server.await.unwrap(), Some(expected));
            // Both directions fail locally after the abort.
            let error = tunnel.read(&mut [0; 1]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            let error = tunnel.write_all(b"late").await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        }
    }

    #[tokio::test]
    async fn h2_connect_rejected() {
        let (client_io, server_io, _) = setup_duplex_test_server();
        let (done_tx, done_rx) = oneshot::channel();

        tokio::spawn(async move {
            let sock = ServiceInput::new(server_io);
            let mut h2 = rama::http::core::h2::server::handshake(sock).await.unwrap();

            let (req, mut respond) = h2.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                poll_fn(|cx| h2.poll_closed(cx)).await.unwrap();
            });
            assert_eq!(req.method(), Method::CONNECT);

            let res = Response::builder().status(400).body(()).unwrap();
            let mut send_stream = respond.send_response(res, false).unwrap();
            send_stream
                .send_data("No bread for you!".into(), true)
                .unwrap();
            done_rx.await.unwrap();
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake::<_, Empty<Bytes>>(io)
            .await
            .expect("http handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        let req = Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
            .body(Empty::new())
            .unwrap();
        let res = client.send_request(req).await.expect("send_request");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let mut body = String::new();
        concat(res)
            .await
            .unwrap()
            .reader()
            .read_to_string(&mut body)
            .unwrap();
        assert_eq!(body, "No bread for you!");

        done_tx.send(()).unwrap();
    }

    #[tokio::test]
    async fn h2_connect_rejected_validates_content_length() {
        for (content_length, valid) in [("1", false), ("17", true), ("999", false)] {
            let (client_io, server_io, _) = setup_duplex_test_server();
            let (headers_received_tx, headers_received_rx) = oneshot::channel();
            let (done_tx, done_rx) = oneshot::channel();

            let server_task = tokio::spawn(async move {
                let sock = ServiceInput::new(server_io);
                let mut h2 = rama::http::core::h2::server::handshake(sock).await.unwrap();

                let (req, mut respond) = h2.accept().await.unwrap().unwrap();
                let driver = tokio::spawn(async move {
                    poll_fn(|cx| h2.poll_closed(cx)).await.unwrap();
                });
                assert_eq!(req.method(), Method::CONNECT);

                let res = Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("content-length", content_length)
                    .body(())
                    .unwrap();
                let mut send_stream = respond.send_response(res, false).unwrap();
                // Deliver the headers before malformed DATA so a transport
                // failure cannot stand in for response-body validation.
                headers_received_rx.await.unwrap();
                send_stream
                    .send_data("No bread for you!".into(), true)
                    .unwrap();
                done_rx.await.unwrap();
                driver.abort();
            });

            let io = ServiceInput::new(client_io);
            let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
                .handshake::<_, Empty<Bytes>>(io)
                .await
                .expect("http handshake");

            let client_task = tokio::spawn(async move {
                conn.await
                    .expect("stream errors must not close the connection");
            });

            let req = Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
                .body(Empty::new())
                .unwrap();
            let res = tokio::time::timeout(Duration::from_secs(2), client.send_request(req))
                .await
                .expect("rejected CONNECT response headers must arrive")
                .expect("rejected CONNECT must expose its response headers");
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            headers_received_tx.send(()).unwrap();
            let body = tokio::time::timeout(Duration::from_secs(2), concat(res))
                .await
                .expect("rejected CONNECT response body must finish");
            if valid {
                assert_eq!(body.unwrap(), "No bread for you!");
            } else {
                let error = body.expect_err("rejected CONNECT must validate content-length");
                let h2_error = std::error::Error::source(&error)
                    .and_then(|cause| cause.downcast_ref::<rama::http::core::h2::Error>())
                    .expect("invalid content-length must cause an H2 stream error");
                assert_eq!(
                    h2_error.reason(),
                    Some(rama::http::core::h2::Reason::PROTOCOL_ERROR),
                    "content-length: {content_length}",
                );
            }

            done_tx.send(()).unwrap();
            server_task.await.unwrap();
            client_task.abort();
        }
    }

    #[tokio::test]
    async fn test_body_panics() {
        let (client_io, server_io, _) = setup_duplex_test_server();

        // spawn a server that reads but doesn't write
        tokio::spawn(async move {
            drain_til_eof(server_io).await.expect("server read");
        });

        let io = ServiceInput::new(client_io);

        let (mut client, conn) = conn::http1::Builder::new()
            .handshake(io)
            .await
            .expect("handshake");

        tokio::spawn(async move {
            conn.await.expect("client conn shouldn't error");
        });

        let req = Request::post("/a")
            .body(
                rama::http::body::util::BodyExt::map_frame::<_, bytes::Bytes>(
                    rama::http::body::util::Full::<rama_core::bytes::Bytes>::from("baguette"),
                    |_| panic!("oopsie"),
                ),
            )
            .unwrap();

        let error = client.send_request(req).await.unwrap_err();

        assert!(error.is_user());
    }

    async fn drain_til_eof<T: tokio::io::AsyncRead + Unpin>(mut sock: T) -> io::Result<()> {
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                // socket closed, lets go!
                return Ok(());
            }
        }
    }

    #[derive(ExtensionsRef)]
    struct DebugStream {
        tcp: TcpStream,
        shutdown_called: bool,
        extensions: Extensions,
    }

    impl DebugStream {
        fn new(tcp: TcpStream) -> Self {
            Self {
                tcp,
                shutdown_called: false,
                extensions: Extensions::default(),
            }
        }
    }

    #[warn(clippy::missing_trait_methods)]
    impl AsyncWrite for DebugStream {
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), io::Error>> {
            self.shutdown_called = true;
            Pin::new(&mut self.tcp).poll_shutdown(cx)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), io::Error>> {
            Pin::new(&mut self.tcp).poll_flush(cx)
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, io::Error>> {
            Pin::new(&mut self.tcp).poll_write(cx, buf)
        }

        fn is_write_vectored(&self) -> bool {
            self.tcp.is_write_vectored()
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<Result<usize, io::Error>> {
            Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
        }
    }

    #[warn(clippy::missing_trait_methods)]
    impl AsyncRead for DebugStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.tcp).poll_read(cx, buf)
        }
    }

    #[derive(ExtensionsRef)]
    struct CountingStream {
        #[extensions_ref]
        tcp: ServiceInput<TcpStream>,
        flush_count: Arc<AtomicUsize>,
    }

    impl AsyncWrite for CountingStream {
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), io::Error>> {
            Pin::new(&mut self.tcp).poll_shutdown(cx)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), io::Error>> {
            self.flush_count.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.tcp).poll_flush(cx)
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, io::Error>> {
            Pin::new(&mut self.tcp).poll_write(cx, buf)
        }
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.tcp).poll_read(cx, buf)
        }
    }

    // https://github.com/hyperium/hyper/issues/4085
    #[tokio::test]
    async fn http1_final_response_arrives_while_upload_is_pending() {
        let (client_io, mut peer, _) = setup_duplex_test_server();
        let (mut client, conn) = conn::http1::handshake(ServiceInput::new(client_io))
            .await
            .unwrap();
        let task = tokio::spawn(conn);
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(0);
        let request = Request::post("/upload").body(StreamBody::new(rx)).unwrap();
        let server = async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(peer.read_u8().await.unwrap());
            }
            peer.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\nstop").await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_, response) = tokio::join!(server, client.send_request(request));
            let response = response.unwrap();
            assert_eq!(response.status().as_u16(), 413);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "stop"
            );
        })
        .await
        .expect("response blocked on the upload");
        drop(tx);
        drop(peer);
        task.abort();
    }

    #[tokio::test]
    async fn http1_half_closed_peer_with_open_request_body_does_not_spin() {
        let (listener, addr) = setup_tk_test_server().await;
        let (headers_seen_tx, headers_seen_rx) = oneshot::channel();

        tokio::spawn(async move {
            let mut sock = listener.accept().await.unwrap().0;
            let mut buf = [0; 1024];
            let mut received = Vec::new();

            loop {
                let n = sock.read(&mut buf).await.expect("server read request");
                assert_ne!(n, 0, "client closed before sending request headers");
                received.extend_from_slice(&buf[..n]);

                if received.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }

            headers_seen_tx.send(()).unwrap();
            sock.shutdown().await.expect("server half-close write");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let flush_count = Arc::new(AtomicUsize::new(0));
        let io = CountingStream {
            tcp: ServiceInput::new(tcp_connect(&addr).await.unwrap()),
            flush_count: flush_count.clone(),
        };
        let (mut client, conn) = conn::http1::Builder::new()
            .handshake::<_, StreamBody<mpsc::Receiver<Result<Frame<Bytes>, io::Error>>>>(io)
            .await
            .expect("handshake");

        let conn_task = tokio::spawn(async move {
            drop(conn.await);
        });

        let (_tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(0);
        let req = Request::post("/a").body(StreamBody::new(rx)).unwrap();
        let response_task = tokio::spawn(async move {
            drop(client.send_request(req).await);
        });

        headers_seen_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let flushes = flush_count.load(Ordering::Relaxed);
        assert!(
            flushes < 100,
            "client spun after peer half-close with open request body: poll_flush={flushes}",
        );

        response_task.abort();
        conn_task.abort();
    }

    // https://github.com/hyperium/hyper/issues/4040
    #[tokio::test]
    async fn h2_pipe_task_cancelled_on_response_future_drop() {
        let (client_io, server_io, _) = setup_duplex_test_server();
        let (rst_tx, rst_rx) = oneshot::channel::<bool>();

        tokio::spawn(async move {
            let mut builder = rama_http_core::h2::server::Builder::new();
            builder.set_initial_window_size(0);
            let mut h2 = builder
                .handshake::<_, Bytes>(ServiceInput::new(server_io))
                .await
                .unwrap();
            let (req, _respond) = h2.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                _ = poll_fn(|cx| h2.poll_closed(cx)).await;
            });

            let mut body = req.into_body();
            let got_rst = tokio::time::timeout(Duration::from_secs(2), body.data())
                .await
                .is_ok_and(|frame| matches!(frame, Some(Err(_)) | None));
            _ = rst_tx.send(got_rst);
        });

        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake(ServiceInput::new(client_io))
            .await
            .expect("http handshake");
        tokio::spawn(async move {
            _ = conn.await;
        });

        let req = Request::post("http://localhost/")
            .body(Body::from(vec![b'x'; 50]))
            .unwrap();
        let res = tokio::time::timeout(Duration::from_millis(5), client.send_request(req)).await;
        assert!(res.is_err(), "should timeout waiting for response");

        let got_rst = rst_rx.await.expect("server task should complete");
        assert!(got_rst, "server should receive RST_STREAM");
    }

    #[tokio::test]
    async fn h2_body_of_unknown_size_is_reset_when_it_misses_its_content_length() {
        for chunks in [&["hello", " world"][..], &["hel"][..]] {
            let (client_io, server_io, _) = setup_duplex_test_server();

            let server = tokio::spawn(async move {
                let mut h2 = rama_http_core::h2::server::handshake(ServiceInput::new(server_io))
                    .await
                    .unwrap();
                let (req, _respond) = h2.accept().await.unwrap().unwrap();
                tokio::spawn(async move {
                    _ = poll_fn(|cx| h2.poll_closed(cx)).await;
                });
                let mut body = req.into_body();
                let mut received = 0;
                loop {
                    match body.data().await {
                        Some(Ok(data)) => {
                            received += data.len();
                            body.flow_control().release_capacity(data.len()).unwrap();
                        }
                        Some(Err(err)) => return (received, err.reason()),
                        None => return (received, None),
                    }
                }
            });

            let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
                .handshake(ServiceInput::new(client_io))
                .await
                .expect("http handshake");
            tokio::spawn(async move {
                _ = conn.await;
            });

            let frames = chunks
                .iter()
                .map(|chunk| Ok::<_, BoxError>(Frame::data(Bytes::from_static(chunk.as_bytes()))))
                .collect::<Vec<_>>();
            let req = Request::post("http://localhost/")
                .header("content-length", "5")
                .body(Body::new(StreamBody::new(iter(frames))))
                .unwrap();
            tokio::spawn(async move {
                _ = client.send_request(req).await;
            });

            let (received, reason) = timeout(Duration::from_secs(5), server)
                .await
                .expect("server sees the stream end")
                .unwrap();
            // The client resets the stream itself, before the peer sees a mismatched length.
            assert_eq!(reason, Some(Reason::INTERNAL_ERROR), "{chunks:?}");
            assert!(received <= 5, "{chunks:?}: {received}");
        }
    }

    // https://github.com/hyperium/hyper/issues/4003
    //
    // An idle `PipeToSendStream` must not reserve any connection-level flow
    // control capacity speculatively. If it does, a first stream that has
    // filled the connection window will pin the remaining byte(s), and no
    // second stream can make progress when talking to a peer that only emits
    // `WINDOW_UPDATE` after its receive window is fully exhausted.
    #[tokio::test]
    async fn h2_idle_stream_does_not_pin_connection_window() {
        use std::sync::Arc;

        // The HTTP/2 spec fixes the initial connection-level window at 65535
        // (RFC 9113 section 6.9.2), and it can only be increased via
        // WINDOW_UPDATE. Stream A therefore sends 65534 bytes to leave exactly
        // one byte of connection window for stream B.
        const STREAM_A_LEN: usize = 65534;

        let (client_io, server_io, _) = setup_duplex_test_server();
        let (stream_a_full_tx, stream_a_full_rx) = oneshot::channel::<()>();
        let (stream_b_got_tx, stream_b_got_rx) = oneshot::channel::<usize>();

        // Raw h2 server that never calls `release_capacity`, so no
        // connection-level WINDOW_UPDATE is ever sent — mimicking peers that
        // only emit WINDOW_UPDATE after their receive window is fully
        // exhausted. The main server task accepts streams in a loop so the
        // h2 codec is driven continuously; each stream is dispatched to a
        // spawned handler that reads the body without ever releasing
        // capacity.
        //
        // The `stream_a_done` channel keeps stream A's server-side request
        // alive until the test is done. Dropping the recv side of stream A
        // would let h2 auto-release its in-flight recv capacity and emit a
        // WINDOW_UPDATE, which would hide the bug.
        let (stream_a_done_tx, stream_a_done_rx) = oneshot::channel::<()>();
        let stream_a_full_tx = Arc::new(tokio::sync::Mutex::new(Some(stream_a_full_tx)));
        let stream_b_got_tx = Arc::new(tokio::sync::Mutex::new(Some(stream_b_got_tx)));
        let stream_a_done_rx = Arc::new(tokio::sync::Mutex::new(Some(stream_a_done_rx)));
        tokio::spawn(async move {
            let mut h2 = rama_http_core::h2::server::handshake(ServiceInput::new(server_io))
                .await
                .unwrap();
            let mut seen = 0u32;
            while let Some(result) = h2.accept().await {
                let (req, mut respond) = result.unwrap();
                seen += 1;
                let which = seen;
                let stream_a_full_tx = stream_a_full_tx.clone();
                let stream_b_got_tx = stream_b_got_tx.clone();
                let stream_a_done_rx = stream_a_done_rx.clone();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    if which == 1 {
                        // Stream A: drain the burst of body data without ever
                        // releasing recv capacity, then park on the done
                        // channel to hold on to the recv stream.
                        let mut received = 0usize;
                        while received < STREAM_A_LEN {
                            let Some(Ok(frame)) = body.data().await else {
                                return;
                            };
                            received += frame.len();
                            // Intentionally do NOT call release_capacity.
                        }
                        if let Some(tx) = stream_a_full_tx.lock().await.take() {
                            let _send_result = tx.send(());
                        }
                        // Keep the recv stream alive so that dropping it
                        // cannot auto-release connection-level recv capacity
                        // and emit a WINDOW_UPDATE mid-test.
                        let done = stream_a_done_rx.lock().await.take();
                        if let Some(done) = done {
                            let _done_result = done.await;
                        }
                        // Keep `body` in scope until here.
                        drop(body);
                    } else {
                        // Stream B: record the first data frame and respond.
                        let mut received = 0usize;
                        if let Some(Ok(frame)) = body.data().await {
                            received += frame.len();
                        }
                        if let Some(tx) = stream_b_got_tx.lock().await.take() {
                            let _send_result = tx.send(received);
                        }
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        drop(send.send_data(Bytes::from_static(b"ok"), true));
                    }
                });
            }
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake::<_, BoxBody<Bytes, BoxError>>(io)
            .await
            .expect("http handshake");
        tokio::spawn(async move {
            drop(conn.await);
        });

        // Request A: streaming body that sends STREAM_A_LEN bytes and then
        // stays open, waiting for more data. This fills the advertised
        // connection-level window down to one byte remaining.
        let (mut tx_a, rx_a) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
        let body_a: BoxBody<Bytes, BoxError> = BodyExt::boxed(StreamBody::new(rx_a));
        let req_a = Request::post("http://localhost/a").body(body_a).unwrap();
        let mut client_a = client.clone();
        let a_handle = tokio::spawn(async move { client_a.send_request(req_a).await });

        // Push stream A's body in 16 KiB chunks to match the default h2
        // `SETTINGS_MAX_FRAME_SIZE`.
        use rama::futures::SinkExt;
        let mut remaining = STREAM_A_LEN;
        while remaining > 0 {
            let take = remaining.min(16_384);
            let bytes = Bytes::from(vec![b'A'; take]);
            tx_a.send(Ok(Frame::data(bytes)))
                .await
                .expect("stream A channel send");
            remaining -= take;
        }

        // Wait for the server to confirm it received the full body on stream
        // A, which means the connection window is now down to its last byte.
        tokio::time::timeout(Duration::from_secs(5), stream_a_full_rx)
            .await
            .expect("server should receive full stream A body in time")
            .expect("stream_a_full_rx");

        // Give the client's `PipeToSendStream` for stream A a moment to park
        // itself waiting for more body frames, which (with the bug) would
        // speculatively reserve the last byte of connection-level capacity.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        // Request B: one byte of body. With the bug in `PipeToSendStream`,
        // stream A pins the last byte of connection window via a speculative
        // reserve, so stream B can never ship its data frame.
        let body_b: BoxBody<Bytes, BoxError> = BodyExt::boxed(
            Full::new(Bytes::from_static(b"b"))
                .map_err(|never: std::convert::Infallible| match never {}),
        );
        let req_b = Request::post("http://localhost/b").body(body_b).unwrap();
        let b_fut = client.send_request(req_b);

        let received_b = tokio::time::timeout(Duration::from_secs(5), stream_b_got_rx)
            .await
            .expect("stream B must reach the server even while stream A is idle")
            .expect("stream_b_got_rx");
        assert_eq!(
            received_b, 1,
            "stream B should deliver its single body byte"
        );

        // Drive request B to completion so we don't leak the future.
        drop(tokio::time::timeout(Duration::from_secs(5), b_fut).await);

        // Close stream A cleanly: first release the server-side handler so
        // it drops the recv stream, then drop the body sender.
        let _send_result = stream_a_done_tx.send(());
        drop(tx_a);
        drop(tokio::time::timeout(Duration::from_secs(5), a_handle).await);
    }

    // Like `h2_idle_stream_does_not_pin_connection_window`, but the idle stream
    // is the send side of a CONNECT tunnel.
    #[tokio::test]
    async fn h2_idle_upgraded_does_not_pin_connection_window() {
        // One byte short of the initial connection-level window.
        const STREAM_A_LEN: usize = 65534;

        let (client_io, server_io, _) = setup_duplex_test_server();
        let (stream_a_full_tx, stream_a_full_rx) = oneshot::channel::<()>();
        let (stream_a_done_tx, stream_a_done_rx) = oneshot::channel::<()>();
        let (stream_b_got_tx, stream_b_got_rx) = oneshot::channel::<usize>();

        // Never releases capacity, so it never sends a connection-level WINDOW_UPDATE.
        tokio::spawn(async move {
            let mut h2 = rama_http_core::h2::server::handshake(ServiceInput::new(server_io))
                .await
                .unwrap();
            let mut stream_a_full_tx = Some(stream_a_full_tx);
            let mut stream_a_done_rx = Some(stream_a_done_rx);
            let mut stream_b_got_tx = Some(stream_b_got_tx);
            while let Some(result) = h2.accept().await {
                let (req, mut respond) = result.unwrap();
                if req.method() == Method::CONNECT {
                    let full_tx = stream_a_full_tx.take().unwrap();
                    let done_rx = stream_a_done_rx.take().unwrap();
                    tokio::spawn(async move {
                        let _send = respond.send_response(Response::new(()), false).unwrap();
                        let mut body = req.into_body();
                        let mut received = 0;
                        while received < STREAM_A_LEN {
                            let Some(Ok(frame)) = body.data().await else {
                                return;
                            };
                            received += frame.len();
                        }
                        _ = full_tx.send(());
                        // Dropping the recv stream would release its capacity.
                        _ = done_rx.await;
                        drop(body);
                    });
                } else {
                    let got_tx = stream_b_got_tx.take().unwrap();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let received = match body.data().await {
                            Some(Ok(frame)) => frame.len(),
                            _ => 0,
                        };
                        _ = got_tx.send(received);
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        _ = send.send_data(Bytes::from_static(b"ok"), true);
                    });
                }
            }
        });

        let io = ServiceInput::new(client_io);
        let (mut client, conn) = conn::http2::Builder::new(WeakScope::detached())
            .handshake::<_, Full<Bytes>>(io)
            .await
            .expect("http handshake");
        tokio::spawn(async move {
            drop(conn.await);
        });

        // Stream A: a tunnel that writes STREAM_A_LEN bytes and then stays open,
        // leaving one byte of connection window.
        let req_a = Request::connect(Uri::parse_authority_form("localhost:80").unwrap())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let res_a = client.send_request(req_a).await.expect("send_request A");
        assert_eq!(res_a.status(), StatusCode::OK);
        let mut upgraded = rama::http::io::upgrade::handle_upgrade(res_a)
            .await
            .unwrap();
        upgraded
            .write_all(&vec![b'A'; STREAM_A_LEN])
            .await
            .expect("write to tunnel");

        tokio::time::timeout(Duration::from_secs(5), stream_a_full_rx)
            .await
            .expect("server should receive all of stream A in time")
            .expect("stream_a_full_rx");

        // Let the tunnel settle while it waits for more writes.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        // Stream B: one byte of body, which needs the last byte of window.
        let req_b = Request::post("http://localhost/b")
            .body(Full::new(Bytes::from_static(b"b")))
            .unwrap();
        let b_fut = client.send_request(req_b);

        let received_b = tokio::time::timeout(Duration::from_secs(5), stream_b_got_rx)
            .await
            .expect("stream B must reach the server even while the tunnel is idle")
            .expect("stream_b_got_rx");
        assert_eq!(
            received_b, 1,
            "stream B should deliver its single body byte"
        );

        drop(tokio::time::timeout(Duration::from_secs(5), b_fut).await);
        _ = stream_a_done_tx.send(());
        drop(upgraded);
    }
}

trait FutureExpectMsgExt: TryFuture {
    fn expect(self, msg: &'static str) -> Pin<Box<dyn Future<Output = Self::Ok>>>;
}

impl<F> FutureExpectMsgExt for F
where
    F: TryFuture + 'static,
    F::Error: std::fmt::Debug,
{
    fn expect(self, msg: &'static str) -> Pin<Box<dyn Future<Output = Self::Ok>>> {
        Box::pin(
            self.inspect_err(move |e| panic!("expect: {msg}; error={e:?}"))
                .map(Result::unwrap),
        )
    }
}
