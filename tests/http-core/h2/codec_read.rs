use h2_support::prelude::{http::proto::h2::PseudoHeader, *};
use rama_http_core::h2::{frame::Kind, proto::Error as CodecError};

#[tokio::test]
async fn read_none() {
    let mut codec = Codec::from(mock_io::Builder::new().build());

    assert_closed!(codec);
}

#[test]
fn read_frame_too_big() {}

// ===== DATA =====

#[tokio::test]
async fn read_data_no_padding() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 5, 0, 0, 0, 0, 0, 1,
            "hello",
        ];
    };

    let data = poll_frame!(Data, codec);
    assert_eq!(data.stream_id(), 1);
    assert_eq!(data.payload(), &b"hello"[..]);
    assert!(!data.is_end_stream());

    assert_closed!(codec);
}

#[tokio::test]
async fn read_data_empty_payload() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
    };

    let data = poll_frame!(Data, codec);
    assert_eq!(data.stream_id(), 1);
    assert_eq!(data.payload(), &b""[..]);
    assert!(!data.is_end_stream());

    assert_closed!(codec);
}

#[tokio::test]
async fn read_data_end_stream() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 5, 0, 1, 0, 0, 0, 1,
            "hello",
        ];
    };

    let data = poll_frame!(Data, codec);
    assert_eq!(data.stream_id(), 1);
    assert_eq!(data.payload(), &b"hello"[..]);
    assert!(data.is_end_stream());
    assert_closed!(codec);
}

#[tokio::test]
async fn read_data_padding() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 16, 0, 0x8, 0, 0, 0, 1,
            5,       // Pad length
            "helloworld", // Data
            "\0\0\0\0\0", // Padding
        ];
    };

    let data = poll_frame!(Data, codec);
    assert_eq!(data.stream_id(), 1);
    assert_eq!(data.payload(), &b"helloworld"[..]);
    assert!(!data.is_end_stream());

    assert_closed!(codec);
}

#[tokio::test]
async fn read_push_promise() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 0x5,
            0x5, 0x4,
            0, 0, 0, 0x1, // stream id
            0, 0, 0, 0x2, // promised id
            0x82, // HPACK :method="GET"
        ];
    };

    let pp = poll_frame!(PushPromise, codec);
    assert_eq!(pp.stream_id(), 1);
    assert_eq!(pp.promised_id(), 2);
    assert_eq!(pp.into_parts().0.method, Some(Method::GET));

    assert_closed!(codec);
}

#[tokio::test]
async fn read_data_stream_id_zero() {
    let mut codec = raw_codec! {
        read => [
            0, 0, 5, 0, 0, 0, 0, 0, 0,
            "hello", // Data
        ];
    };

    poll_err!(codec);
}

// ===== HEADERS =====

#[test]
fn read_headers_without_pseudo() {}

#[test]
fn read_headers_with_pseudo() {}

#[test]
fn read_headers_empty_payload() {}

#[tokio::test]
async fn read_continuation_frames() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let large = build_large_headers();
    let frame = large
        .iter()
        .fold(
            frames::headers(1).response(200),
            |frame, &(name, ref value)| frame.field(name, &value[..]),
        )
        .eos();

    let srv = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://http2.akamai.com/")
                .eos(),
        )
        .await;
        srv.send_frame(frame).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");

        let request = Request::builder()
            .uri("https://http2.akamai.com/")
            .body(())
            .unwrap();

        let req = async {
            let res = client
                .send_request(request, true)
                .expect("send_request")
                .0
                .await
                .expect("response");
            assert_eq!(res.status(), StatusCode::OK);
            let (head, _body) = res.into_parts();
            let expected = large
                .iter()
                .fold(HeaderMap::new(), |mut map, &(name, ref value)| {
                    map.append(name, value.parse().unwrap());
                    map
                });
            assert_eq!(head.headers, expected);
        };

        conn.drive(req).await;
        conn.await.expect("client");
    };

    join(srv, client).await;
}

fn fragmented_header_frames(kind: Kind, fragments: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    let stream = StreamId::from(1);
    let promised_stream = 2u32.to_be_bytes();
    for (i, fragment) in fragments.iter().enumerate() {
        let frame_kind = if i == 0 { kind } else { Kind::Continuation };
        let flags = if i + 1 == fragments.len() { 0x04 } else { 0 };
        let prefix: &[u8] = if frame_kind == Kind::PushPromise {
            &promised_stream
        } else {
            &[]
        };
        frame::Head::new(frame_kind, flags, stream)
            .encode(prefix.len() + fragment.len(), &mut wire);
        wire.extend_from_slice(prefix);
        wire.extend_from_slice(fragment);
    }
    wire
}

fn fragmented_header_codec(kind: Kind, fragments: &[&[u8]]) -> Codec<mock_io::Mock> {
    raw_codec! { read => [fragmented_header_frames(kind, fragments),]; }
}

#[tokio::test]
async fn fragmented_header_list_counts_protocol() {
    let fragments: &[&[u8]] = &[
        b"\x02\x07CONNECT\x10\x09:protocol\x09websocket\x04\x01",
        b"/",
    ];
    let max_header_list_size = 100;
    let mut codec = fragmented_header_codec(Kind::Headers, fragments);
    codec.set_max_recv_header_list_size(max_header_list_size);
    assert!(poll_frame!(Headers, codec).is_over_size());

    let mut codec = fragmented_header_codec(Kind::PushPromise, fragments);
    codec.set_max_recv_header_list_size(max_header_list_size);
    assert!(poll_frame!(PushPromise, codec).is_over_size());

    let mut codec = fragmented_header_codec(Kind::Headers, fragments);
    let headers = poll_frame!(Headers, codec);
    assert!(!headers.is_over_size());
    assert!(!headers.is_malformed());
    assert!(headers.calculate_header_list_size() > max_header_list_size);
    let pseudo = headers.pseudo();
    assert_eq!(
        pseudo.order.as_slice(),
        &[
            PseudoHeader::Method,
            PseudoHeader::Protocol,
            PseudoHeader::Path
        ]
    );
    assert!(pseudo.sensitivity.is_sensitive(PseudoHeader::Protocol));
}

#[tokio::test]
async fn fragmented_header_list_counts_discarded_fields_toward_abuse_limit() {
    for field in [
        &b"\x00\x03x-a\x01v"[..],
        b"\x00\x0aconnection\x05close",
        b"\x00\x02te\x04gzip",
        b"\x00\x03X-A\x01v",
        b"\x00\x03x-a\x02 v",
        b"\x04\x02/\x00",
        b"\x82",
    ] {
        let first = [&b"\x82"[..], field].concat();
        let later = field.repeat(3);
        let mut codec = fragmented_header_codec(Kind::Headers, &[&first, &later, &later]);
        codec.set_max_recv_header_list_size(64);
        assert!(matches!(
            poll_err!(codec),
            CodecError::GoAway(data, Reason::ENHANCE_YOUR_CALM, _) if data == "header_list_way_too_large"
        ));
    }
}

#[tokio::test]
async fn fragmented_header_list_rejects_late_pseudo_after_discarded_regular_field() {
    let mut codec = fragmented_header_codec(Kind::Headers, &[b"\x00\x03x-a\x01v", b"\x84"]);
    codec.set_max_recv_headers(0);
    let headers = poll_frame!(Headers, codec);
    assert!(headers.is_over_size());
    assert!(headers.is_malformed());
}

#[tokio::test]
async fn fragmented_header_list_rejects_repeated_pseudo_after_discard() {
    let mut codec = fragmented_header_codec(Kind::Headers, &[b"\x82\x87", b"\x86"]);
    codec.set_max_recv_header_list_size(64);
    let headers = poll_frame!(Headers, codec);
    assert!(headers.is_over_size());
    assert!(headers.is_malformed());
}

#[tokio::test]
async fn fragmented_header_list_remembers_early_connection_field() {
    let fragments: &[&[u8]] = &[b"\x82\x00\x0aconnection\x05close", b"\x40\x03x-a\x01", b"v"];
    let mut wire = fragmented_header_frames(Kind::Headers, fragments);
    frame::Head::new(Kind::Headers, 0x04, StreamId::from(3)).encode(1, &mut wire);
    wire.push(0xbe); // The regular field inserted by the previous block.
    let mut codec = raw_codec! { read => [wire,]; };

    let headers = poll_frame!(Headers, codec);
    assert!(headers.is_malformed());
    assert_eq!(headers.fields()["x-a"], "v");
    let headers = poll_frame!(Headers, codec);
    assert!(!headers.is_malformed());
    assert_eq!(headers.fields()["x-a"], "v");
    assert_closed!(codec);

    let mut codec = fragmented_header_codec(Kind::PushPromise, fragments);
    let push = poll_frame!(PushPromise, codec);
    assert!(push.is_malformed());
    assert_eq!(push.fields()["x-a"], "v");
    assert_closed!(codec);
}

#[tokio::test]
async fn update_max_frame_len_at_rest() {
    use rama_core::futures::StreamExt;
    use tokio::io::AsyncReadExt;

    h2_support::trace_init!();
    // TODO: add test for updating max frame length in flight as well?
    let mut codec = raw_codec! {
        read => [
            0, 0, 5, 0, 0, 0, 0, 0, 1,
            "hello",
            0, 64, 1, 0, 0, 0, 0, 0, 1,
            vec![0; 16_385],
        ];
    };

    assert_eq!(poll_frame!(Data, codec).payload(), &b"hello"[..]);

    codec.set_max_recv_frame_size(16_384);

    assert_eq!(codec.max_recv_frame_size(), 16_384);
    assert_eq!(
        codec.next().await.unwrap().unwrap_err().to_string(),
        "frame with invalid size"
    );

    // drain codec buffer
    let mut buf = Vec::new();
    codec.get_mut().read_to_end(&mut buf).await.unwrap();
}

#[tokio::test]
async fn read_goaway_with_debug_data() {
    let mut codec = raw_codec! {
        read => [
            // head
            0, 0, 22, 7, 0, 0, 0, 0, 0,
            // last_stream_id
            0, 0, 0, 1,
            // error_code
            0, 0, 0, 11,
            // debug_data
            "too_many_pings",
        ];
    };

    let data = poll_frame!(GoAway, codec);
    assert_eq!(data.reason(), Reason::ENHANCE_YOUR_CALM);
    assert_eq!(data.last_stream_id(), 1);
    assert_eq!(&**data.debug_data(), b"too_many_pings");

    assert_closed!(codec);
}

#[tokio::test]
async fn read_goaway_stream_id_not_zero() {
    let mut codec = raw_codec! {
        read => [
            // head, stream id 1
            0, 0, 8, 7, 0, 0, 0, 0, 1,
            // last_stream_id
            0, 0, 0, 0,
            // error_code
            0, 0, 0, 0,
        ];
    };

    poll_err!(codec);
}
