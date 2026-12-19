//! Independently frame UDP fragments so mutations reach the reassembly cache.
#![no_main]
#![expect(
    clippy::unwrap_used,
    reason = "fixed link parameters and bounded packet buffers"
)]

use libfuzzer_sys::fuzz_target;
use rama::{
    net::ip::{
        IpProtocol, Ipv4Header, dispatch::Dispatcher, internet_checksum, io::memory::linked_pair,
    },
    udp::{
        DatagramMetadata, DatagramSocket,
        userspace::{Policy, SocketOptions, Stack, wire::Checksum},
    },
};
use std::{
    io::IoSliceMut,
    task::{Context, Poll, Waker},
};

fn inject(stack: &Stack, offset: u16, end: Option<u16>, data: &[u8]) {
    let len = if end.is_some() { 12 } else { 10 };
    let size = 10 + len + data.len();
    let mut out = vec![0; 20 + size];
    let body = Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    )
    .encode_header(&[], size, &mut out)
    .unwrap();
    body[..8].copy_from_slice(&[0, 1, 0, 2, 0, 8, 0, 0]);
    body[8..10].copy_from_slice(&((size - 8) as u16).to_be_bytes());
    body[10..14].copy_from_slice(&[3, len as u8, 0, (10 + len) as u8]);
    body[18..20].copy_from_slice(&offset.to_be_bytes());
    if let Some(value) = end {
        body[20..22].copy_from_slice(&value.to_be_bytes());
    }
    body[10 + len..].copy_from_slice(data);
    let sum = internet_checksum(&body[8..]);
    body[8..10].copy_from_slice(&if sum == 0 { u16::MAX } else { sum }.to_be_bytes());
    let _admitted = Dispatcher::default()
        .dispatch(&out, |_, input| Some(stack.input(input)))
        .unwrap();
}

fuzz_target!(|bytes: &[u8]| {
    let [mode, rest @ ..] = bytes else { return };
    if !(2..=1400).contains(&rest.len()) {
        return;
    }
    let (a, _b) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, _driver) = Stack::new(a, Policy::default()).unwrap();
    let mut socket = stack
        .bind_with(
            "192.0.2.2:2".parse().unwrap(),
            SocketOptions {
                udp_options: true,
                receive_checksum: Checksum::OmitIpv4,
                ..Default::default()
            },
        )
        .unwrap();
    let mut output = [0; 1500];
    let mut meta = [DatagramMetadata::empty()];
    let mut receive = |out: &mut [u8]| {
        socket.poll_recv(
            &mut Context::from_waker(Waker::noop()),
            &mut [IoSliceMut::new(out)],
            &mut meta,
        )
    };
    if mode & 1 == 0 {
        let split = 1 + usize::from(*mode) % (rest.len() - 1);
        inject(
            &stack,
            (8 + split) as u16,
            Some((8 + rest.len()) as u16),
            &rest[split..],
        );
        assert!(receive(&mut output).is_pending());
        inject(&stack, 8, None, &rest[..split]);
        assert!(matches!(receive(&mut output), Poll::Ready(Ok(1))));
        assert_eq!(&output[..rest.len()], rest);
    } else {
        for piece in rest.chunks(12).take(64) {
            if let [a, b, c, d, body @ ..] = piece {
                let offset = if a & 1 == 0 {
                    8 + u16::from(*b)
                } else {
                    u16::from_be_bytes([*a, *b])
                };
                let end = if c & 1 == 0 {
                    None
                } else {
                    Some(u16::from_be_bytes([*c >> 1, *d]))
                };
                inject(&stack, offset, end, body);
                let _result = receive(&mut output);
            }
        }
    }
});
