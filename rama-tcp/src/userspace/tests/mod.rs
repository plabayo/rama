//! Shared virtual-time connection and packet helpers.

use super::wire::*;
use super::{
    Policy, Role,
    proto::{Connection, Failure, State},
};
use rama_net::ip::{IpPacket, IpProtocol, dispatch::Dispatcher};
use std::time::Duration as T;

mod codec;
mod connection;
mod driver;
mod flow_control;
mod group;
mod lab;
mod ports;
mod recovery;
mod reuse;

fn endpoints(v6: bool, a: Policy, b: Policy) -> (Connection, Connection) {
    let (x, y) = if v6 {
        ("[2001:db8::1]:4000", "[2001:db8::2]:80")
    } else {
        ("192.0.2.1:4000", "192.0.2.2:80")
    };
    let x = x.parse().unwrap();
    let y = y.parse().unwrap();
    (
        Connection::new(x, y, a, Role::Active, u32::MAX - 5).unwrap(),
        Connection::new(y, x, b, Role::Passive, 700).unwrap(),
    )
}

fn send(c: &mut Connection, ms: u64) -> Vec<u8> {
    let mut out = vec![0; 1500];
    let n = c
        .transmit(T::from_millis(ms), &mut out)
        .unwrap()
        .unwrap_or_else(|| panic!("no output at {ms} from {:?}", c.events()));
    out.truncate(n);
    out
}

fn deliver(c: &mut Connection, ms: u64, b: &[u8]) {
    Dispatcher::default()
        .dispatch(b, |p, i| {
            assert_eq!(p, IpProtocol::TCP);
            c.input(T::from_millis(ms), i).unwrap();
            Some(())
        })
        .unwrap();
}

fn tcp(b: &[u8]) -> Segment<'_> {
    let p = IpPacket::parse(b).unwrap();
    Segment::parse(
        p.source(),
        p.destination(),
        p.upper_layer_payload().unwrap(),
    )
    .unwrap()
}

fn establish(a: &mut Connection, b: &mut Connection) {
    deliver(b, 1, &send(a, 0));
    deliver(a, 2, &send(b, 1));
    deliver(b, 3, &send(a, 2));
    assert_eq!(a.events().state, State::Established);
    assert_eq!(b.events().state, State::Established);
}

fn changed(b: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let ip = IpPacket::parse(b).unwrap();
    let mut segment = tcp(b);
    edit(&mut segment.header);
    let mut out = b.to_vec();
    let offset = b.len() - ip.upper_layer_payload().unwrap().len();
    segment
        .encode(ip.source(), ip.destination(), &mut out[offset..])
        .unwrap();
    out
}
