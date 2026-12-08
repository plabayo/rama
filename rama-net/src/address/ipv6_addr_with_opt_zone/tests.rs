use core::net::SocketAddr;

use std::collections::BTreeSet;

use ahash::HashSet;

#[cfg(all(feature = "std", any(target_vendor = "apple", target_os = "linux")))]
use crate::socket::interface_index_by_name;

use super::*;
use crate::test_hash::hash;

#[test]
fn equality_hashing_and_order_agree_on_applicable_zones() {
    for (ip, scoped) in [
        ("fe80::1", true),
        ("febf::1", true),
        ("ff01::1", true),
        ("ff0d::1", true),
        ("2001:4860::1", false),
        ("ff00::1", false),
        ("ff0e::1", false),
        ("ff0f::1", false),
        ("::1", false),
    ] {
        let ip = ip.parse::<Ipv6Addr>().unwrap();
        let plain = Ipv6AddrWithOptZone::from(ip);
        let one = plain.with_scope_id(1);
        let two = plain.with_scope_id(2);
        let addresses = [two, plain, one, one];

        assert_eq!(one.is_scope_dependent(), scoped, "{ip}");
        assert_eq!(one == two, !scoped, "{ip}");
        if !scoped {
            assert_eq!(hash(&plain), hash(&two), "{ip}");
        }
        assert_eq!(
            one.partial_cmp(&two),
            Some(if scoped {
                Ordering::Less
            } else {
                Ordering::Equal
            })
        );
        let expected = if scoped { 3 } else { 1 };
        assert_eq!(HashSet::from_iter(addresses).len(), expected, "{ip}");
        assert_eq!(BTreeSet::from(addresses).len(), expected, "{ip}");

        assert!(one.eq_ip(&two));
        assert!(one.eq_exact(&one));
        assert!(!one.eq_exact(&two));
        assert!(!one.eq_ip(&Ipv6AddrWithOptZone::new(Ipv6Addr::UNSPECIFIED, 1)));
    }
}

#[test]
fn accessors_and_setters_keep_the_raw_zone() {
    const PLAIN: Ipv6AddrWithOptZone = Ipv6AddrWithOptZone::from_ip(Ipv6Addr::LOCALHOST);
    const ZONED: Ipv6AddrWithOptZone = PLAIN.with_scope_id(9);
    assert_eq!(ZONED.ip_addr(), Ipv6Addr::LOCALHOST);
    assert_eq!(ZONED.scope_id(), 9);
    assert!(ZONED.has_scope());
    assert!(!ZONED.is_plain());

    let mut address = ZONED;
    address.set_scope_id(0);
    assert!(address.is_plain());
    assert!(address.eq_exact(&PLAIN));
    assert_eq!(Ipv6Addr::from(ZONED), Ipv6Addr::LOCALHOST);
}

#[test]
fn conversions_keep_ip_and_zone_and_attach_the_requested_port() {
    for (text, scope) in [("fe80::a", 9), ("::1", 0), ("::1", 12)] {
        let ip = text.parse::<Ipv6Addr>().unwrap();
        let address = Ipv6AddrWithOptZone::new(ip, scope);
        let original = SocketAddressV6::new(ip, 5050, 123, scope);
        let std = SocketAddrV6::new(ip, 5050, 123, scope);

        assert!(address.eq_exact(&original.into()));
        assert!(address.eq_exact(&Ipv6AddrWithOptZone::from(&original)));
        assert!(address.eq_exact(&std.into()));

        let port = 443;
        let expected = SocketAddrV6::new(ip, port, 0, scope);
        let socket = address.with_port(port);
        assert!(address.eq_exact(&socket.into()));
        assert_eq!(SocketAddrV6::from(socket), expected);
        assert_eq!(
            address.into_socket_address(port).into_std(),
            SocketAddr::V6(expected)
        );
        assert_eq!(
            SocketAddrV6::from(SocketAddressV6::from((address, port))),
            expected
        );
        assert_eq!(
            SocketAddress::from((address, port)).into_std(),
            SocketAddr::V6(expected)
        );
    }
}

#[test]
fn text_and_serde_use_a_bare_ipv6_address_with_an_applicable_zone() {
    for (input, output, stored_zone, output_zone) in [
        ("fe80:0:0::1%003", "fe80::1%3", 3, 3),
        ("fe80::1%0", "fe80::1", 0, 0),
        (
            "ff0d::1%4294967295",
            "ff0d::1%4294967295",
            u32::MAX,
            u32::MAX,
        ),
        ("::1%3", "::1%3", 3, 3),
        ("ff0e::1%4", "ff0e::1%4", 4, 4),
        ("::1", "::1", 0, 0),
    ] {
        let address: Ipv6AddrWithOptZone = input.parse().unwrap();
        assert_eq!(address.scope_id(), stored_zone);
        assert_eq!(address.to_string(), output);
        let json = serde_json::to_string(&address).unwrap();
        assert_eq!(json, serde_json::to_string(output).unwrap());
        let decoded: Ipv6AddrWithOptZone = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, address);
        assert_eq!(decoded.scope_id(), output_zone);
    }
}

#[test]
fn rejects_malformed_ipv6_addresses_and_zones() {
    for input in [
        "",
        "127.0.0.1",
        "fe80::1%",
        "fe80::1%eth0",
        "fe80::1%+3",
        "fe80::1%-1",
        "fe80::1%3%4",
        "fe80::1%4294967296",
        "%3",
        "[::1]",
        "[fe80::1%3]:443",
        "fe80::1%3 ",
        "z::1",
    ] {
        Ipv6AddrWithOptZone::try_from(input).unwrap_err();
        let json = serde_json::to_string(input).unwrap();
        serde_json::from_str::<Ipv6AddrWithOptZone>(&json).unwrap_err();
    }
    serde_json::from_str::<Ipv6AddrWithOptZone>("3").unwrap_err();
}

#[cfg(all(feature = "std", any(target_vendor = "apple", target_os = "linux")))]
#[test]
fn interface_names_resolve_only_in_interface_zones() {
    let name = if cfg!(target_vendor = "apple") {
        "lo0"
    } else {
        "lo"
    };
    let parse = |s: &str| Ipv6AddrWithOptZone::parse_with_zone_lookup(s, interface_index_by_name);
    let index = interface_index_by_name(name).unwrap().get();
    assert_eq!(parse(&format!("fe80::1%{name}")).unwrap().scope_id, index);
    assert_eq!(parse("fe80::1%17").unwrap().scope_id, 17);
    parse("fe80::1%rama-missing").unwrap_err();
    parse(&format!("2001:db8::1%{name}")).unwrap_err();
    parse(&format!("ff05::1%{name}")).unwrap_err();
}
