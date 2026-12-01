//! The fake-IP pools: what the Tunnel projection writes, and the addresses
//! `is_fake_ip_pool_address` admits, are the same two networks.

use super::*;
use crate::is_fake_ip_pool_address;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn projected_fake_ip_server() -> Value {
    let mut source = source();
    source["dns"]["fake_ip"] = json!({"exclude":["+.lan"]});
    let profile = ValidatedSingBoxProfile::parse(&source.to_string()).expect("fake-IP profile");
    let settings = EngineSettings {
        enable_ipv6: true,
        ..EngineSettings::default()
    };
    let runtime: Value = serde_json::from_str(
        profile
            .project(PROFILE_ID, ProjectionMode::Tunnel, &settings)
            .expect("projected fake-IP profile")
            .as_json(),
    )
    .expect("JSON");
    runtime["dns"]["servers"]
        .as_array()
        .expect("DNS servers")
        .iter()
        .find(|server| server["type"] == "fakeip")
        .cloned()
        .expect("fake-IP server")
}

fn network<A>(range: &Value) -> (A, u32)
where
    A: std::str::FromStr,
    A::Err: std::fmt::Debug,
{
    let (address, prefix) = range
        .as_str()
        .expect("range")
        .split_once('/')
        .expect("CIDR");
    (
        address.parse().expect("network address"),
        prefix.parse().expect("prefix"),
    )
}

#[test]
fn the_projection_writes_exactly_the_pools_the_predicate_admits() {
    let server = projected_fake_ip_server();
    assert_eq!(server["inet4_range"], "198.19.0.0/16");
    assert_eq!(server["inet6_range"], "2001:2:ffff::/48");

    let (address, prefix) = network::<Ipv4Addr>(&server["inet4_range"]);
    let first = u32::from(address);
    let last = first | (u32::MAX >> prefix);
    for (candidate, inside) in [
        (first, true),
        (last, true),
        (first - 1, false),
        (last + 1, false),
    ] {
        let candidate = Ipv4Addr::from(candidate);
        assert_eq!(
            is_fake_ip_pool_address(IpAddr::V4(candidate)),
            inside,
            "{candidate}"
        );
    }

    let (address, prefix) = network::<Ipv6Addr>(&server["inet6_range"]);
    let first = u128::from(address);
    let last = first | (u128::MAX >> prefix);
    for (candidate, inside) in [
        (first, true),
        (last, true),
        (first - 1, false),
        (last + 1, false),
    ] {
        let candidate = Ipv6Addr::from(candidate);
        assert_eq!(
            is_fake_ip_pool_address(IpAddr::V6(candidate)),
            inside,
            "{candidate}"
        );
    }
}

#[test]
fn a_mapped_address_counts_as_its_ipv4_address_and_nothing_else_is_a_pool_address() {
    for (address, inside) in [
        ("::ffff:198.19.0.9", true),
        ("::ffff:198.20.0.9", false),
        ("::ffff:127.0.0.1", false),
        ("93.184.216.34", false),
        ("198.18.0.1", false),
        ("127.0.0.1", false),
        ("2001:2::1", false),
        ("2606:4700::1111", false),
    ] {
        assert_eq!(
            is_fake_ip_pool_address(address.parse().expect("address")),
            inside,
            "{address}"
        );
    }
}
