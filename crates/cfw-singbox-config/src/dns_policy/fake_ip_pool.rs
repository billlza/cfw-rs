//! The address pools the Tunnel projection's fake-IP DNS server answers from.
//!
//! Neither pool is globally routed: 198.19.0.0/16 lies in the benchmarking
//! block 198.18.0.0/15, and 2001:2:ffff::/48 in the IETF protocol assignments
//! block 2001::/23. These constants are the only definition of the pools: the
//! projection writes them and [`is_fake_ip_pool_address`] reads them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPV4_NETWORK: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 0);
const IPV4_PREFIX: u32 = 16;
const IPV6_NETWORK: Ipv6Addr = Ipv6Addr::new(0x2001, 0x2, 0xffff, 0, 0, 0, 0, 0);
const IPV6_PREFIX: u32 = 48;

/// The IPv4 pool as the projection writes it.
pub(super) fn ipv4_range() -> String {
    format!("{IPV4_NETWORK}/{IPV4_PREFIX}")
}

/// The IPv6 pool as the projection writes it.
pub(super) fn ipv6_range() -> String {
    format!("{IPV6_NETWORK}/{IPV6_PREFIX}")
}

/// True when `address` lies in a pool the fake-IP DNS server answers from.
/// An IPv4-mapped IPv6 address is judged as its IPv4 address.
pub fn is_fake_ip_pool_address(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            u32::from(address) >> (32 - IPV4_PREFIX)
                == u32::from(IPV4_NETWORK) >> (32 - IPV4_PREFIX)
        }
        IpAddr::V6(address) => {
            u128::from(address) >> (128 - IPV6_PREFIX)
                == u128::from(IPV6_NETWORK) >> (128 - IPV6_PREFIX)
        }
    }
}
