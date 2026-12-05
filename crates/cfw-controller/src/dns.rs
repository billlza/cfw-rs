//! Address lookups through the engine's own resolver, `GET /dns/query`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::Deserialize;

use crate::ControllerError;

/// The pinned engine bounds one query at 10 seconds (`C.DNSTimeout`). A lookup
/// waits a little longer, so a failure the engine reports arrives as its
/// answer rather than as this client's timeout. A caller whose own deadline
/// covers lookups allows them at least this long.
pub const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(12);

/// The address record a lookup asks the engine for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressRecord {
    A,
    Aaaa,
}

impl AddressRecord {
    pub(crate) const fn query_type(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }

    /// The record's type number in the answer section.
    const fn type_number(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }

    fn address(self, data: &str) -> Option<IpAddr> {
        match self {
            Self::A => data.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
            Self::Aaaa => data.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        }
    }
}

/// The engine's reply to one query as the pinned engine writes it
/// (`experimental/clashapi/dns.go`): `Status` is the response code, and
/// `Answer`, left out when empty, lists the answer section with each record's
/// type number and its data after the record header.
#[derive(Debug, Deserialize)]
pub(crate) struct DnsQueryReply {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<DnsAnswerRecord>,
}

#[derive(Debug, Deserialize)]
struct DnsAnswerRecord {
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

impl DnsQueryReply {
    /// The addresses of `record` in the answer section. Other records, such as
    /// the CNAME chain that leads to them, are skipped. A response code other
    /// than success, or an address record whose data is no address of its
    /// family, fails the lookup.
    pub(crate) fn addresses(self, record: AddressRecord) -> Result<Vec<IpAddr>, ControllerError> {
        if self.status != 0 {
            return Err(ControllerError::DnsResponseCode { code: self.status });
        }
        self.answer
            .into_iter()
            .filter(|answer| answer.record_type == record.type_number())
            .map(|answer| {
                record
                    .address(&answer.data)
                    .ok_or(ControllerError::MalformedDnsAnswer {
                        record: record.query_type(),
                    })
            })
            .collect()
    }
}
