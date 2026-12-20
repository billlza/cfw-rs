//! One native UDP binding per IP family. This measures the desktop process,
//! never a browser's WebRTC policy. The server is fixed and the datagram
//! socket is connected so another peer cannot supply the observation.
use super::{DiagnosticsGate, types::Observation};
use serde::Serialize;
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

#[derive(Serialize)]
pub(crate) struct UdpReport {
    ipv4: Observation<IpAddr>,
    ipv6: Observation<IpAddr>,
    observed_at_ms: u64,
}

pub(crate) async fn check(gate: &DiagnosticsGate) -> Result<UdpReport, String> {
    let start = gate.network_revision()?;
    let slot = gate
        .resolvers
        .clone()
        .try_acquire_owned()
        .map_err(|_| "resolver_busy")?;
    let addresses = timeout(
        Duration::from_secs(4),
        tokio::task::spawn_blocking(move || {
            let _permit = slot;
            ("stun.cloudflare.com", 3478)
                .to_socket_addrs()
                .map(|a| a.take(32).collect::<Vec<_>>())
        }),
    )
    .await
    .map_err(|_| "resolver_timeout")?
    .map_err(|_| "resolver_failed")?
    .map_err(|_| "name_resolution_failed")?;
    let report = observe_families(&addresses).await?;
    if start != gate.network_revision()? {
        return Err("network_changed".into());
    }
    Ok(report)
}

// Keep the successful family even if the other one times out. The outer
// network revision gate still rejects a report gathered across routes.
async fn observe_families(addresses: &[SocketAddr]) -> Result<UdpReport, String> {
    let (v4, v6) = tokio::join!(
        probe(addresses.iter().find(|a| a.is_ipv4()).copied()),
        probe(addresses.iter().find(|a| a.is_ipv6()).copied())
    );
    Ok(UdpReport {
        ipv4: v4.into(),
        ipv6: v6.into(),
        observed_at_ms: super::timestamp()?,
    })
}
async fn probe(server: Option<SocketAddr>) -> Result<IpAddr, &'static str> {
    let server = server.ok_or("no_address_for_family")?;
    timeout(Duration::from_secs(4), async move {
        let socket = UdpSocket::bind(if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await
        .map_err(|_| "udp_bind_failed")?;
        socket
            .connect(server)
            .await
            .map_err(|_| "udp_connect_failed")?;
        let mut req = [0u8; 20];
        req[1] = 1;
        req[4..8].copy_from_slice(&COOKIE);
        req[8..].copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..12]);
        if socket.send(&req).await.map_err(|_| "udp_send_failed")? != req.len() {
            return Err("udp_send_incomplete");
        }
        let mut data = [0u8; 2049];
        let n = socket
            .recv(&mut data)
            .await
            .map_err(|_| "udp_receive_failed")?;
        let ip = decode(&data[..n], &req)?;
        if ip.is_ipv4() != server.is_ipv4() {
            return Err("address_family_changed");
        }
        Ok(ip)
    })
    .await
    .map_err(|_| "udp_timeout")?
}
// RFC 8489 sections 5, 14.2. Require the complete padded attribute list,
// never accept a prefix or an address from a different transaction.
fn decode(msg: &[u8], request: &[u8; 20]) -> Result<IpAddr, &'static str> {
    const BAD: &str = "invalid_stun_response";
    if !(20..=2048).contains(&msg.len())
        || msg[..2] != [1, 1]
        || msg[4..20] != request[4..]
        || usize::from(u16::from_be_bytes([msg[2], msg[3]])) + 20 != msg.len()
    {
        return Err(BAD);
    }
    let mut attrs = &msg[20..];
    let mut address = None;
    while !attrs.is_empty() {
        let header = attrs.get(..4).ok_or(BAD)?;
        let n = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let field = attrs.get(4..4 + n).ok_or(BAD)?;
        if header[..2] == [0, 0x20] {
            if address.is_some() || field.first() != Some(&0) {
                return Err(BAD);
            }
            let mut bytes = [0u8; 16];
            match (n, field.get(1)) {
                (8, Some(1)) | (20, Some(2)) => {}
                _ => return Err(BAD),
            }
            for (i, b) in field[4..].iter().enumerate() {
                bytes[i] = b ^ request[4 + i]
            }
            address = Some(if n == 8 {
                IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                IpAddr::from(bytes)
            });
        }
        attrs = attrs.get(4 + n.next_multiple_of(4)..).ok_or(BAD)?;
    }
    address.ok_or("stun_address_not_provided")
}
#[cfg(test)]
mod tests {
    use super::*;
    fn reply(req: &[u8; 20]) -> Vec<u8> {
        let mut answer = req.to_vec();
        answer[0] = 1;
        answer[3] = 12;
        answer.extend_from_slice(&[
            0,
            32,
            0,
            8,
            0,
            1,
            0,
            1,
            192 ^ 0x21,
            0x12,
            2 ^ 0xa4,
            4 ^ 0x42,
        ]);
        answer
    }
    #[test]
    fn rejects_truncation_wrong_transaction_and_malformed_padding() {
        let mut req = [0; 20];
        req[4..8].copy_from_slice(&COOKIE);
        let mut data = reply(&req);
        for n in 0..data.len() {
            assert!(decode(&data[..n], &req).is_err())
        }
        data[11] ^= 1;
        assert!(decode(&data, &req).is_err());
        data[11] ^= 1;
        data.push(0);
        data[3] += 1;
        assert!(decode(&data, &req).is_err());
    }
    #[tokio::test]
    async fn an_ipv6_timeout_does_not_discard_an_observed_ipv4_exit() {
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let addresses = [v4.local_addr().unwrap(), v6.local_addr().unwrap()];
        let reply_once = async {
            let mut request = [0u8; 20];
            let (size, client) = v4.recv_from(&mut request).await.unwrap();
            assert_eq!(size, 20);
            v4.send_to(&reply(&request), client).await.unwrap();
            // Receive the second request but leave that socket silent.
            assert_eq!(v6.recv_from(&mut request).await.unwrap().0, 20);
        };
        let report = timeout(Duration::from_secs(8), async {
            let (result, ()) = tokio::join!(observe_families(&addresses), reply_once);
            result.unwrap()
        })
        .await
        .unwrap();
        assert!(
            matches!(report.ipv4, Observation::Observed { value } if value == IpAddr::from([192,0,2,4]))
        );
        assert!(matches!(
            report.ipv6,
            Observation::Failed {
                reason: "udp_timeout"
            }
        ));
    }

    #[tokio::test]
    async fn real_loopback_binding() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut req = [0; 20];
            let (n, from) = server.recv_from(&mut req).await.unwrap();
            assert_eq!(n, 20);
            server.send_to(&reply(&req), from).await.unwrap();
        });
        assert_eq!(
            probe(Some(addr)).await.unwrap(),
            IpAddr::from([192, 0, 2, 4])
        );
        worker.await.unwrap()
    }
}
