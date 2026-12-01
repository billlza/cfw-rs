//! Real SOCKS negotiation proves that the public resolver runs before proxy
//! dispatch; rejecting the selected proxy must not create a direct retry.
use super::fetch::*;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct TestResolver(SocketAddr);
impl Resolve for TestResolver {
    fn resolve(&self, _: Name) -> Resolving {
        let address = self.0;
        Box::pin(async move { Ok(Box::new([address].into_iter()) as Addrs) })
    }
}

fn local_proxy(port: u16, answers: SubscriptionAnswers) -> SubscriptionRoute {
    SubscriptionRoute {
        transport: SubscriptionTransport::LocalProxy(port),
        answers,
    }
}

/// Accepts one SOCKS5 client, checks its CONNECT names `destination`:443 as a
/// numeric IPv4 address, and refuses it.
fn expect_numeric_connect(
    listener: tokio::net::TcpListener,
    destination: [u8; 4],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            connection.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0; greeting[1] as usize];
            connection.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0));
            connection.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0u8; 10];
            connection.read_exact(&mut connect).await.unwrap();
            assert_eq!(&connect[..4], &[5, 1, 0, 1]);
            assert_eq!(&connect[4..8], &destination);
            assert_eq!(&connect[8..], &443u16.to_be_bytes());
            connection
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        })
        .await
        .expect("bounded real proxy handshake")
    })
}

#[tokio::test]
async fn subscription_proxy_receives_only_checked_numeric_destinations_and_failure_is_terminal() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed = expect_numeric_connect(listener, [1, 1, 1, 1]);
    let client = subscription_client_with_resolver(
        local_proxy(port, SubscriptionAnswers::Public),
        TestResolver("1.1.1.1:443".parse().unwrap()),
    )
    .unwrap();
    let error = client
        .get("https://provider.example/")
        .send()
        .await
        .unwrap_err();
    assert!(error.is_connect());
    observed.await.unwrap();
}

/// Tunnel + System Proxy: the engine's fake-IP answer goes to its own mixed
/// listener as the numeric address, which the engine maps back to the name.
#[tokio::test]
async fn a_running_tunnel_hands_its_fake_ip_answer_to_the_engine_as_a_numeric_destination() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed = expect_numeric_connect(listener, [198, 19, 0, 9]);
    let client = subscription_client_with_resolver(
        local_proxy(port, SubscriptionAnswers::PublicOrTunnelFakeIp),
        TestResolver("198.19.0.9:443".parse().unwrap()),
    )
    .unwrap();
    let error = client
        .get("https://provider.example/")
        .send()
        .await
        .unwrap_err();
    assert!(error.is_connect());
    observed.await.unwrap();
}

#[tokio::test]
async fn subscription_proxy_cannot_bypass_private_dns_rejection() {
    for (answer, answers) in [
        ("192.168.1.2:443", SubscriptionAnswers::Public),
        ("192.168.1.2:443", SubscriptionAnswers::PublicOrTunnelFakeIp),
        ("198.19.0.9:443", SubscriptionAnswers::Public),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = subscription_client_with_resolver(
            local_proxy(listener.local_addr().unwrap().port(), answers),
            TestResolver(answer.parse().unwrap()),
        )
        .unwrap();
        assert!(
            client
                .get("https://provider.example/")
                .send()
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "{answer} {answers:?}"
        );
    }
}
