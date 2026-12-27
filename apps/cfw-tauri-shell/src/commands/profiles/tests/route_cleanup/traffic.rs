//! Local receivers answer with their own tag and a per-socket counter.
//! A reconnect cannot satisfy the next exchange on the original client.
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
};

const GREETING: &[u8] = &[5, 1, 0];
const REQUEST: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1];
const SUCCESS: &[u8] = &[5, 0, 0, 1, 127, 0, 0, 1, 0, 0];

async fn expect(stream: &mut TcpStream, bytes: &[u8]) {
    let mut received = vec![0; bytes.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, bytes);
}

pub(super) async fn listen() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

// Use the same local-only endpoint setup as the native worker tests.
// Selecting the host address by UDP connect sends no packets. The profile
// validator deliberately disallows a literal loopback upstream.
pub(super) fn private_address() -> Ipv4Addr {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).unwrap();
    let IpAddr::V4(ip) = socket.local_addr().unwrap().ip() else {
        unreachable!()
    };
    assert!(ip.is_private(), "a private IPv4 test interface is required");
    ip
}

pub(super) struct Receiver {
    pub port: u16,
    pub commits: mpsc::Receiver<oneshot::Sender<()>>,
}

pub(super) async fn receiver(servers: &mut JoinSet<()>, tag: u8, address: Ipv4Addr) -> Receiver {
    let (events, commits) = mpsc::channel(1);
    let listener = TcpListener::bind((address, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    servers.spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                result = clients.join_next(), if !clients.is_empty() => result.unwrap().unwrap(),
                accepted = listener.accept() => {
                    let (mut socket, peer) = accepted.unwrap();
                    if peer.ip() != address {continue;}
                    let events = events.clone();
                    clients.spawn(async move {
                        if tag != b'D' {
                            expect(&mut socket,GREETING).await;
                            socket.write_all(&[5,0]).await.unwrap();
                            expect(&mut socket, REQUEST).await;
                            socket.read_u16().await.unwrap();
                            socket.write_all(SUCCESS).await.unwrap();
                        }
                        let mut n = 0u8;
                        loop {
                            match socket.read_u8().await {
                                Ok(b'?') => (),
                                Ok(b'!') => {
                                    // Commit once, then withhold the response until the
                                    // test releases it out of band after cleanup.
                                    n += 1;
                                    let (release, ready) = oneshot::channel();
                                    events.try_send(release).unwrap();
                                    ready.await.unwrap();
                                    socket.write_all(&[tag,n]).await.unwrap();
                                    continue;
                                }
                                Ok(_) => panic!("unexpected test byte"),
                                Err(e) if matches!(e.kind(),std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => break,
                                Err(e) => panic!("{e}"),
                            }
                            n+=1;
                            socket.write_all(&[tag,n]).await.unwrap();
                        }
                    });
                }
            }
        }
    });
    Receiver { port, commits }
}

pub(super) struct Flow {
    pub via: u8,
    client: TcpStream,
    ordinal: u8,
}

impl Flow {
    pub async fn open(mixed: u16, destination: u16, socks: bool) -> Self {
        let mut client = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
        if socks {
            client.write_all(GREETING).await.unwrap();
            expect(&mut client, &[5, 0]).await;
            client.write_all(REQUEST).await.unwrap();
            client.write_u16(destination).await.unwrap();
            expect(&mut client, &[5, 0, 0]).await;
            let addr_len = match client.read_u8().await.unwrap() {
                1 => 4,
                4 => 16,
                other => panic!("unexpected SOCKS bind address family {other}"),
            };
            client.read_exact(&mut vec![0; addr_len + 2]).await.unwrap();
        } else {
            let address = format!("127.0.0.1:{destination}");
            client
                .write_all(
                    format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut reply = Vec::new();
            while !reply.ends_with(b"\r\n\r\n") {
                assert!(reply.len() < 4096);
                reply.push(client.read_u8().await.unwrap());
            }
            assert!(reply.starts_with(b"HTTP/1.1 200"));
        }
        client.write_u8(b'?').await.unwrap();
        let via = client.read_u8().await.unwrap();
        assert!(matches!(via, b'A' | b'B' | b'D'));
        assert_eq!(client.read_u8().await.unwrap(), 1);
        Self {
            via,
            client,
            ordinal: 1,
        }
    }

    pub async fn begin_write(&mut self, receiver: &mut Receiver) -> oneshot::Sender<()> {
        self.client.write_u8(b'!').await.unwrap();
        receiver.commits.recv().await.unwrap()
    }

    pub async fn response(&mut self) {
        self.ordinal += 1;
        expect(&mut self.client, &[self.via, self.ordinal]).await;
    }

    pub async fn reuse(&mut self) {
        self.client.write_u8(b'?').await.unwrap();
        self.response().await;
    }

    pub fn rule<'a>(&self, snapshot: &'a cfw_controller::ConnectionsSnapshot) -> &'a str {
        let port = self.client.local_addr().unwrap().port().to_string();
        let mut found = snapshot
            .connections
            .iter()
            .filter(|conn| conn.metadata.source_port == port);
        let rule = &found.next().expect("test flow missing from snapshot").rule;
        assert!(found.next().is_none() && !rule.is_empty());
        rule
    }

    pub async fn closed(&mut self) {
        match self.client.read(&mut [0]).await {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("old flow was not closed: {other:?}"),
        }
    }
}
