//! Local receivers answer with their own tag and a per-socket counter.
//! A reconnect cannot satisfy the next exchange on the original client.
use cfw_singbox_config::sha256_hex;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use uuid::Uuid;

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

type Ledger = Arc<Mutex<HashSet<String>>>;
type Commit = (String, oneshot::Sender<()>);

pub(super) struct Receiver {
    pub port: u16,
    pub commits: mpsc::Receiver<Commit>,
    ledger: Ledger,
}
impl Receiver {
    pub fn count(&self) -> usize {
        self.ledger.lock().unwrap().len()
    }
}

pub(super) async fn receiver(servers: &mut JoinSet<()>, tag: u8, address: Ipv4Addr) -> Receiver {
    receiver_with_probe(servers, tag, address, None).await
}

pub(super) async fn receiver_with_probe(
    servers: &mut JoinSet<()>,
    tag: u8,
    address: Ipv4Addr,
    probe: Option<Arc<super::automatic::Probe>>,
) -> Receiver {
    let (events, commits) = mpsc::channel(1);
    let ledger = Ledger::default();
    let records = ledger.clone();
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
                    let records=records.clone();
                    let probe = probe.clone();
                    clients.spawn(async move {
                        if !address.is_loopback() {
                            expect(&mut socket,GREETING).await;
                            socket.write_all(&[5,0]).await.unwrap();
                            expect(&mut socket, REQUEST).await;
                            let destination = socket.read_u16().await.unwrap();
                            socket.write_all(SUCCESS).await.unwrap();
                            if let Some(probe) = probe && probe.port == destination {
                                probe.answer(socket).await;
                                return;
                            }
                        }
                        receive(socket, tag, events,records).await;
                    });
                }
            }
        }
    });
    Receiver {
        port,
        commits,
        ledger,
    }
}

async fn receive(mut socket: TcpStream, tag: u8, events: mpsc::Sender<Commit>, ledger: Ledger) {
    let mut ordinal = 0u8;
    loop {
        let first = match socket.read_u8().await {
            Ok(b'P') if ordinal == 0 => {
                http_response(socket, tag).await;
                return;
            }
            Ok(b @ (b'?' | b'!')) => b,
            Ok(_) => panic!("unexpected test byte"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let mut request = [first; 81];
        socket.read_exact(&mut request[1..]).await.unwrap();
        ordinal += 1;
        if first == b'!' {
            // The commit is visible out of band, but the peer sees no
            // acknowledgment until after the dashboard's callback.
            let (release, ready) = oneshot::channel();
            let mut body = [0; 1247];
            socket.read_exact(&mut body).await.unwrap();
            let digest = sha256_hex(&body);
            assert!(
                ledger.lock().unwrap().insert(digest.clone()),
                "duplicate payload committed"
            );
            events.try_send((digest, release)).unwrap();
            ready.await.unwrap();
        }
        let mut bytes = [0; 157];
        bytes[0] = tag;
        bytes[1] = ordinal;
        for (i, byte) in bytes[2..].iter_mut().enumerate() {
            *byte = request[i % 81] ^ 0xa5;
        }
        if let Err(e) = socket.write_all(&bytes).await {
            // Only an intentionally withheld ACK can race a confirmed
            // close. The client separately asserts EOF or an exact reply.
            if first == b'!'
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                )
            {
                return;
            }
            panic!("response write: {e}");
        }
    }
}

// The copied Windows process client uses both HTTP requests and CONNECT.
async fn http_response(mut socket: TcpStream, tag: u8) {
    let mut head = vec![b'P'];
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"POST /route HTTP/1.1\r\n"));
    let mut request = [0; 81];
    socket.read_exact(&mut request).await.unwrap();
    let mut payload = [tag; 157];
    for (i, byte) in payload[1..].iter_mut().enumerate() {
        *byte = request[i % 81] ^ 0xa5;
    }
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 157\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    socket.write_all(&payload).await.unwrap();
    socket.shutdown().await.unwrap();
}

pub(super) struct Flow {
    pub via: u8,
    client: TcpStream,
    ordinal: u8,
    request: [u8; 81],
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
        Self::connected(client).await
    }

    pub async fn reference(port: u16) -> Self {
        Self::connected(TcpStream::connect(("127.0.0.1", port)).await.unwrap()).await
    }

    async fn connected(client: TcpStream) -> Self {
        let mut flow = Self {
            via: 0,
            client,
            ordinal: 0,
            request: [0; 81],
        };
        flow.reuse().await;
        flow
    }

    async fn send(&mut self, op: u8) {
        self.request[0] = op;
        let nonce = Uuid::new_v4();
        for (i, byte) in self.request[1..].iter_mut().enumerate() {
            *byte = nonce.as_bytes()[i % 16] ^ (i as u8);
        }
        self.client.write_all(&self.request).await.unwrap();
    }

    pub async fn begin_write(&mut self, receiver: &mut Receiver) -> Commit {
        self.send(b'!').await;
        let body = std::array::from_fn::<_, 1247, _>(|i| self.request[i % 81] ^ (i as u8));
        self.client.write_all(&body).await.unwrap();
        let event = receiver.commits.recv().await.unwrap();
        assert_eq!(event.0, sha256_hex(&body));
        event
    }

    pub async fn response(&mut self) {
        self.ordinal += 1;
        let mut reply = [0u8; 157];
        self.client.read_exact(&mut reply).await.unwrap();
        if self.ordinal == 1 {
            assert!(matches!(reply[0], b'A' | b'B' | b'D'));
            self.via = reply[0];
        }
        assert_eq!(reply[0], self.via);
        assert_eq!(reply[1], self.ordinal);
        for (i, byte) in reply[2..].iter().enumerate() {
            assert_eq!(*byte, self.request[i % 81] ^ 0xa5);
        }
    }

    pub async fn reuse(&mut self) {
        self.send(b'?').await;
        self.response().await;
    }

    pub fn rule<'a>(&self, snapshot: &'a cfw_controller::ConnectionsSnapshot) -> &'a str {
        let rule = &self.tracker(snapshot).rule;
        assert!(!rule.is_empty());
        rule
    }

    pub fn tracker<'a>(
        &self,
        snapshot: &'a cfw_controller::ConnectionsSnapshot,
    ) -> &'a cfw_controller::Connection {
        let port = self.client.local_addr().unwrap().port().to_string();
        let mut found = snapshot
            .connections
            .iter()
            .filter(|conn| conn.metadata.source_port == port);
        let tracker = found.next().expect("test flow missing from snapshot");
        assert!(found.next().is_none());
        tracker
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
