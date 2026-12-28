//! A local timing gate for the real controller. A test may hold a write
//! before forwarding it and again after the engine replies. No mock response,
//! additional API authority, or connection to an external address is involved.
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};

struct Hold {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}
pub(super) struct Checkpoint {
    entered: oneshot::Receiver<()>,
    resume: oneshot::Sender<()>,
}
fn checkpoint() -> (Hold, Checkpoint) {
    let (tx, rx) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    (
        Hold {
            entered: tx,
            resume: wait,
        },
        Checkpoint {
            entered: rx,
            resume: release,
        },
    )
}
impl Hold {
    async fn pause(self) {
        self.entered.send(()).expect("missing gate observer");
        self.resume.await.expect("gate abandoned");
    }
}
impl Checkpoint {
    pub(super) async fn reach(self) -> oneshot::Sender<()> {
        timeout(Duration::from_secs(3), self.entered)
            .await
            .expect("change missed timing gate")
            .expect("controller stopped");
        self.resume
    }
}

#[derive(Clone, Default)]
pub(super) struct Relay(Arc<Mutex<Option<(Hold, Hold)>>>);

impl Relay {
    pub(super) fn arm(&self) -> (Checkpoint, Checkpoint) {
        let (before, start) = checkpoint();
        let (after, end) = checkpoint();
        assert!(self.0.lock().unwrap().replace((before, after)).is_none());
        (start, end)
    }

    pub(super) fn start(tasks: &mut JoinSet<()>, listener: TcpListener, backend: u16) -> Self {
        let gate = Self::default();
        let relay = gate.clone();
        tasks.spawn(async move {
            let mut clients=JoinSet::new();
            loop {
                tokio::select!{
                    result=clients.join_next(), if !clients.is_empty()=> result.unwrap().unwrap(),
                    incoming=listener.accept()=> {
                        let (socket,peer)=incoming.unwrap();
                        assert!(peer.ip().is_loopback());
                        let relay=relay.clone();
                        clients.spawn(async move{
                            if let Err(e)=relay.forward(socket,backend).await {
                                // Stopping a dashboard stream cancels its websocket.
                                match e.kind(){
                                    io::ErrorKind::BrokenPipe|io::ErrorKind::ConnectionAborted|io::ErrorKind::ConnectionReset=>{},
                                    _=>panic!("loopback relay: {e}"),
                                }
                            }
                        });
                    }
                }
            }
        });
        gate
    }

    async fn forward(&self, mut from: TcpStream, port: u16) -> io::Result<()> {
        // The controller client uses HTTP/1 and fixed-length JSON writes.
        // Close non-upgrade requests individually so a reused connection
        // cannot cross a checkpoint without being noticed.
        let mut request = [0u8; 8192];
        let mut n = 0;
        let end = loop {
            if n == request.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let len = from.read(&mut request[n..]).await?;
            if len == 0 {
                return Ok(());
            }
            n += len;
            if let Some(pos) = request[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header =
            std::str::from_utf8(&request[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
        let is_write = header.starts_with("PUT /proxies/") || header.starts_with("PATCH /configs");
        let upgrade = header
            .lines()
            .any(|s| s.eq_ignore_ascii_case("upgrade: websocket"));
        let mut to = TcpStream::connect(("127.0.0.1", port)).await?;
        if upgrade {
            to.write_all(&request[..n]).await?;
        } else {
            let mut new = Vec::with_capacity(end + 24);
            let mut size = 0;
            for line in header.lines().filter(|s| !s.is_empty()) {
                if let Some((key, value)) = line.split_once(':') {
                    if key.eq_ignore_ascii_case("connection") {
                        continue;
                    }
                    if key.eq_ignore_ascii_case("content-length") {
                        size = value
                            .trim()
                            .parse::<usize>()
                            .map_err(|_| io::ErrorKind::InvalidData)?;
                    }
                }
                new.extend_from_slice(line.as_bytes());
                new.extend_from_slice(b"\r\n");
            }
            new.extend_from_slice(b"Connection: close\r\n\r\n");
            if size > request.len() - end || n > end + size {
                return Err(io::ErrorKind::InvalidData.into());
            }
            from.read_exact(&mut request[n..end + size]).await?;
            new.extend_from_slice(&request[end..end + size]);
            let hold = if is_write {
                self.0.lock().unwrap().take()
            } else {
                None
            };
            if let Some((before, after)) = hold {
                before.pause().await;
                to.write_all(&new).await?;
                let mut status = [0; 12];
                to.read_exact(&mut status).await?;
                assert!(
                    status.starts_with(b"HTTP/1.1 2"),
                    "mutation was not accepted"
                );
                after.pause().await;
                from.write_all(&status).await?;
            } else {
                to.write_all(&new).await?;
            }
        }
        copy_bidirectional(&mut from, &mut to).await?;
        Ok(())
    }
}
