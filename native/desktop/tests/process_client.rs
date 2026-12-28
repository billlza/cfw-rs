//! Standalone Windows process fixture. Each launch sends an ordinary proxied
//! POST and a tunneled POST. Its caller chooses the image name, not the exit.
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};

fn response(s: &mut TcpStream) {
    let mut header = Vec::new();
    let mut byte = [0];
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        s.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
    }
    assert!(header.starts_with(b"HTTP/1.1 200 "));
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mixed: u16 = args.next().unwrap().parse().unwrap();
    let port: u16 = args.next().unwrap().parse().unwrap();
    let nonce: u32 = args.next().unwrap().parse().unwrap();
    assert!(args.next().is_none());
    let wait = Duration::from_secs(8);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed));
    for connect in [false, true] {
        let mut client = TcpStream::connect_timeout(&addr, wait).unwrap();
        client.set_read_timeout(Some(wait)).unwrap();
        client.set_write_timeout(Some(wait)).unwrap();
        let host = format!("127.0.0.1:{port}");
        let path = if connect {
            write!(client, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            response(&mut client);
            "/route".to_string()
        } else {
            format!("http://{host}/route")
        };
        let id = nonce * 2 + u32::from(connect);
        let data = std::array::from_fn::<_, 81, _>(|i| id.to_be_bytes()[i % 4] ^ (i as u8));
        write!(client,"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 81\r\nConnection: close\r\n\r\n").unwrap();
        client.write_all(&data).unwrap();
        response(&mut client);
        let mut body = [0; 157];
        client.read_exact(&mut body).unwrap();
        assert!(matches!(body[0], b'A' | b'B' | b'P'));
        for (i, byte) in body[1..].iter().enumerate() {
            assert_eq!(*byte, data[i % 81] ^ 0xa5);
        }
        println!("{id} {}", body[0] as char);
    }
}
