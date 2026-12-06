//! Tunnel a TCP connection through a SOCKS5 proxy, then send a trivial
//! request over the tunnel, which starts at the target's first byte, and
//! print the first chunk of the reply.
//!
//! Bring a SOCKS5 proxy up first (for example the one spawned by
//! tests/proxy.sh on 127.0.0.1:1080), then:
//!
//! ```sh
//! cargo run --example std_socks5 -- 127.0.0.1:1080 example.com 80
//! ```

use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

use io_proxy::{
    client::{HANDLE, IO, run},
    socks::v5::{address::Socks5Address, connect::socks5_connect},
};

fn main() {
    env_logger::init();

    let mut args = env::args().skip(1);
    let proxy = args.next().unwrap_or_else(|| "127.0.0.1:1080".into());
    let host = args.next().unwrap_or_else(|| "example.com".into());
    let port: u16 = args
        .next()
        .unwrap_or_else(|| "80".into())
        .parse()
        .expect("target port");

    let mut stream = TcpStream::connect(&proxy).expect("connect to proxy");
    let timeout = Some(Duration::from_secs(60));
    stream.set_read_timeout(timeout).expect("set read timeout");
    stream
        .set_write_timeout(timeout)
        .expect("set write timeout");

    let target = Socks5Address::new(&host, port).expect("build target address");
    let connect = socks5_connect(IO, HANDLE, &target, None);
    run(&mut stream, connect).expect("socks5 handshake");

    let request = format!("GET / HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");

    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).expect("read response");
    print!("{}", String::from_utf8_lossy(&buf[..n]));
}
