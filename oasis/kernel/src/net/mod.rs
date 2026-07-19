//! Networking subsystem (hosted stub).
//!
//! Implements a tiny synchronous TCP API that delegates to host sockets
//! for unit tests.  The real kernel would implement Ethernet/ARP/IP/TCP
//! in-kernel (or via a userspace stack) — the point of exposing it here
//! is to document the socket ABI the package manager expects.

use std::io::{Read, Write};
use std::net::TcpStream;

#[derive(Debug)]
pub struct Socket {
    inner: Option<TcpStream>,
}

impl Socket {
    pub fn new_tcp() -> Self { Self { inner: None } }

    pub fn connect(&mut self, host: &str, port: u16) -> std::io::Result<()> {
        let s = TcpStream::connect(format!("{host}:{port}"))?;
        self.inner = Some(s);
        Ok(())
    }

    pub fn send_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.inner.as_mut().ok_or(err_notconn())?.write_all(b)
    }

    pub fn recv_exact(&mut self, mut b: &mut [u8]) -> std::io::Result<()> {
        self.inner.as_mut().ok_or(err_notconn())?.read_exact(&mut b)
    }
}

fn err_notconn() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotConnected, "not connected")
}
