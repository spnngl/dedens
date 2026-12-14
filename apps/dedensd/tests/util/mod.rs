//! Shared by the tests running `dedensd`: a running server with its configuration file (`server`), DNS over
//! UDP and TCP with the standard library, a loopback HTTP server of files (`http`), and a loopback API server of
//! Kubernetes (`kubernetes`).

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::time::Duration;

use dedens_net::tcp::frame;
use dedens_proto::Message;

mod http;
pub(crate) mod kubernetes;
mod server;

/// A reply decoded as a capture is: without a broken rule.
pub(crate) use dedens_testkit::message as decode;
pub(crate) use http::{Files, tld_list};
pub(crate) use server::{Server, config, write_config, write_key};

/// The query, under `id`, that the captured response `case` answers, as sent.
pub(crate) fn query_for(case: &str, id: u16) -> Vec<u8> {
    dedens_testkit::query(case, id)
        .to_vec()
        .expect("a query fits")
}

/// A loopback upstream that never answers.
pub(crate) fn silent() -> (UdpSocket, SocketAddr) {
    let udp = UdpSocket::bind("127.0.0.1:0").expect("a UDP port");
    let addr = udp.local_addr().expect("its address");
    (udp, addr)
}

/// What `dedensd validate` makes of the configuration `text`: its exit code and its stderr.
pub(crate) fn validate(text: &str) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_dedensd"))
        .arg("validate")
        .arg("--config")
        .arg(write_config(text))
        .output()
        .expect("dedensd runs");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The reply over UDP to `query`.
pub(crate) fn ask_udp(server: SocketAddr, query: &[u8]) -> Message<'static> {
    let socket = udp_to(server, Duration::from_secs(10));
    socket.send(query).expect("sent");
    decode(&receive(&socket).expect("a reply"))
}

/// A UDP socket connected to `server`, its receives given up after `timeout`. Connected, so the kernel drops a
/// datagram from anywhere else instead of the test taking it for the reply: the port it was given may have been
/// another socket's, whose peers still send to it (a QUIC endpoint of a server just killed probes its clients gone).
/// What was queued between `bind` and `connect` is read away first: `connect` does not purge it.
pub(crate) fn udp_to(server: SocketAddr, timeout: Duration) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a UDP port");
    socket.connect(server).expect("connected");
    socket.set_nonblocking(true).expect("non-blocking");
    let mut buf = vec![0; 65535];
    while socket.recv(&mut buf).is_ok() {}
    socket.set_nonblocking(false).expect("blocking");
    socket.set_read_timeout(Some(timeout)).expect("a timeout");
    socket
}

/// The next datagram on `socket`. An interrupted receive is waited again: a compio runtime the test ran on this
/// thread before (an `io_uring` one on Linux) may still deliver its completions' work to the thread, which breaks a
/// receive with a timeout off with `EINTR`.
pub(crate) fn receive(socket: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; 65535];
    loop {
        match socket.recv(&mut buf) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            received => {
                buf.truncate(received?);
                return Ok(buf);
            }
        }
    }
}

/// The reply over a new TCP connection to `query`.
pub(crate) fn ask_tcp(server: SocketAddr, query: &[u8]) -> Message<'static> {
    let mut stream = TcpStream::connect(server).expect("connected");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a timeout");
    stream.write_all(&framed(query)).expect("sent");
    decode(&read_framed(&mut stream).expect("a reply"))
}

/// `wire` behind its two-byte length (RFC 1035 §4.2.2).
pub(crate) fn framed(wire: &[u8]) -> Vec<u8> {
    frame(wire).expect("a message fits")
}

/// The next message of a TCP stream, `None` at its end.
pub(crate) fn read_framed(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0; 2];
    stream.read_exact(&mut len).ok()?;
    let mut message = vec![0; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut message).ok()?;
    Some(message)
}
