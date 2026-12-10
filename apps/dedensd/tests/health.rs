//! `dedensd` answering kubelet's HTTP probes on its `health` listener (D222; RFC 9112 §3, RFC 9110 §15): the probe of
//! `testdata/health/kubelet.http`, sent as kubelet sends it.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};

use crate::util::Server;

/// A server forwarding nowhere, answering probes on a port of its own.
fn configured(listen: &str) -> String {
    format!(
        "listen: ['{listen}']\nhealth: '127.0.0.1:0'\npipeline: [up]\nstages:\n  up:\n    type: forward\n    servers: ['192.0.2.1']\n"
    )
}

/// The address `server` answers probes on, as it logged it.
pub(crate) fn health(server: &mut Server) -> SocketAddr {
    let bound = server
        .event("answering health probes")
        .expect("the health listener bound");
    let address = bound["fields"]["address"].as_str().expect("its address");
    address.parse().expect("a socket address")
}

/// The response to `head`, whole: the server closes the connection after it.
pub(crate) fn probe(health: SocketAddr, head: &[u8]) -> String {
    let mut stream = TcpStream::connect(health).expect("connected");
    stream.write_all(head).expect("sent");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read to the close");
    response
}

#[test]
fn kubelet_probes_are_answered_once_the_listeners_are_bound() {
    let mut server = Server::configured(configured);
    let health = health(&mut server);
    let kubelet = std::fs::read(dedens_testkit::path("health/kubelet.http")).expect("the capture");
    // "serving" is logged once every DNS listener is bound, the gate opened before.
    let ready = probe(health, &kubelet);
    assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"), "{ready}");
    assert!(
        ready.ends_with("\r\nConnection: close\r\n\r\nok\n"),
        "{ready}"
    );
    let live = probe(health, b"HEAD /livez HTTP/1.1\r\nHost: dedensd\r\n\r\n");
    assert!(live.starts_with("HTTP/1.1 200 OK\r\n"), "{live}");
    assert!(live.ends_with("\r\n\r\n"), "HEAD has no body: {live}");
    let other = probe(health, b"GET /metrics HTTP/1.1\r\nHost: dedensd\r\n\r\n");
    assert!(other.starts_with("HTTP/1.1 404 Not Found\r\n"), "{other}");
}

/// D55: the health listener is bound at start; a reload that moves it warns and keeps it.
#[cfg(unix)]
#[test]
fn a_reload_keeps_the_health_listener() {
    let mut server = Server::configured(configured);
    let health = health(&mut server);
    let moved = configured(&server.addr.to_string())
        .replace("health: '127.0.0.1:0'", "health: '127.0.0.1:9'");
    std::fs::write(&server.config, moved).expect("rewritten");
    server.hang_up();
    assert!(server.event("changes to `health` take a restart").is_some());
    assert!(server.event("reloaded").is_some());
    let ready = probe(health, b"GET /readyz HTTP/1.1\r\n\r\n");
    assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"), "{ready}");
}
