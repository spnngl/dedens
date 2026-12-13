//! QUIC listeners: the endpoint and its connections (D66), DNS over QUIC one query per stream (RFC 9250 §4.2), and
//! HTTP/3 connections handed to `http3.rs` (D84).

use std::cell::Cell;
use std::io;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use compio::BufResult;
use compio::io::AsyncWriteExt;
use compio::net::UdpSocket;
use compio::quic::{
    Connection, Endpoint, EndpointConfig, IdleTimeout, SendStream, ServerConfig, TransportConfig,
    VarInt,
};
use compio::runtime::JoinHandle;
use dedens_net::http3::H3_NO_ERROR;
use dedens_net::io::{Compio, Io as _};
use dedens_net::quic::{
    DOQ_NO_ERROR, DOQ_PROTOCOL_ERROR, QuicError, RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW,
    read_message as read_stream,
};
use dedens_net::tcp::frame;
use dedens_proto::edns::OptionCode;
use dedens_proto::{Query, Transport};
use socket2::Socket;

use super::http3::{H3_UNI_STREAMS, requests};
use super::isolate::{Listener, Origin};
use super::tcp::{TCP_PENDING, TCP_WRITE};
use super::upstream::answer;
use super::{Slot, Started, TCP_IDLE, Thread, local, start, supervised};

/// Serves the QUIC endpoint on `udp_socket` as `service`, as the listener `quic` or `https`, and pushes the endpoint
/// to `endpoints`, for [`close`] to end. A restarted loop takes the same endpoint: `wait_incoming` ends only once the
/// endpoint is closed, which only [`close`] does, once the loop is cancelled, so the loop does not end by itself, and
/// a panic leaves the endpoint as it was.
pub(super) fn quic_task(
    thread: &Rc<Thread>,
    udp_socket: Socket,
    config: ServerConfig,
    service: Service,
    endpoints: &mut Vec<Closing>,
) -> io::Result<JoinHandle<()>> {
    let (scheme, uni_streams, code) = match service {
        Service::Quic => ("quic", 0, VarInt::from_u32(DOQ_NO_ERROR)),
        Service::Https(_) => {
            let code = VarInt::from_u64(H3_NO_ERROR).unwrap_or(VarInt::MAX);
            ("https", H3_UNI_STREAMS, code)
        }
    };
    let name = Listener::new(scheme, local(&udp_socket));
    let serving = endpoint(udp_socket, config, uni_streams)?;
    let endpoint = serving.clone();
    endpoints.push(Closing { endpoint, code });
    let service = Rc::new(service);
    Ok(supervised(name, thread, move |name, thread| {
        quic(
            serving.clone(),
            Rc::clone(&service),
            name.clone(),
            Rc::clone(thread),
        )
    }))
}

/// A QUIC endpoint, and the code its protocol closes a connection with when there is no error to signal.
pub(super) struct Closing {
    endpoint: Endpoint,
    code: VarInt,
}

/// How long a stopped server gives its `CONNECTION_CLOSE` frames to go out (D157): a moment, as they leave at once.
const CLOSE_GRACE: Duration = Duration::from_millis(100);

/// Closes the connections of `endpoints` with their protocol's code for no error, `DOQ_NO_ERROR` (RFC 9250 §4.3) or
/// `H3_NO_ERROR` (RFC 9114 §5.3, §8.1), and waits [`CLOSE_GRACE`] for the frames to go out: their clients open new
/// connections at once instead of waiting out their idle timeout (D157). Queries in flight are lost, and asked again
/// by their clients.
pub(super) async fn close(endpoints: &[Closing]) {
    for Closing { endpoint, code } in endpoints {
        endpoint.close(*code, b"server stopped");
    }
    compio::time::sleep(CLOSE_GRACE).await;
}

/// The QUIC endpoint on `socket` with `config`: connections closed after [`TCP_IDLE`] without a packet (RFC 9250
/// §5.5.1), with [`TCP_PENDING`] queries in flight at most, and `uni_streams` the client may open: none for DNS over
/// QUIC (§4.2), [`H3_UNI_STREAMS`] for HTTP/3 (RFC 9114 §6.2). No DATAGRAM frame is read (D107): the receive buffer
/// is off, so quinn advertises no `max_datagram_frame_size` (RFC 9221 §3) and closes the connection on a DATAGRAM
/// frame from the peer. A peer may send [`RECEIVE_WINDOW`] bytes on the connection and [`STREAM_RECEIVE_WINDOW`] on a
/// stream before the reader returns credit (D119).
fn endpoint(socket: Socket, mut config: ServerConfig, uni_streams: u32) -> io::Result<Endpoint> {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(IdleTimeout::try_from(TCP_IDLE).ok())
        .max_concurrent_bidi_streams(
            u32::try_from(TCP_PENDING).map_or(VarInt::MAX, VarInt::from_u32),
        )
        .max_concurrent_uni_streams(VarInt::from_u32(uni_streams))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    let socket = UdpSocket::from_std(socket.into())?;
    Endpoint::new(socket, EndpointConfig::default(), Some(config), None)
}

/// What a QUIC endpoint serves.
pub(super) enum Service {
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// `DoH` over HTTP/3 at the path (RFC 8484, RFC 9114; D84).
    Https(Arc<str>),
}

/// `DOQ_INTERNAL_ERROR`: a stream left with no reply (RFC 9250 §4.3.2).
const DOQ_INTERNAL_ERROR: u32 = 0x1;

/// `DOQ_EXCESSIVE_LOAD`: a stream given up because its client does not read the reply (RFC 9250 §4.3.2).
const DOQ_EXCESSIVE_LOAD: u32 = 0x4;

/// Accepts the connections of one QUIC endpoint, up to [`TCP_CONNECTIONS`](super::tcp::TCP_CONNECTIONS) at once with those over TCP, and serves
/// each as `service` says. A client whose address is not validated gets a Retry (RFC 9000 §8.1.2) and no state or
/// slot: a spoofed source never sees it, so forged Initials cannot fill the slots.
async fn quic(endpoint: Endpoint, service: Rc<Service>, listener: Listener, thread: Rc<Thread>) {
    while let Some(incoming) = endpoint.wait_incoming().await {
        let peer = incoming.remote_address();
        // `action: drop` (D91): not even a Retry, no slot, no handshake; `refuse` answers each query.
        if thread.pipeline().drops(peer.ip()) {
            incoming.ignore();
            continue;
        }
        if !incoming.remote_address_validated() {
            if let Err(error) = incoming.retry() {
                tracing::debug!(%peer, %error, "QUIC retry failed");
            }
            continue;
        }
        let Some(slot) = thread.connections.take() else {
            tracing::debug!(%peer, "too many connections: refused");
            incoming.refuse();
            continue;
        };
        let connecting = match incoming.accept() {
            Ok(connecting) => connecting,
            Err(error) => {
                tracing::debug!(%peer, %error, "QUIC connection refused");
                continue;
            }
        };
        let (service, thread) = (Rc::clone(&service), Rc::clone(&thread));
        let origin = Origin::new(&listener, peer);
        // The task of each stream holds it too: the connection counts until the last one ends.
        let slot = Rc::new(slot);
        origin.clone().spawn(&Compio, async move {
            // Within `TCP_IDLE` in all, as DoT's (D47): the idle timer alone, reset by each packet, would let a
            // client trickle its ClientHello and hold the slot.
            let deadline = thread.io.now() + TCP_IDLE;
            match thread.io.timeout_at(deadline, connecting).await {
                Ok(Ok(connection)) => match &*service {
                    Service::Quic => streams(&connection, &origin, &thread, &slot).await,
                    Service::Https(path) => {
                        let budget = thread.h3.register(connection.clone(), &origin);
                        requests(connection, path, &origin, &thread, &budget, &slot).await;
                    }
                },
                Ok(Err(error)) => tracing::debug!(%peer, %error, "QUIC handshake failed"),
                Err(_) => tracing::debug!(%peer, "QUIC handshake timed out"),
            }
            drop(slot);
        });
    }
}

/// Answers the queries of one QUIC connection (RFC 9250 §4.2), each alone on a stream the client opened, as soon
/// as it can be; a stream not one query behind its length within [`TCP_IDLE`] is abandoned ([`Reply`]), and a query
/// breaking the protocol closes the connection with `DOQ_PROTOCOL_ERROR` (§4.3.3). A new stream must come within
/// [`TCP_IDLE`] of the later of the last stream taken and the last reply, unless a query is being answered, as an
/// HTTP/3 request does ([`Activity`]). Each stream's task holds the connection's `slot`.
async fn streams(connection: &Connection, origin: &Origin, thread: &Rc<Thread>, slot: &Rc<Slot>) {
    let activity = Rc::new(Activity::new());
    let mut taken = Instant::now();
    loop {
        let (send, mut recv) =
            match compio::time::timeout(activity.idle_left(taken), connection.accept_bi()).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => return,
                Err(_) if activity.idle_left(taken).is_zero() => return,
                Err(_) => continue,
            };
        taken = Instant::now();
        let (connection, thread, slot) = (connection.clone(), Rc::clone(thread), Rc::clone(slot));
        let flight = activity.fly();
        let from = origin.peer.ip();
        origin.clone().spawn(&Compio, async move {
            let _held = (slot, flight);
            let reply = Reply(Some(send));
            let read = compio::time::timeout(TCP_IDLE, read_stream(&mut recv)).await;
            match read {
                Ok(Ok(query)) if !breaks_doq(&query) => stream(&query, reply, from, &thread).await,
                Ok(Ok(_) | Err(QuicError::Framing)) => {
                    connection.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), b"");
                }
                Ok(Err(_)) | Err(_) => {}
            }
        });
    }
}

/// What a QUIC connection is answering, for its idle time (D47, D84): the queries or requests in flight, each holding
/// a [`Flight`], and when the last one ended.
pub(super) struct Activity {
    /// Queries or requests being answered.
    flights: Cell<usize>,
    /// When the last [`Flight`] ended, its reply sent or given up, or else when the activity began.
    landed: Cell<Instant>,
}

impl Activity {
    /// No query in flight, from now.
    pub(super) fn new() -> Self {
        Self {
            flights: Cell::new(0),
            landed: Cell::new(Instant::now()),
        }
    }

    /// Whether nothing is being answered.
    pub(super) fn quiet(&self) -> bool {
        self.flights.get() == 0
    }

    /// When the last query being answered ended, or the activity began.
    pub(super) fn landed(&self) -> Instant {
        self.landed.get()
    }

    /// A query taken: in flight until the flight is dropped.
    pub(super) fn fly(self: &Rc<Self>) -> Flight {
        self.flights.set(self.flights.get() + 1);
        Flight(Rc::clone(self))
    }

    /// What is left of the idle time of a connection whose last query was taken at `taken`: all of [`TCP_IDLE`]
    /// while one is being answered, closing the connection would lose its reply (RFC 9114 §5.1), else what
    /// [`TCP_IDLE`] leaves from the later of `taken` and the last reply: counted from the query alone, a reply 5 s
    /// late left the connection 5 s of idle time (D84).
    pub(super) fn idle_left(&self, taken: Instant) -> Duration {
        if self.quiet() {
            TCP_IDLE.saturating_sub(taken.max(self.landed()).elapsed())
        } else {
            TCP_IDLE
        }
    }
}

/// A query or request of an [`Activity`] being answered.
pub(super) struct Flight(Rc<Activity>);

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.flights.set(self.0.flights.get() - 1);
        self.0.landed.set(Instant::now());
    }
}

/// Whether `query` breaks DNS over QUIC: a Message ID other than 0 (RFC 9250 §4.2.1) or an edns-tcp-keepalive option
/// (§5.5.2). A query that does not read goes on, to be answered FORMERR.
fn breaks_doq(query: &[u8]) -> bool {
    Query::read(query).is_ok_and(|query| {
        query.header().id != 0
            || query.edns().is_some_and(|edns| {
                edns.options()
                    .any(|option| option.code() == OptionCode::KEEPALIVE)
            })
    })
}

/// The stream a query's reply goes out on, until it is written. A stream dropped with none, a query the pipeline
/// drops, one not read whole, one the client reset or a task that panicked, is reset with `DOQ_INTERNAL_ERROR`
/// (RFC 9250 §4.3.1, §4.3.2), not finished: a FIN with no response is a protocol error to the client (§4.3.3).
struct Reply(Option<SendStream>);

impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(VarInt::from_u32(DOQ_INTERNAL_ERROR));
        }
    }
}

/// Answers `query` on its stream `reply`, then finishes it: one reply, the first made.
async fn stream(query: &[u8], mut reply: Reply, from: IpAddr, thread: &Thread) {
    let pipeline = thread.pipeline();
    let mut first = None;
    let started = start(thread, &pipeline, query, Transport::Quic, from, |wire| {
        first = frame(wire);
        true
    });
    if let Some(framed) = first {
        respond(&mut reply, framed).await;
    }
    if let Some(Started::Upstream(upstream, slot)) = started {
        let deliver = async |framed| respond(&mut reply, framed).await;
        answer(thread, &pipeline, upstream, Transport::Quic, deliver).await;
        drop(slot);
    }
}

/// Writes `framed` on `reply` and finishes it, unless it was answered already; a write lasting [`TCP_WRITE`] is given
/// up and the stream reset with `DOQ_EXCESSIVE_LOAD` (RFC 9250 §4.3.2), as a TCP client reading too slowly loses
/// its connection (D47).
async fn respond(reply: &mut Reply, framed: Vec<u8>) {
    let Some(mut stream) = reply.0.take() else {
        return;
    };
    match compio::time::timeout(TCP_WRITE, stream.write_all(framed)).await {
        Ok(BufResult(Ok(()), _)) => {
            let _ = stream.finish();
        }
        Ok(_) => {}
        Err(_) => {
            let _ = stream.reset(VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
        }
    }
}

// The tests run sockets and a runtime, which loom's threads and locks cannot drive (D135).
#[cfg(test)]
#[cfg(not(dedens_loom))]
mod tests {
    use std::io::Read as _;
    use std::net::SocketAddr;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use compio::io::AsyncWriteExt;
    use compio::quic::{ClientBuilder, VarInt};
    use compio::runtime::{Runtime, spawn, spawn_blocking};
    use dedens_net::tcp::frame;
    use dedens_net::tls::{self, Presented, Trust};
    use dedens_proto::edns::EdnsOption;
    use dedens_proto::{Message, Question, RecordType};
    use dedens_server::Pipeline;
    use dedens_testkit::certificates::{NAME, certificates};
    use socket2::{Domain, Socket, Type};

    use super::{Service, breaks_doq, endpoint, quic};
    use crate::lists::Store;
    use crate::reload::Current;
    use crate::serve::isolate::Listener;
    use crate::serve::{Thread, UPSTREAM_QUERIES};

    /// A connection's slot is held until its last stream task ends, not only while it accepts streams: a client
    /// closing its connection with a query still asked upstream, of a server that stays silent, leaves the slot
    /// taken until that query gives up.
    #[test]
    fn a_quic_connection_holds_its_slot_while_a_stream_is_open() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let text = format!(
            "listen: ['127.0.0.1:53']\npipeline: [up]\nstages:\n  up:\n    type: forward\n    servers: ['{}']\n    timeout_ms: 1000\n    tries: 1\n",
            silent.local_addr().expect("its address")
        );
        let config = crate::config::read(
            &text,
            |_| None,
            (&Pipeline::default(), None),
            &mut Store::default(),
        )
        .expect("read");
        let current = Arc::new(Current::new(config.pipeline));
        let thread = Rc::new(Thread::new(current, UPSTREAM_QUERIES, Trust::default()));
        let ca = certificates();
        let presented =
            Presented::new(vec![ca.server.clone()], ca.key.clone_key()).expect("presented");
        let config = tls::quic_server_config(Arc::new(presented)).expect("a configuration");
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).expect("a socket");
        socket
            .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .expect("bound");
        let server = socket
            .local_addr()
            .ok()
            .and_then(|addr| addr.as_socket())
            .expect("its address");
        Runtime::new().expect("a runtime").block_on(async {
            let serving = endpoint(socket, config, 0).expect("an endpoint");
            let listener = Listener::new("quic", Some(server));
            let service = Rc::new(Service::Quic);
            let accepting = spawn(quic(serving, service, listener, Rc::clone(&thread)));
            let client = ClientBuilder::new_with_empty_roots()
                .with_custom_certificate(ca.ca.clone())
                .expect("a root")
                .with_no_crls()
                .with_alpn_protocols(&["doq"])
                .bind("127.0.0.1:0")
                .await
                .expect("an endpoint");
            let connection = client
                .connect(server, NAME, None)
                .expect("connecting")
                .await
                .expect("connected");
            let (mut send, _recv) = connection.open_bi_wait().await.expect("a stream");
            let name = "example.com.".parse().expect("a name");
            let query = Message::query(0, Question::new(name, RecordType::A))
                .to_vec()
                .expect("a query fits");
            send.write_all(frame(&query).expect("framed"))
                .await
                .0
                .expect("the query sent");
            send.finish().expect("finished");
            // The query is asked upstream, over TCP as it came over QUIC, once the silent server reads it.
            let asked = spawn_blocking(move || {
                let (mut upstream, _) = silent.accept()?;
                upstream.set_read_timeout(Some(Duration::from_secs(5)))?;
                upstream.read(&mut [0; 512]).map(|_| upstream)
            })
            .await
            .expect("no panic")
            .expect("asked upstream within 5 s");
            connection.close(VarInt::from_u32(0), b"");
            compio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(thread.connections.used.get(), 1, "the slot went first");
            let start = Instant::now();
            while thread.connections.used.get() > 0 && start.elapsed() < Duration::from_secs(5) {
                compio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(thread.connections.used.get(), 0, "the slot is held still");
            drop((asked, accepting));
        });
    }

    /// RFC 9250 §4.3.3: a Message ID other than 0 and an edns-tcp-keepalive option break DNS over QUIC.
    #[test]
    fn doq_queries_have_id_0_and_no_keepalive() {
        let name: dedens_proto::Name<'static> = "example.com.".parse().expect("a name");
        let query = |id, keepalive| {
            let mut query = Message::query(id, Question::new(name.clone(), RecordType::A));
            if keepalive && let Some(edns) = &mut query.edns {
                edns.options.push(EdnsOption::Keepalive(None));
            }
            query.to_vec().expect("a query fits")
        };
        assert!(!breaks_doq(&query(0, false)));
        assert!(breaks_doq(&query(1, false)));
        assert!(breaks_doq(&query(0, true)));
        assert!(!breaks_doq(b"not a query"));
    }
}
