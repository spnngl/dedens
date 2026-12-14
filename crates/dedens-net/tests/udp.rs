//! UDP pool on the loopback address (RFC 1035 §4.2.1, RFC 5452 §9.2).

use std::io;
use std::time::{Duration, Instant};

use compio::BufResult;
use compio::net::UdpSocket;
use dedens_net::io::Udp;
use dedens_net::udp::UdpPool;
use dedens_proto::edns::EdnsOption;

use crate::util::loopback::{CLOSED, answer, id, query_with_id, read_query, udp_responder};

/// Room for any datagram of these tests.
const SIZE: usize = 1232;

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[compio::test]
async fn a_query_gets_its_response() {
    let server = udp_responder(|query| Some(answer(query, Vec::new()))).await;
    let pool = UdpPool::new(4);
    let mut query = pool.query(server, 0, 7).await.expect("a socket");
    query.send(&query_with_id(7)).await.expect("sent");
    let response = query.recv(soon()).await.expect("received");
    assert_eq!(response.as_deref().map(id), Some(7));
}

#[compio::test]
async fn the_os_picks_the_source_port() {
    let server = udp_responder(|_| None).await;
    let query = UdpPool::new(4).query(server, 0, 1).await.expect("a socket");
    assert_ne!(query.local_addr().port(), 0);
}

/// Queries on one socket each get the response with their ID, the later one first here.
#[compio::test]
async fn queries_on_one_socket_get_their_own_responses() {
    let server = udp_responder(|query| Some(answer(query, Vec::new()))).await;
    let pool = UdpPool::new(4);
    let mut first = pool.query(server, 1, 1).await.expect("a socket");
    let mut second = pool.query(server, 5, 2).await.expect("a socket");
    assert_eq!(first.local_addr(), second.local_addr());
    first.send(&query_with_id(1)).await.expect("sent");
    second.send(&query_with_id(2)).await.expect("sent");
    let two = second.recv(soon()).await.expect("received");
    let one = first.recv(soon()).await.expect("received");
    assert_eq!(
        (one.as_deref().map(id), two.as_deref().map(id)),
        (Some(1), Some(2))
    );
}

/// A datagram sent without waiting (`Udp::try_send_to`, D123) arrives whole, and its length is what the send says.
#[compio::test]
async fn a_datagram_sent_without_waiting_arrives_whole() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("bound");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bound");
    let peer = client.local_addr().expect("its address");
    // Connected: a datagram from elsewhere on the loopback address is not the one sent.
    let server_addr = server.local_addr().expect("its address");
    client.connect(server_addr).await.expect("connected");
    let datagram = query_with_id(9);
    let sent = Udp::try_send_to(&server, &datagram, peer).expect("sent");
    assert_eq!(sent, datagram.len());
    // A datagram queued between `bind` and `connect` is still there: read on until the one sent.
    let receiving = async {
        loop {
            let BufResult(received, buffer) = client.recv_from(Vec::with_capacity(SIZE)).await;
            if received.expect("received").0 == datagram.len() && buffer == datagram {
                break;
            }
        }
    };
    compio::time::timeout(Duration::from_secs(5), receiving)
        .await
        .expect("received within 5 s");
}

#[compio::test]
async fn sockets_are_picked_modulo_the_pool_size() {
    let server = udp_responder(|_| None).await;
    let pool = UdpPool::new(2);
    let port = async |pick| {
        let query = pool.query(server, pick, 1).await.expect("a socket");
        query.local_addr().port()
    };
    let (a, b, c) = (port(0).await, port(1).await, port(2).await);
    assert_ne!(a, b);
    assert_eq!(a, c);
}

/// A response with an ID nobody waits for is dropped; the query takes the next with its own, from a new ID on.
#[compio::test]
async fn a_query_waits_for_its_id() {
    let server = udp_responder(|query| Some(answer(query, Vec::new()))).await;
    let pool = UdpPool::new(1);
    let mut query = pool.query(server, 0, 3).await.expect("a socket");
    query.send(&query_with_id(4)).await.expect("sent");
    let early = query
        .recv(Instant::now() + Duration::from_millis(50))
        .await
        .expect("no error");
    assert_eq!(early, None);
    query.expect(5);
    query.send(&query_with_id(5)).await.expect("sent");
    let response = query.recv(soon()).await.expect("received");
    assert_eq!(response.as_deref().map(id), Some(5));
}

#[compio::test]
async fn a_late_response_still_arrives_after_the_deadline() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
    let addr = server.local_addr().expect("an address");
    let pool = UdpPool::new(1);
    let mut query = pool.query(addr, 0, 9).await.expect("a socket");
    query.send(&query_with_id(9)).await.expect("sent");
    let early = query
        .recv(Instant::now() + Duration::from_millis(20))
        .await
        .expect("no error");
    assert_eq!(early, None);
    // The server answers only now.
    let (sent_query, from) = read_query(&server).await.expect("a query");
    let BufResult(sent, _) = server.send_to(answer(&sent_query, Vec::new()), from).await;
    sent.expect("sent");
    let late = query.recv(soon()).await.expect("received");
    assert_eq!(late.as_deref().map(id), Some(9));
}

/// A datagram shorter than the one before comes out whole: the receive buffer keeps no stale bytes.
#[compio::test]
async fn a_short_response_after_a_long_one_comes_out_whole() {
    // The response to ID 1 is padded, to ID 2 not.
    let options = |id| match id {
        1 => vec![EdnsOption::Padding(400)],
        _ => Vec::new(),
    };
    let server = udp_responder(move |query| Some(answer(query, options(id(query))))).await;
    let pool = UdpPool::new(1);
    for n in [1, 2] {
        let mut waiting = pool.query(server, 0, n).await.expect("a socket");
        let query = query_with_id(n);
        waiting.send(&query).await.expect("sent");
        let response = waiting.recv(soon()).await.expect("received");
        assert_eq!(response, Some(answer(&query, options(n))));
    }
}

/// The sockets of a pool receive into one buffer (D50): a short response on one after a long one on another comes
/// out whole, and each to its own query.
#[compio::test]
async fn sockets_sharing_the_buffer_each_get_their_own_datagram() {
    let options = |id| match id {
        1 => vec![EdnsOption::Padding(400)],
        _ => Vec::new(),
    };
    let server = udp_responder(move |query| Some(answer(query, options(id(query))))).await;
    let pool = UdpPool::new(2);
    let (mut long, mut short) = (
        pool.query(server, 0, 1).await.expect("a socket"),
        pool.query(server, 1, 2).await.expect("a socket"),
    );
    assert_ne!(long.local_addr(), short.local_addr());
    let (one, two) = (query_with_id(1), query_with_id(2));
    long.send(&one).await.expect("sent");
    let first = long.recv(soon()).await.expect("received");
    short.send(&two).await.expect("sent");
    let second = short.recv(soon()).await.expect("received");
    assert_eq!(
        (first, second),
        (
            Some(answer(&one, options(1))),
            Some(answer(&two, options(2)))
        )
    );
}

/// RFC 6891 §6.2.3: a datagram comes whole, whatever size the queries on the socket advertised.
#[compio::test]
async fn a_large_datagram_comes_whole() {
    let padded = || vec![EdnsOption::Padding(4000)];
    let server = udp_responder(move |query| Some(answer(query, padded()))).await;
    let pool = UdpPool::new(1);
    let mut query = pool.query(server, 0, 3).await.expect("a socket");
    let sent = query_with_id(3);
    query.send(&sent).await.expect("sent");
    let response = query.recv(soon()).await.expect("received");
    assert_eq!(response, Some(answer(&sent, padded())));
}

/// The socket is connected: an ICMP port unreachable reaches the query waiting on it.
#[compio::test]
async fn a_closed_port_is_refused() {
    let pool = UdpPool::new(1);
    let mut query = pool.query(CLOSED, 0, 3).await.expect("a socket");
    query.send(&query_with_id(3)).await.expect("sent");
    let refused = query.recv(soon()).await.map_err(|error| error.kind());
    assert_eq!(refused, Err(io::ErrorKind::ConnectionRefused));
}

/// An error of the socket goes to the queries that sent on it, not to one that sent nothing yet.
#[compio::test]
async fn an_error_skips_a_query_that_sent_nothing() {
    let pool = UdpPool::new(1);
    let mut sending = pool.query(CLOSED, 0, 3).await.expect("a socket");
    let mut quiet = pool.query(CLOSED, 0, 4).await.expect("a socket");
    sending.send(&query_with_id(3)).await.expect("sent");
    let refused = sending.recv(soon()).await.map_err(|error| error.kind());
    assert_eq!(refused, Err(io::ErrorKind::ConnectionRefused));
    let nothing = quiet
        .recv(Instant::now() + Duration::from_millis(50))
        .await
        .map_err(|error| error.kind());
    assert_eq!(nothing, Ok(None));
}

/// A query dropped stops taking datagrams: those with its ID that come later do not reach the next query's.
#[compio::test]
async fn a_dropped_query_takes_no_more_datagrams() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
    let addr = server.local_addr().expect("an address");
    let pool = UdpPool::new(1);
    let gone = pool.query(addr, 0, 7).await.expect("a socket");
    gone.send(&query_with_id(7)).await.expect("sent");
    let (sent_query, from) = read_query(&server).await.expect("a query");
    drop(gone);
    // Many, delivered before the next query waits.
    for _ in 0..64 {
        let BufResult(sent, _) = server.send_to(answer(&sent_query, Vec::new()), from).await;
        sent.expect("sent");
    }
    compio::time::sleep(Duration::from_millis(100)).await;
    let mut next = pool.query(addr, 0, 7).await.expect("a socket");
    next.send(&query_with_id(7)).await.expect("sent");
    let (sent_query, _) = read_query(&server).await.expect("a query");
    let BufResult(sent, _) = server.send_to(answer(&sent_query, Vec::new()), from).await;
    sent.expect("sent");
    let response = next
        .recv(Instant::now() + Duration::from_secs(1))
        .await
        .expect("received");
    assert_eq!(response.as_deref().map(id), Some(7));
}

/// A query dropped takes only its own datagrams with it: another's, received but not read yet, stays.
#[compio::test]
async fn a_dropped_query_leaves_the_others_datagrams() {
    let server = udp_responder(|query| Some(answer(query, Vec::new()))).await;
    let pool = UdpPool::new(1);
    let gone = pool.query(server, 0, 1).await.expect("a socket");
    let mut kept = pool.query(server, 0, 2).await.expect("a socket");
    gone.send(&query_with_id(1)).await.expect("sent");
    kept.send(&query_with_id(2)).await.expect("sent");
    compio::time::sleep(Duration::from_millis(100)).await;
    drop(gone);
    let response = kept
        .recv(Instant::now() + Duration::from_secs(1))
        .await
        .expect("received");
    assert_eq!(response.as_deref().map(id), Some(2));
}

/// One more query than a socket once kept datagrams for: every response arrives though none is read yet.
#[compio::test]
async fn sixty_five_queries_on_one_socket_all_complete() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
    let addr = server.local_addr().expect("an address");
    let pool = UdpPool::new(1);
    let mut queries = Vec::new();
    for n in 1..=65 {
        let query = pool.query(addr, 0, n).await.expect("a socket");
        query.send(&query_with_id(n)).await.expect("sent");
        queries.push(query);
    }
    let mut received = Vec::new();
    for _ in 0..queries.len() {
        received.push(read_query(&server).await.expect("a query"));
    }
    for (query, from) in received {
        let BufResult(sent, _) = server.send_to(answer(&query, Vec::new()), from).await;
        sent.expect("sent");
    }
    // All received by the socket's task before any query reads.
    compio::time::sleep(Duration::from_millis(100)).await;
    for (n, query) in (1..=65).zip(&mut queries) {
        let response = query.recv(soon()).await.expect("received");
        assert_eq!(response.as_deref().map(id), Some(n));
    }
}

/// A query flooded with datagrams of its ID takes no room from the others on its socket.
#[compio::test]
async fn a_flooded_query_leaves_the_others_their_responses() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
    let addr = server.local_addr().expect("an address");
    let pool = UdpPool::new(1);
    let flooded = pool.query(addr, 0, 1).await.expect("a socket");
    let mut other = pool.query(addr, 0, 2).await.expect("a socket");
    flooded.send(&query_with_id(1)).await.expect("sent");
    other.send(&query_with_id(2)).await.expect("sent");
    let mut received = Vec::new();
    for _ in 0..2 {
        let (query, from) = read_query(&server).await.expect("a query");
        received.push((id(&query), query, from));
    }
    let to = |n| received.iter().find(|(of, ..)| *of == n).expect("a query");
    let (_, flood, from) = to(1);
    for _ in 0..200 {
        let BufResult(sent, _) = server.send_to(answer(flood, Vec::new()), *from).await;
        sent.expect("sent");
    }
    let (_, query, from) = to(2);
    let BufResult(sent, _) = server.send_to(answer(query, Vec::new()), *from).await;
    sent.expect("sent");
    compio::time::sleep(Duration::from_millis(100)).await;
    let response = other.recv(soon()).await.expect("received");
    assert_eq!(response.as_deref().map(id), Some(2));
}
