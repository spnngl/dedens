//! The NOTIFY client (RFC 1996, D217) against a secondary on the loopback address that answers as NSD 4.15.4
//! answered Knot DNS 3.6.2 in the captures of D203: the request as Knot's, the retries of §3.6, the datagrams waited
//! past, NOTIMP (§3.12), and a signed exchange (RFC 8945).

use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dedens_net::io::Compio;
use dedens_net::notify::{Answered, NotifyError, Retries, answer, notify, request};
use dedens_proto::{Flags, Message, Opcode, Rcode, Record};
use dedens_testkit::authoritative::{Peer, Recording, TSIG_KEY};
use dedens_testkit::dns;
use dedens_tsig::{Key, Keyring, verify_request};

use crate::util::read_message;

/// Retries short enough for a test: 3 sends 200 ms apart.
const RETRIES: Retries = Retries {
    wait: Duration::from_millis(200),
    sends: 3,
};

/// Knot's NOTIFY of `example.` to NSD and NSD's reply, in the recording `notify-command`.
fn captured() -> (Message<'static>, Vec<u8>) {
    let messages = Recording::read("notify-command").messages;
    let wire = |from| {
        (messages.iter())
            .find(|m| m.from == from)
            .expect("a message")
            .message
            .clone()
    };
    let knot = Message::decode(&wire(Peer::Client))
        .expect("a message")
        .message
        .into_owned();
    (knot, wire(Peer::Server))
}

/// The SOA Knot sent.
fn soa() -> Record<'static> {
    captured().0.answer[0].clone()
}

/// `message` with the ID of `request`.
fn with_id(message: &[u8], request: &[u8]) -> Vec<u8> {
    let mut message = message.to_vec();
    message[..2].copy_from_slice(&request[..2]);
    message
}

/// A secondary on one port of the loopback address: the `n`th request it reads, from 0, gets the datagrams
/// `reply(n, request)`; each request goes to the channel returned too.
fn secondary(
    reply: impl Fn(usize, &[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a UDP socket");
    let addr = socket.local_addr().expect("bound");
    let (requests, read) = mpsc::channel();
    thread::spawn(move || {
        let mut n = 0;
        while let Some((request, client)) = read_message(&socket) {
            let datagrams = reply(n, &request);
            let _ = requests.send(request);
            for datagram in datagrams {
                socket.send_to(&datagram, client).expect("sent");
            }
            n += 1;
        }
    });
    (addr, read)
}

/// NSD's reply to `request`.
fn nsd(request: &[u8]) -> Vec<u8> {
    with_id(&captured().1, request)
}

/// The key of the captures, as Knot holds it.
fn key() -> Key {
    Key::from_base64(
        dns(&format!("{}.", TSIG_KEY.name)),
        TSIG_KEY.algorithm.parse().expect("hmac-sha256"),
        TSIG_KEY.secret,
    )
    .expect("a valid secret")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// §4.5: the request is Knot's but for its ID and Knot's OPT record: opcode NOTIFY, AA, the zone's SOA as question,
/// and as answer (§3.7).
#[test]
fn rfc1996_s4_5_the_request_is_knots() {
    let (knot, _) = captured();
    let wire = request(&soa(), 7);
    let ours = Message::decode(&wire).expect("a message").message;
    assert_eq!(ours.header.id, 7);
    assert_eq!(ours.header.opcode, Opcode::NOTIFY);
    assert_eq!(ours.header.flags, knot.header.flags);
    assert_eq!(ours.header.flags, Flags::AA);
    assert_eq!((ours.questions, ours.answer), (knot.questions, knot.answer));
    assert!(ours.authority.is_empty() && ours.additional.is_empty() && ours.edns.is_none());
}

/// §4.7: NSD's reply acknowledges the request.
#[compio::test]
async fn rfc1996_s4_7_nsds_reply_acknowledges() {
    let (target, requests) = secondary(|_, request| vec![nsd(request)]);
    let answered = notify(&Compio, target, &soa(), None, RETRIES).await;
    assert_eq!(answered.expect("answered"), Answered::Acknowledged);
    assert_eq!(requests.try_iter().count(), 1);
}

/// §3.6: a request not answered goes again, the same.
#[compio::test]
async fn rfc1996_s3_6_a_request_unanswered_goes_again() {
    let (target, requests) = secondary(|n, request| {
        if n < 2 {
            Vec::new()
        } else {
            vec![nsd(request)]
        }
    });
    let answered = notify(&Compio, target, &soa(), None, RETRIES).await;
    assert_eq!(answered.expect("answered"), Answered::Acknowledged);
    let sent: Vec<_> = requests.try_iter().collect();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|request| *request == sent[0]));
}

/// §3.6: past its sends, the request is unanswered; an error answered, REFUSED here, goes again as NSD does, and
/// is the last told.
#[compio::test]
async fn rfc1996_s3_6_the_sends_run_out() {
    let (silent, requests) = secondary(|_, _| Vec::new());
    let unanswered = notify(&Compio, silent, &soa(), None, RETRIES).await;
    assert!(
        matches!(unanswered, Err(NotifyError::Unanswered(None))),
        "{unanswered:?}"
    );
    assert_eq!(requests.try_iter().count(), 3);
    let (refusing, requests) = secondary(|_, request| {
        let mut refused = nsd(request);
        refused[3] = (refused[3] & 0xF0) | 5;
        vec![refused]
    });
    let refused = notify(&Compio, refusing, &soa(), None, RETRIES).await;
    assert!(
        matches!(refused, Err(NotifyError::Unanswered(Some(Rcode::REFUSED)))),
        "{refused:?}"
    );
    assert_eq!(requests.try_iter().count(), 3);
}

/// §3.12: NOTIMP ends the exchange.
#[compio::test]
async fn rfc1996_s3_12_notimp_ends_it() {
    let (target, requests) = secondary(|_, request| {
        let mut notimp = nsd(request);
        notimp[3] = (notimp[3] & 0xF0) | 4;
        vec![notimp]
    });
    let answered = notify(&Compio, target, &soa(), None, RETRIES).await;
    assert_eq!(answered.expect("answered"), Answered::NotImplemented);
    assert_eq!(requests.try_iter().count(), 1);
}

/// §3.6, RFC 5452 §9.1: a datagram of another ID, opcode, name, type or class of question, or no response, is
/// waited past within the same send; each says NOTIMP, which would end the NOTIFY were it taken.
#[compio::test]
async fn rfc1996_s3_6_other_datagrams_are_waited_past() {
    let (target, requests) = secondary(|_, request| {
        let notimp = || {
            let mut reply = nsd(request);
            reply[3] |= 4;
            reply
        };
        let mut other_id = notimp();
        other_id[1] ^= 1;
        let mut not_response = notimp();
        not_response[2] &= !0x80;
        let mut query = notimp();
        query[2] &= !0x78;
        let mut other_zone = notimp();
        let at = other_zone.len() - 12;
        other_zone[at] = b'f';
        let mut other_type = notimp();
        let at = other_type.len() - 3;
        other_type[at] = 1;
        let mut other_class = notimp();
        let at = other_class.len() - 1;
        other_class[at] = 3;
        vec![
            other_id,
            not_response,
            query,
            other_zone,
            other_type,
            other_class,
            b"\x00".to_vec(),
            nsd(request),
        ]
    });
    let answered = notify(&Compio, target, &soa(), None, RETRIES).await;
    assert_eq!(answered.expect("answered"), Answered::Acknowledged);
    assert_eq!(requests.try_iter().count(), 1);
}

/// RFC 8945 §5.3: a signed request takes a response signed with its key alone; NSD's reply, unsigned, is waited
/// past.
#[compio::test]
async fn rfc8945_5_3_a_signed_request_takes_a_signed_response() {
    let signed = |_: usize, request: &[u8]| {
        let keys = Keyring::new([key()]).expect("one key");
        let verified = verify_request(&keys, request, unix_now())
            .expect("signed with the key")
            .expect("signed");
        let mut response = nsd(request);
        verified
            .signer()
            .sign(&mut response, unix_now())
            .expect("signed");
        vec![nsd(request), response]
    };
    let (target, requests) = secondary(signed);
    let answered = notify(&Compio, target, &soa(), Some(&key()), RETRIES).await;
    assert_eq!(answered.expect("answered"), Answered::Acknowledged);
    assert_eq!(requests.try_iter().count(), 1);
    let (unsigned, _) = secondary(|_, request| vec![nsd(request)]);
    let unanswered = notify(&Compio, unsigned, &soa(), Some(&key()), RETRIES).await;
    assert!(
        matches!(unanswered, Err(NotifyError::Unanswered(None))),
        "{unanswered:?}"
    );
}

/// §3.6: [`answer`] reads NSD's reply to the request of its ID, and nothing to another.
#[test]
fn rfc1996_s3_6_an_answer_is_to_the_request() {
    let (knot, reply) = captured();
    let apex = &knot.questions[0].name;
    assert_eq!(
        answer(&reply, knot.header.id, apex, None, 0),
        Some(Rcode::NOERROR)
    );
    assert_eq!(answer(&reply, knot.header.id ^ 1, apex, None, 0), None);
    assert_eq!(
        answer(&reply, knot.header.id, &dns("example.org."), None, 0),
        None
    );
    assert_eq!(answer(&reply[..12], knot.header.id, apex, None, 0), None);
}
