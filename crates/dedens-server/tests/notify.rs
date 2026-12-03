//! NOTIFY requests in the pipeline (RFC 1996 §3, §4, D217): the authoritative stage whose zone has the question's
//! name as apex answers them, with a version or without one (D215), the zone's `notify` list deciding (D211), and
//! hands the server the zone to refresh as [`Step::Notify`]. The requests are Knot DNS 3.6.2's to NSD 4.15.4,
//! captured with NSD's replies (D203).

use std::net::IpAddr;
use std::sync::Arc;

use dedens_proto::edns::{Edns, EdnsOption, InfoCode};
use dedens_proto::{Flags, Message, Opcode, Question, Rcode, RecordType, Transport};
use dedens_server::{Action, Authoritative, Grant, Network, Pipeline, Stage, Step, ZoneAccess};
use dedens_testkit::authoritative::{Peer, Recording};
use dedens_testkit::dns;
use dedens_tsig::{Key, Keyring, ResponseVerifier, Verified, sign_request};

use crate::authoritative::example;
use crate::tsig::key;
use crate::util::{decode, wire};

/// The primary the NOTIFY requests come from.
const PRIMARY: &str = "192.0.2.1";

/// The access lists permitting NOTIFY from [`PRIMARY`], its requests signed with `key` or unsigned without.
fn primary(key: Option<&Key>) -> ZoneAccess {
    let network: Network = "192.0.2.1/32".parse().expect("a network");
    ZoneAccess::default().with(Action::Notify, [Grant::new([network], key)])
}

/// A server for `example.` taking NOTIFY from [`PRIMARY`] signed with `key` or unsigned without, and for `org.`,
/// which it holds no version of, from the same; it verifies with the captures' key, its clock at `now`.
fn server(key: Option<&Key>, now: u64) -> Pipeline {
    let stage = Authoritative::guarded([(example(), primary(key))])
        .and_then(|stage| stage.with_unavailable([(dns("org."), primary(key))]))
        .expect("two apexes");
    let keys = Keyring::new([self::key()]).expect("one key");
    Pipeline::new(vec![Stage::Authoritative(stage)]).with_keys(keys, Arc::new(move || now))
}

/// The step of `pipeline` for `request` from `from` over `transport`, and the bytes written for a reply.
fn step(pipeline: &Pipeline, request: &[u8], transport: Transport, from: &str) -> (Step, Vec<u8>) {
    let from: IpAddr = from.parse().expect("an address");
    let mut out = vec![0; 65535];
    let step = pipeline.query(request, transport, from, 0, &mut out);
    let reply = match step {
        Step::Reply(len) | Step::Notify(len, _) => out[..len].to_vec(),
        _ => Vec::new(),
    };
    (step, reply)
}

/// A NOTIFY for `name` and `qtype`, the question `None` for none, with an OPT record as Knot's.
fn notify(question: Option<(&str, RecordType)>) -> Vec<u8> {
    let mut message = Message {
        edns: Some(Edns::default()),
        ..Message::default()
    };
    message.header.id = 7;
    message.header.opcode = Opcode::NOTIFY;
    message.header.flags = Flags::AA;
    message.questions = (question.into_iter())
        .map(|(name, qtype)| Question::new(dns(name), qtype))
        .collect();
    wire(&message)
}

/// §4.7: each NOTIFY Knot sent NSD is answered as NSD answered it, the header and the question, QR and AA set, no
/// record; with an OPT record of ours where the request had one (RFC 6891 §6.1.1), which NSD left out. The zone
/// asked to refresh is the NOTIFY's, from its source (§3.11). Knot's for `zonetransfer.me.`, a zone neither server
/// holds, is NOTAUTH, as Knot answers it, where NSD answered NXDOMAIN.
#[test]
fn rfc1996_s4_7_knots_notify_is_answered_as_nsd_answers_it() {
    let pipeline = server(None, 0);
    let mut notified = 0;
    for id in ["notify-command", "notify-load", "notify-after-update"] {
        let packets = Recording::read(id).messages;
        let (requests, replies): (Vec<_>, Vec<_>) =
            (packets.iter()).partition(|packet| packet.from == Peer::Client);
        for packet in requests {
            let request = decode(&packet.message);
            let nsd = (replies.iter())
                .map(|packet| decode(&packet.message))
                .find(|reply| reply.header.id == request.header.id)
                .expect("a reply");
            let (step, reply) = step(&pipeline, &packet.message, Transport::Tcp, PRIMARY);
            let reply = decode(&reply);
            if request.questions[0].name == dns("zonetransfer.me.") {
                assert_eq!(nsd.rcode(), Rcode::NXDOMAIN, "{id}");
                assert_eq!(reply.rcode(), Rcode::NOTAUTH, "{id}");
                assert!(matches!(step, Step::Reply(_)), "{id}: {step:?}");
                continue;
            }
            let Step::Notify(_, asked) = step else {
                unreachable!("{id}: {step:?}");
            };
            assert_eq!(
                (asked.apex(), asked.from()),
                (&dns("example."), PRIMARY.parse().expect("an address"))
            );
            assert_eq!(reply.header, nsd.header, "{id}");
            assert_eq!(reply.questions, nsd.questions, "{id}");
            assert!(
                reply.answer.is_empty() && reply.authority.is_empty(),
                "{id}"
            );
            assert!(reply.additional.is_empty(), "{id}");
            assert!(nsd.edns.is_none(), "{id}");
            assert_eq!(reply.edns.is_some(), request.edns.is_some(), "{id}");
            notified += 1;
        }
    }
    assert_eq!(notified, 3);
}

/// D215, D217: a zone without a version takes a NOTIFY through its list as one with a version does: it is what
/// brings the zone its first version.
#[test]
fn rfc1996_s3_11_a_zone_without_a_version_is_notified() {
    let (step, reply) = step(
        &server(None, 0),
        &notify(Some(("org.", RecordType::SOA))),
        Transport::Udp,
        PRIMARY,
    );
    let Step::Notify(_, asked) = step else {
        unreachable!("{step:?}");
    };
    assert_eq!(asked.apex(), &dns("org."));
    let reply = decode(&reply);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(reply.header.flags.contains(Flags::QR | Flags::AA));
    assert_eq!(reply.header.opcode, Opcode::NOTIFY);
}

/// §3.10, D211, D217: a NOTIFY from a client the zone's `notify` list does not permit is REFUSED with EDE 18
/// (Prohibited), as NSD answers (`answer_notify`) and a transfer is, and asks for no refresh; for a zone without
/// a version too.
#[test]
fn rfc1996_s3_10_a_notify_not_permitted_is_refused() {
    for apex in ["example.", "org."] {
        let (step, reply) = step(
            &server(None, 0),
            &notify(Some((apex, RecordType::SOA))),
            Transport::Udp,
            "192.0.2.2",
        );
        assert!(matches!(step, Step::Reply(_)), "{apex}: {step:?}");
        let reply = decode(&reply);
        assert_eq!(reply.rcode(), Rcode::REFUSED, "{apex}");
        assert_eq!(reply.header.opcode, Opcode::NOTIFY, "{apex}");
        let options = reply.edns.expect("an OPT record").options;
        assert!(
            matches!(&options[..], [EdnsOption::Ede(e)] if e.code == InfoCode::PROHIBITED),
            "{apex}: {options:?}"
        );
    }
}

/// §3.7, D217: a NOTIFY without a question, or whose question is not of type SOA, is FORMERR, as Knot answers it
/// (`notify_check_query`); one for a name below an apex, or of a zone not held, NOTAUTH (`NS_NEED_ZONE`).
#[test]
fn rfc1996_s3_7_a_notify_for_no_zone_s_soa_is_not_taken() {
    for (question, rcode) in [
        (None, Rcode::FORMERR),
        (Some(("example.", RecordType::A)), Rcode::FORMERR),
        (Some(("www.example.", RecordType::SOA)), Rcode::NOTAUTH),
        (Some(("example.net.", RecordType::SOA)), Rcode::NOTAUTH),
    ] {
        let (step, reply) = step(&server(None, 0), &notify(question), Transport::Udp, PRIMARY);
        assert!(matches!(step, Step::Reply(_)), "{question:?}: {step:?}");
        assert_eq!(decode(&reply).rcode(), rcode, "{question:?}");
    }
}

/// RFC 8945 §5.3, D211: a signed NOTIFY the list permits for its key is answered signed with it, and asks for the
/// refresh; unsigned, the same list refuses it.
#[test]
fn rfc8945_s5_3_a_signed_notify_is_answered_signed() {
    const NOW: u64 = 1_750_000_000;
    let key = key();
    let pipeline = server(Some(&key), NOW);
    let mut request = notify(Some(("example.", RecordType::SOA)));
    let (refused, reply) = step(&pipeline, &request, Transport::Udp, PRIMARY);
    assert!(matches!(refused, Step::Reply(_)), "{refused:?}");
    assert_eq!(decode(&reply).rcode(), Rcode::REFUSED);
    let mut verifier: ResponseVerifier<'_> = sign_request(&key, &mut request, NOW).expect("signed");
    let (step, reply) = step(&pipeline, &request, Transport::Udp, PRIMARY);
    let Step::Notify(_, asked) = step else {
        unreachable!("{step:?}");
    };
    assert_eq!(asked.apex(), &dns("example."));
    assert_eq!(verifier.verify(&reply, NOW).ok(), Some(Verified::Signed));
    assert_eq!(decode(&reply).rcode(), Rcode::NOERROR);
}
