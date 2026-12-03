//! UPDATE requests in the pipeline (RFC 2136 §3, RFC 3007 §3, D216): read whole, their zone found and their client
//! permitted by the zone's access list (D211), then handed to the server as [`Step::Update`], whose reply
//! [`Pipeline::updated`] writes (§3.8) and signs when the request was (RFC 8945 §5.3). The requests are `knsupdate`'s
//! to Knot DNS 3.6.2, captured (D203).

use std::net::IpAddr;
use std::sync::Arc;

use dedens_proto::edns::{EdnsOption, InfoCode};
use dedens_proto::{Message, Opcode, Rcode, RecordType, Transport};
use dedens_server::{
    Action, Authoritative, Grant, Network, Owner, OwnerMatch, Pipeline, Scope, Stage, Step,
    Updating, ZoneAccess,
};
use dedens_testkit::authoritative::{Peer, Recording};
use dedens_testkit::dns;
use dedens_tsig::{Keyring, ResponseVerifier, Verified, sign_request};
use dedens_zone::{Limits, Zone};

use crate::authoritative::example;
use crate::tsig::{captured, key};
use crate::util::decode;

/// The address the requests come from.
const CLIENT: &str = "192.0.2.1";

/// The zone `zonetransfer.me.` of the captures, the one the signed requests update.
fn zonetransfer() -> Arc<Zone> {
    let records = dedens_testkit::authoritative::zone("zonetransfer.me.zone");
    let loaded = Zone::from_records(dns("zonetransfer.me."), records, &Limits::default());
    Arc::new(loaded.expect("the zone").zone)
}

/// The access lists permitting updates to every client, its requests signed with `key` or unsigned without.
fn updaters(key: Option<&dedens_tsig::Key>) -> ZoneAccess {
    let any: [Network; 2] = [
        "0.0.0.0/0".parse().expect("a network"),
        "::/0".parse().expect("a network"),
    ];
    ZoneAccess::default().with(Action::Update, [Grant::new(any, key)])
}

/// A server for `example.` open to unsigned updates, as Knot's of the captures, and for `zonetransfer.me.` to
/// updates signed with the captures' key; it verifies with that key, its clock at `now`.
fn server(now: u64) -> Pipeline {
    let key = key();
    let stage = Authoritative::guarded([
        (example(), updaters(None)),
        (zonetransfer(), updaters(Some(&key))),
    ])
    .expect("two zones");
    let keys = Keyring::new([key]).expect("one key");
    Pipeline::new(vec![Stage::Authoritative(stage)]).with_keys(keys, Arc::new(move || now))
}

/// The step of `pipeline` for `request`, and the bytes of a reply.
fn step(pipeline: &Pipeline, request: &[u8], transport: Transport) -> (Step, Vec<u8>) {
    let from: IpAddr = CLIENT.parse().expect("an address");
    let mut out = vec![0; 65535];
    let step = pipeline.query(request, transport, from, 0, &mut out);
    let reply = match step {
        Step::Reply(len) => out[..len].to_vec(),
        _ => Vec::new(),
    };
    (step, reply)
}

/// The reply of `pipeline` to `updating` with `rcode`.
fn updated(pipeline: &Pipeline, updating: &Updating, rcode: Rcode) -> Vec<u8> {
    let mut out = vec![0; 65535];
    let Step::Reply(len) = pipeline.updated(updating, rcode, None, &mut out) else {
        unreachable!("a reply");
    };
    out[..len].to_vec()
}

/// Knot's reply in the capture `id`.
fn knots_reply(id: &str) -> Vec<u8> {
    (Recording::read(id).messages.into_iter())
        .find(|packet| packet.from == Peer::Server)
        .expect("a reply")
        .message
}

/// §3.8: every unsigned request to `example.` Knot made reaches the server, and the reply to it, with the RCODE
/// Knot gave, is Knot's to the byte: the header and the zone section of the request. The one outside the zone is
/// NOTZONE before it reaches it (§3.4.1.3).
#[test]
fn rfc2136_s3_8_the_replies_are_knots() {
    let pipeline = server(0);
    let mut made = 0;
    for id in Recording::ids()
        .into_iter()
        .filter(|id| id.starts_with("update-"))
    {
        let recording = Recording::read(&id);
        if recording.zone != dns("example.") || recording.key.is_some() {
            continue;
        }
        let (request, transport) = captured(&id);
        let knot = knots_reply(&id);
        let (step, reply) = step(&pipeline, &request, transport);
        if let Step::Update(updating) = step {
            assert_eq!(updating.update().zone(), &dns("example."), "{id}");
            let rcode = decode(&knot).rcode();
            assert_eq!(updated(&pipeline, &updating, rcode), knot, "{id}");
            made += 1;
        } else {
            assert_eq!(id, "update-add-outside-zone");
            assert_eq!(reply, knot, "{id}");
        }
    }
    assert_eq!(made, 20);
}

/// RFC 8945 §5.3, D211: a signed request of a client the access list permits is handed on, and the reply to it
/// is signed with its key.
#[test]
fn rfc8945_s5_3_a_signed_update_is_answered_signed() {
    let key = key();
    let (request, transport) = captured("update-signed");
    let record = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed");
    let time = record.tsig.time_signed();
    let pipeline = server(time);
    let (Step::Update(updating), _) = step(&pipeline, &request, transport) else {
        unreachable!("an update");
    };
    assert_eq!(updating.update().zone(), &dns("zonetransfer.me."));
    let reply = updated(&pipeline, &updating, Rcode::NOERROR);
    let mut verifier = ResponseVerifier::new(&key, record.tsig.mac());
    assert_eq!(verifier.verify(&reply, time).ok(), Some(Verified::Signed));
    let reply = decode(&reply);
    assert_eq!(
        (reply.rcode(), reply.header.opcode),
        (Rcode::NOERROR, Opcode::UPDATE)
    );
}

/// RFC 8945 §5.3, D216: an UPDATE that waited for the server to make it, past the window of its Time Signed, is
/// answered as made, signed at the time of the reply: the request is verified again at the time it was admitted at.
#[test]
fn rfc8945_s5_3_the_reply_of_an_update_that_waited_is_signed_at_the_time_of_the_reply() {
    let key = key();
    let (request, transport) = captured("update-signed");
    let record = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed");
    let time = record.tsig.time_signed();
    let (Step::Update(updating), _) = step(&server(time), &request, transport) else {
        unreachable!("an update");
    };
    // The reply is made 400 seconds later, past the fudge of 300: a request verified now would be BADTIME.
    let later = server(time + 400);
    let reply = updated(&later, &updating, Rcode::NOERROR);
    let mut verifier = ResponseVerifier::new(&key, record.tsig.mac());
    assert_eq!(
        verifier.verify(&reply, time + 400).ok(),
        Some(Verified::Signed)
    );
    assert_eq!(decode(&reply).rcode(), Rcode::NOERROR);
    let sealed = dedens_proto::find_tsig(&reply)
        .expect("well formed")
        .expect("signed");
    assert_eq!(sealed.tsig.time_signed(), time + 400);
    // An update not asked is the other case: the same request, late, is refused.
    let (_, refused) = step(&server(time + 400), &request, transport);
    assert_eq!(decode(&refused).rcode(), Rcode::NOTAUTH);
}

/// RFC 8945 §5.2.3, D216: a signed UPDATE the server admitted is not admitted twice, its Time Signed in the window
/// or not. A copy of one waiting for its reply is dropped, as the client's wait goes on (BIND's `nsupdate` resends
/// its bytes after 3 s); a copy of one made is answered the RCODE of the first, signed at the time of the copy, and
/// never made again; another request of the same key, the same time, is admitted. A reload that keeps the keys
/// keeps what the server has seen.
#[test]
fn rfc8945_s5_2_3_a_signed_update_seen_is_not_admitted_again() {
    let key = key();
    let (request, transport) = captured("update-signed");
    let record = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed");
    let time = record.tsig.time_signed();
    let pipeline = server(time);
    let (Step::Update(updating), _) = step(&pipeline, &request, transport) else {
        unreachable!("an update");
    };
    for now in [time, time + 100, time + 300] {
        let (step, _) = step(&server(now).with_replays_of(&pipeline), &request, transport);
        assert!(matches!(step, Step::Drop), "waiting: {step:?}");
    }
    let first = updated(&pipeline, &updating, Rcode::NXRRSET);
    assert_eq!(decode(&first).rcode(), Rcode::NXRRSET);
    for now in [time, time + 100, time + 300] {
        let (step, reply) = step(&server(now).with_replays_of(&pipeline), &request, transport);
        assert!(matches!(step, Step::Reply(_)), "{step:?}");
        assert_eq!(
            decode(&reply).rcode(),
            Rcode::NXRRSET,
            "the RCODE of the first"
        );
        let mut verifier = ResponseVerifier::new(&key, record.tsig.mac());
        assert_eq!(
            verifier.verify(&reply, now).ok(),
            Some(Verified::Signed),
            "signed at {now}"
        );
    }
    // Without what the pipeline saw, the same bytes are admitted.
    assert!(matches!(
        step(&server(time), &request, transport).0,
        Step::Update(_)
    ));
    // Another request, another MAC: the ID is covered by it.
    let other = resigned(&request, 1, time);
    assert!(matches!(
        step(&pipeline, &other, transport).0,
        Step::Update(_)
    ));
}

/// RFC 8945 §5.2.3, RFC 8914, D216: a copy of a signed UPDATE made is answered the extended error of the first's
/// reply too: REFUSED with EDE 14, the reply to an update the queue had no room for.
#[test]
fn rfc8914_a_copy_of_a_signed_update_made_gets_the_extended_error_of_the_first() {
    let key = key();
    let (request, transport) = captured("update-signed");
    let time = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed")
        .tsig
        .time_signed();
    let mut message = Message::decode(&request).expect("a message").message;
    message
        .additional
        .retain(|record| record.rtype() != RecordType::TSIG);
    message.edns = Some(dedens_proto::edns::Edns::default());
    let mut request = message.to_vec().expect("a message");
    sign_request(&key, &mut request, time).expect("signed");
    let mac = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed")
        .tsig
        .mac()
        .to_vec();
    let pipeline = server(time);
    let (Step::Update(updating), _) = step(&pipeline, &request, transport) else {
        unreachable!("an update");
    };
    let mut out = vec![0; 65535];
    let Step::Reply(len) = pipeline.updated(
        &updating,
        Rcode::REFUSED,
        Some(InfoCode::NOT_READY),
        &mut out,
    ) else {
        unreachable!("a reply");
    };
    let first = out[..len].to_vec();
    let (step, copy) = step(
        &server(time).with_replays_of(&pipeline),
        &request,
        transport,
    );
    assert!(matches!(step, Step::Reply(_)), "{step:?}");
    for reply in [first, copy] {
        let mut verifier = ResponseVerifier::new(&key, &mac);
        assert_eq!(verifier.verify(&reply, time).ok(), Some(Verified::Signed));
        let reply = decode(&reply);
        assert_eq!(reply.rcode(), Rcode::REFUSED);
        let options = reply.edns.expect("our OPT record").options;
        assert!(
            matches!(&options[..], [EdnsOption::Ede(e)] if e.code == InfoCode::NOT_READY),
            "{options:?}"
        );
    }
}

/// The captured signed update `request` with the ID of the request plus `plus`, signed with the captures'' key at
/// `time`.
fn resigned(request: &[u8], plus: u16, time: u64) -> Vec<u8> {
    let mut message = Message::decode(request).expect("a message").message;
    message.header.id = message.header.id.wrapping_add(plus);
    message
        .additional
        .retain(|record| record.rtype() != RecordType::TSIG);
    let mut signed = message.to_vec().expect("a message");
    sign_request(&key(), &mut signed, time).expect("signed");
    signed
}

/// D216: the server remembers 1024 requests of a key, the newest: past them the oldest is admitted again, bounded
/// whatever a key''s holder sends.
#[test]
fn d216_the_requests_remembered_are_bounded_per_key() {
    let (request, transport) = captured("update-signed");
    let time = dedens_proto::find_tsig(&request)
        .expect("well formed")
        .expect("signed")
        .tsig
        .time_signed();
    let pipeline = server(time);
    let first = resigned(&request, 1, time);
    for plus in 1..=1024 {
        let signed = resigned(&request, plus, time);
        assert!(matches!(
            step(&pipeline, &signed, transport).0,
            Step::Update(_)
        ));
    }
    // The 1024th is remembered, the first is the oldest: it is the 1025th that makes it forgotten.
    assert!(matches!(
        step(&pipeline, &resigned(&request, 1024, time), transport).0,
        Step::Drop
    ));
    assert!(matches!(step(&pipeline, &first, transport).0, Step::Drop));
    assert!(matches!(
        step(&pipeline, &resigned(&request, 1025, time), transport).0,
        Step::Update(_)
    ));
    assert!(matches!(
        step(&pipeline, &first, transport).0,
        Step::Update(_)
    ));
}

/// RFC 2136 §3.3, RFC 3007 §3, D211: a client the access list does not permit is REFUSED, signed when its request
/// is: unsigned to `zonetransfer.me.`, signed with a key `example.`'s list does not name; with EDE 18 to a client
/// with EDNS. Knot says NOTAUTH to both (D211).
#[test]
fn rfc2136_s3_3_a_client_not_permitted_is_refused() {
    let key = key();
    for id in ["update-unsigned-refused", "update-signed-key-not-allowed"] {
        let (request, transport) = captured(id);
        let record = dedens_proto::find_tsig(&request).expect("well formed");
        let time = record
            .as_ref()
            .map_or(0, |record| record.tsig.time_signed());
        let (step, reply) = step(&server(time), &request, transport);
        assert!(matches!(step, Step::Reply(_)), "{id}: {step:?}");
        if let Some(record) = record {
            let mut verifier = ResponseVerifier::new(&key, record.tsig.mac());
            assert_eq!(
                verifier.verify(&reply, time).ok(),
                Some(Verified::Signed),
                "{id}"
            );
        }
        assert_eq!(decode(&reply).rcode(), Rcode::REFUSED, "{id}");
        assert_eq!(decode(&knots_reply(id)).rcode(), Rcode::NOTAUTH, "{id}");
    }
    // With EDNS, the reason.
    let (request, transport) = captured("update-unsigned-refused");
    let mut message = Message::decode(&request).expect("a message").message;
    message.edns = Some(dedens_proto::edns::Edns::default());
    let request = message.to_vec().expect("a message");
    let (_, reply) = step(&server(0), &request, transport);
    let options = decode(&reply).edns.expect("our OPT record").options;
    assert!(
        matches!(&options[..], [EdnsOption::Ede(e)] if e.code == InfoCode::PROHIBITED),
        "{options:?}"
    );
}

/// D216: a line of the access list that limits the names or the types of the changes refuses an update that goes
/// beyond them, as REFUSED (RFC 2136 §3.3) with EDE 18; one within them is handed on. The request is Knot's
/// capture of an add of a name, `update-add-name`.
#[test]
fn d216_an_update_beyond_the_limits_of_its_line_is_refused() {
    let (request, transport) = captured("update-add-name");
    let message = Message::decode(&request).expect("a message").message;
    let types: Vec<_> = message.authority.iter().map(|r| r.rdata.rtype()).collect();
    let owners: Vec<_> = (message.authority.iter())
        .map(|r| r.name.clone().into_owned())
        .collect();
    assert!(!owners.is_empty(), "a change");
    let any: [Network; 1] = ["0.0.0.0/0".parse().expect("a network")];
    let limited = |scope: Scope| {
        let access =
            ZoneAccess::default().with(Action::Update, [Grant::new(any, None).within(scope)]);
        let stage = Authoritative::guarded([(example(), access)]).expect("one zone");
        let pipeline = Pipeline::new(vec![Stage::Authoritative(stage)]);
        step(&pipeline, &request, transport)
    };
    let within = Scope::new(
        Some((Owner::Names(owners.into()), OwnerMatch::Equal)),
        types,
    );
    assert!(matches!(limited(within).0, Step::Update(_)));
    let elsewhere = Owner::Names([dns("elsewhere.example.")].into());
    for scope in [
        Scope::new(Some((elsewhere, OwnerMatch::SubOrEqual)), []),
        Scope::new(None, [RecordType::NS]),
    ] {
        let (step, reply) = limited(scope);
        assert!(matches!(step, Step::Reply(_)), "{step:?}");
        assert_eq!(decode(&reply).rcode(), Rcode::REFUSED);
    }
}

/// RFC 2136 §3.1.1: an update of a zone the server does not serve is NOTAUTH, one of a name below a zone it does
/// too: the zone section names the zone's apex.
#[test]
fn rfc2136_s3_1_1_a_zone_not_served_is_notauth() {
    let pipeline = Pipeline::new(vec![Stage::Authoritative(
        Authoritative::guarded([(example(), updaters(None))]).expect("one zone"),
    )]);
    let (request, transport) = captured("update-add-name");
    for zone in ["example.org.", "a.example."] {
        let mut message = Message::decode(&request).expect("a message").message;
        message.questions[0].name = dns(zone);
        message.authority.clear();
        let request = message.to_vec().expect("a message");
        let (_, reply) = step(&pipeline, &request, transport);
        assert_eq!(decode(&reply).rcode(), Rcode::NOTAUTH, "{zone}");
    }
}

/// D215, D216: a secondary zone takes no UPDATE, with a version (its `update` list is empty, which config
/// requires) or without one: REFUSED with EDE 18, not NOTAUTH, and not handed on, though a list that permitted every
/// client were given to the apex without a version.
#[test]
fn d215_a_secondary_zone_refuses_an_update() {
    let (request, transport) = captured("update-add-name");
    let secondary = Authoritative::guarded([(example(), ZoneAccess::default())]).expect("one zone");
    let unavailable = Authoritative::new([])
        .and_then(|stage| stage.with_unavailable([(dns("example."), updaters(None))]))
        .expect("one apex");
    for stage in [secondary, unavailable] {
        let pipeline = Pipeline::new(vec![Stage::Authoritative(stage)]);
        let mut message = Message::decode(&request).expect("a message").message;
        message.edns = Some(dedens_proto::edns::Edns::default());
        let request = message.to_vec().expect("a message");
        let (step, reply) = step(&pipeline, &request, transport);
        assert!(matches!(step, Step::Reply(_)), "{step:?}");
        let reply = decode(&reply);
        assert_eq!(reply.rcode(), Rcode::REFUSED);
        let options = reply.edns.expect("our OPT record").options;
        assert!(
            matches!(&options[..], [EdnsOption::Ede(e)] if e.code == InfoCode::PROHIBITED),
            "{options:?}"
        );
    }
}

/// RFC 6891 §6.1.3: an UPDATE with an EDNS version the server does not implement is BADVERS, with zones as without,
/// not the NOTIMP of an opcode (D41), nor handed on.
#[test]
fn rfc6891_s6_1_3_an_update_of_a_version_not_implemented_is_badvers() {
    let (request, transport) = captured("update-add-name");
    let mut message = Message::decode(&request).expect("a message").message;
    message.edns = Some(dedens_proto::edns::Edns {
        version: 1,
        ..dedens_proto::edns::Edns::default()
    });
    let request = message.to_vec().expect("a message");
    for pipeline in [server(0), Pipeline::new(Vec::new())] {
        let (step, reply) = step(&pipeline, &request, transport);
        assert!(matches!(step, Step::Reply(_)), "{step:?}");
        assert_eq!(decode(&reply).rcode(), Rcode::BADVERS);
    }
}

/// D41: without an authoritative stage, an UPDATE is not implemented.
#[test]
fn without_zones_an_update_is_notimp() {
    let (request, transport) = captured("update-add-name");
    let (_, reply) = step(&Pipeline::new(Vec::new()), &request, transport);
    assert_eq!(decode(&reply).rcode(), Rcode::NOTIMP);
}
