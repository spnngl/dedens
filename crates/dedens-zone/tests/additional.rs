//! The addresses of the additional section (RFC 1034 §4.3.2 step 3, RFC 9471 §2, RFC 6672 §2.4), whose hosts a zone
//! finds when it is built (D206), against a lookup of each host when the answer is made: over generated zones
//! with hosts in and out of the zone, at the apex, below a delegation or a DNAME, matched by a wildcard only, in
//! any case; once loaded, then changed by a changeset (D207) and by an UPDATE (D216).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use dedens_proto::rdata::RData;
use dedens_proto::{
    Class, Flags, Header, MAX_MESSAGE_LEN, Message, Name, Question, Record, RecordType, Ttl, Update,
};
use dedens_zone::{Changeset, Dnssec, End, Kind, Limits, Node, Zone};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::util::load_files;

/// The labels of the names: `a`, `b` and a wildcard.
const LABELS: [&str; 3] = ["a", "b", "*"];

/// The index in [`LABELS`] of the wildcard.
const WILDCARD: u8 = 2;

/// The apex of the zones.
const APEX: &str = "example.";

/// The labels of a name at or below the apex as indexes in [`LABELS`], the one next to the apex first.
type Path = Vec<u8>;

/// A host a record names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Host {
    /// In the zone, the name in upper case if `true`: at the apex when the path is empty.
    In(Path, bool),
    /// Out of the zone.
    Out,
}

/// A record of a name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rec {
    /// An A record if even, an AAAA record if odd.
    Address(u8),
    Ns(Host),
    Mx(u8, Host),
    Srv(Host),
    Dname,
}

/// The names of a zone and their records.
type Names = BTreeMap<Path, BTreeSet<Rec>>;

/// The text of the name of `path`, upper case if `upper`.
fn text_name(path: &[u8], upper: bool) -> String {
    let mut text = String::new();
    for label in path.iter().rev() {
        text.push_str(LABELS[usize::from(*label)]);
        text.push('.');
    }
    text.push_str(APEX);
    if upper {
        text.to_ascii_uppercase()
    } else {
        text
    }
}

fn host_text(host: &Host) -> String {
    match host {
        Host::In(path, upper) => text_name(path, *upper),
        Host::Out => "ns.other.".to_owned(),
    }
}

/// The zone text of `names`, with `serial`: the SOA and an NS out of the zone at the apex, then the records.
fn zone_text(names: &Names, serial: u32) -> String {
    let mut text = format!(
        "$ORIGIN {APEX}\n$TTL 1h\n@ SOA ns.other. h.other. {serial} 1d 2h 4w 1h\n@ NS ns.other.\n"
    );
    for (path, records) in names {
        let owner = text_name(path, false);
        for record in records {
            let data = match record {
                Rec::Address(n) if n % 2 == 0 => format!("A 192.0.2.{n}"),
                Rec::Address(n) => format!("AAAA 2001:db8::{n}"),
                Rec::Ns(host) => format!("NS {}", host_text(host)),
                Rec::Mx(preference, host) => format!("MX {preference} {}", host_text(host)),
                Rec::Srv(host) => format!("SRV 0 0 53 {}", host_text(host)),
                Rec::Dname => "DNAME \\# 7 056f7468657200".to_owned(),
            };
            writeln!(text, "{owner} {data}").expect("writes");
        }
    }
    text
}

/// `names` made a valid zone: no DNAME at the apex, at a wildcard or beside an NS (D204), no name left empty.
fn valid(mut names: Names) -> Names {
    for (path, records) in &mut names {
        let delegation = records.iter().any(|record| matches!(record, Rec::Ns(_)));
        if path.is_empty() || path.last() == Some(&WILDCARD) || delegation {
            records.remove(&Rec::Dname);
        }
    }
    names.retain(|_, records| !records.is_empty());
    names
}

/// The zone of `text`, if it loads.
fn load(text: &str) -> Option<Zone> {
    load_files(APEX, text, None, &[], &Limits::default())
        .ok()
        .map(|loaded| loaded.zone)
}

/// The node of `host` whose addresses an answer gives, looked up when asked: the rule of D206.
fn looked_up<'z>(zone: &'z Zone, host: &Name<'_>) -> Option<&'z Node> {
    let node = zone.node(host)?;
    match node.kind() {
        Kind::Authoritative | Kind::Delegation => Some(node),
        Kind::Occluded { cut } => zone
            .nodes()
            .nth(cut)
            .filter(|(_, cut)| cut.kind() == Kind::Delegation)
            .map(|_| node),
        Kind::EmptyNonTerminal => None,
    }
}

fn text(section: &[Record<'_>]) -> Vec<String> {
    section.iter().map(ToString::to_string).collect()
}

/// The additional section and the count of required glue that a lookup of each host, when the answer is made,
/// gives for `message`: the hosts of its answer's NS, MX or SRV `RRset`, or of a referral's NS, those below the
/// delegation point first, each once, their A then AAAA records, stopping between hosts past `limit` bytes.
fn expected(
    zone: &Zone,
    end: &End<'_>,
    message: &Message<'_>,
    limit: usize,
) -> (Vec<String>, usize) {
    let (section, rtype, cut) = match end {
        End::Data { rtype, .. } => (&message.answer, *rtype, None),
        End::Referral { cut } => (&message.authority, RecordType::NS, Some(cut.name)),
        _ => return (Vec::new(), 0),
    };
    let mut hosts: Vec<Name<'_>> = Vec::new();
    for record in section.iter().filter(|record| record.rtype() == rtype) {
        let host = match record.rdata.data() {
            RData::Ns(name) => name,
            RData::Mx(mx) => mx.exchange,
            RData::Srv(srv) => srv.target,
            _ => continue,
        };
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    let passes: &[Option<bool>] = if cut.is_some() {
        &[Some(true), Some(false)]
    } else {
        &[None]
    };
    let (mut taken, mut required, mut out) = (0, 0, Vec::new());
    for pass in passes {
        for host in &hosts {
            if taken > limit {
                return (out, required);
            }
            if pass.is_some_and(|below| below != cut.is_some_and(|cut| host.is_within(cut))) {
                continue;
            }
            let Some(node) = looked_up(zone, host) else {
                continue;
            };
            for (rtype, len) in [(RecordType::A, 4), (RecordType::AAAA, 16)] {
                let Some(set) = node.rrset(rtype) else {
                    continue;
                };
                for rdata in set.rdatas() {
                    out.push(
                        Record {
                            name: host.clone(),
                            class: zone.class(),
                            ttl: set.ttl(),
                            rdata: rdata.clone(),
                        }
                        .to_string(),
                    );
                    taken += 12 + len;
                    required += usize::from(*pass == Some(true));
                }
            }
        }
    }
    (out, required)
}

/// Checks the additional section `zone` gives for each question, and its count of required glue, against
/// [`expected`].
fn additional(
    zone: &Zone,
    questions: &[Question<'static>],
    limit: usize,
) -> Result<(), TestCaseError> {
    for question in questions {
        let answer = zone.answer(question);
        let mut message = Message {
            header: Header {
                flags: Flags::QR,
                ..Header::default()
            },
            questions: vec![question.clone()],
            ..Message::default()
        };
        let glue = answer.fill(zone, &mut message, limit, Dnssec::Without);
        prop_assert_eq!(
            (text(&message.additional), glue.required()),
            expected(zone, &answer.end, &message, limit),
            "{}",
            question.name
        );
    }
    Ok(())
}

/// The records of `zone` but its SOA.
fn records(zone: &Zone) -> Vec<Record<'static>> {
    zone.transfer_records(dedens_zone::At::default())
        .map(|(record, _)| record.into_owned())
        .collect()
}

/// The records of `from` not in `to`.
fn missing(from: &[Record<'static>], to: &[Record<'static>]) -> Vec<Record<'static>> {
    from.iter()
        .filter(|record| !to.contains(record))
        .cloned()
        .collect()
}

/// The UPDATE request of `example.` that deletes `removed` and adds `added` (RFC 2136 §2.5).
fn update(removed: &[Record<'static>], added: &[Record<'static>]) -> Message<'static> {
    let apex: Name<'static> = APEX.parse().expect("a name");
    let mut message = Message::query(0, Question::new(apex, RecordType::SOA));
    message.authority = removed
        .iter()
        .map(|record| Record {
            class: Class::NONE,
            ttl: Ttl::ZERO,
            ..record.clone()
        })
        .chain(added.iter().cloned())
        .collect();
    message
}

fn host() -> impl Strategy<Value = Host> {
    prop_oneof![
        4 => (vec(0..=WILDCARD, 0..=3), any::<bool>()).prop_map(|(path, upper)| Host::In(path, upper)),
        1 => Just(Host::Out),
    ]
}

fn rec() -> impl Strategy<Value = Rec> {
    prop_oneof![
        3 => (0_u8..4).prop_map(Rec::Address),
        2 => host().prop_map(Rec::Ns),
        2 => (0_u8..3, host()).prop_map(|(preference, host)| Rec::Mx(preference, host)),
        1 => host().prop_map(Rec::Srv),
        1 => Just(Rec::Dname),
    ]
}

fn names() -> impl Strategy<Value = Names> {
    vec((vec(0..=WILDCARD, 0..=3), vec(rec(), 1..=4)), 1..10).prop_map(|names| {
        valid(
            names
                .into_iter()
                .map(|(path, records)| (path, records.into_iter().collect()))
                .collect(),
        )
    })
}

/// The questions: each name of the zone or a host names, and a child of each, for each type with hosts, A, and ANY.
fn questions(names: &Names) -> Vec<Question<'static>> {
    let mut paths: BTreeSet<Path> = names.keys().cloned().collect();
    for records in names.values() {
        for record in records {
            if let Rec::Ns(Host::In(path, _))
            | Rec::Mx(_, Host::In(path, _))
            | Rec::Srv(Host::In(path, _)) = record
            {
                paths.insert(path.clone());
            }
        }
    }
    let mut questions = Vec::new();
    for path in paths {
        for child in [None, Some(0), Some(1)] {
            let mut path = path.clone();
            path.extend(child);
            let name: Name<'static> = text_name(&path, false).parse().expect("a name");
            for rtype in [
                RecordType::NS,
                RecordType::MX,
                RecordType::SRV,
                RecordType::A,
                RecordType::ANY,
            ] {
                questions.push(Question::new(name.clone(), rtype));
            }
        }
    }
    questions
}

proptest! {
    /// Whatever the zone holds, the addresses its answers carry are those a lookup of each host when asked finds;
    /// so they are once the zone is changed to another, by a changeset or an UPDATE.
    #[test]
    fn s4_3_2_the_hosts_found_at_build_are_those_looked_up(
        before in names(),
        after in names(),
        small in 0_usize..120,
        short in any::<bool>(),
    ) {
        let limit = if short { small } else { MAX_MESSAGE_LEN };
        let zone = load(&zone_text(&before, 1));
        prop_assume!(zone.is_some());
        let zone = zone.expect("loads");
        additional(&zone, &questions(&before), limit)?;

        let Some(target) = load(&zone_text(&after, 2)) else {
            return Ok(());
        };
        let asked = questions(&after);
        let (old, new) = (records(&zone), records(&target));
        let (removed, added) = (missing(&old, &new), missing(&new, &old));
        let changeset = Changeset::new(zone.soa_record(), target.soa_record(), removed.clone(), added.clone())
            .expect("a changeset");
        let applied = zone.apply(&changeset, &Limits::default()).expect("applies").zone;
        prop_assert_eq!(&applied, &target);
        additional(&applied, &asked, limit)?;

        let request = Update::read(update(&removed, &added)).expect("an update");
        if let Some(updated) = zone.update(&request, &Limits::default()).expect("updates") {
            prop_assert_eq!(&updated.loaded.zone, &target);
            additional(&updated.loaded.zone, &asked, limit)?;
        }
    }
}
