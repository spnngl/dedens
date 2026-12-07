//! The pod and namespace names of a cluster domain (D224), answered as `CoreDNS` answers them with `pods insecure`
//! and `pods disabled` (`plugin/kubernetes/kubernetes.go`, `findPods`; the Kubernetes DNS specification has no such
//! names, its §3 lets an implementation add them): the cases of `CoreDNS`'s `handler_pod_insecure_test.go` and
//! `handler_pod_disabled_test.go`, the answers captured from `CoreDNS` (D220), and each name form, AA, with the
//! zone's SOA as a denial has it (RFC 2308 §2.2, §3).

use std::net::Ipv4Addr;
use std::sync::Arc;

use dedens_proto::edns::EdnsFlags;
use dedens_proto::{Flags, Message, Rcode, RecordType, Transport};
use dedens_server::{Authoritative, Cluster, ClusterError, Pipeline, Pods, Stage, Step};
use dedens_testkit::dns;
use dedens_testkit::kubernetes::{MINORS, Request, coredns};

use crate::authoritative::{example, load};
use crate::util::{client_query, decode};

/// The cluster domain, `CoreDNS`'s and kind's.
const APEX: &str = "cluster.local";

/// The zone of RFC 1035 §5.3 as `cluster.local.`, its SOA minimum 60 seconds.
fn zone() -> Arc<dedens_zone::Zone> {
    load("rfc1035_isi.zone", APEX)
}

/// An authoritative server for [`zone`], the domain of the cluster of `namespaces`, pods as `pods`.
fn served_pods(namespaces: &[&str], pods: Pods) -> Pipeline {
    let stage = Authoritative::new([zone()])
        .expect("one zone")
        .with_cluster(&dns(APEX), Arc::new(Cluster::new(namespaces, pods)))
        .expect("an unsigned zone");
    Pipeline::new(vec![Stage::Authoritative(stage)])
}

/// [`served_pods`] with `pods insecure`, the default.
fn served(namespaces: &[&str]) -> Pipeline {
    served_pods(namespaces, Pods::Insecure)
}

/// The reply of `pipeline` to the query for `name` and `qtype`, DO set as `dnssec`.
fn reply(pipeline: &Pipeline, name: &str, qtype: RecordType, dnssec: bool) -> Message<'static> {
    let query = client_query(name, qtype, Flags::NONE, dnssec);
    let mut out = vec![0; 65535];
    let step = pipeline.query(
        &query,
        Transport::Udp,
        Ipv4Addr::LOCALHOST.into(),
        0,
        &mut out,
    );
    assert!(matches!(step, Step::Reply(_)), "{name} {qtype}: {step:?}");
    if let Step::Reply(len) = step {
        out.truncate(len);
    }
    decode(&out).into_owned()
}

/// The answer and authority records of `reply`, as text, a space between fields.
fn records(reply: &Message<'_>) -> (Vec<String>, Vec<String>) {
    let text = |records: &[dedens_proto::Record<'_>]| -> Vec<String> {
        records
            .iter()
            .map(|record| record.to_string().replace('\t', " "))
            .collect()
    };
    (text(&reply.answer), text(&reply.authority))
}

/// The SOA of [`zone`] as a denial gives it: the SOA's TTL capped at its minimum (RFC 2308 §3).
const SOA: &str = "cluster.local. 60 IN SOA VENERA.cluster.local. Action\\.domains.cluster.local. 20 7200 600 \
                   3600000 60";

/// An answer without records.
const EMPTY: [&str; 0] = [];

/// What `reply` must be: AA, `rcode`, `answer` the answer, and the SOA alone in the authority when the answer is
/// empty.
fn assert_reply(reply: &Message<'_>, rcode: Rcode, answer: &[impl AsRef<str>], what: &str) {
    assert_eq!(reply.rcode(), rcode, "{what}");
    assert!(reply.header.flags.contains(Flags::AA), "{what}");
    let (got, authority) = records(reply);
    let answer: Vec<&str> = answer.iter().map(AsRef::as_ref).collect();
    assert_eq!(got, answer, "{what}");
    let soa: &[&str] = if answer.is_empty() { &[SOA] } else { &[] };
    assert_eq!(authority, soa, "{what}");
    assert!(reply.additional.is_empty(), "{what}");
}

/// The cases of `CoreDNS`'s `handler_pod_insecure_test.go`, the namespace `podns` and no other.
#[test]
fn core_dns_pod_insecure_cases() {
    let pipeline = served(&["podns"]);
    for (name, qtype, rcode, answer) in [
        (
            "10-240-0-1.podns.pod.cluster.local",
            RecordType::A,
            Rcode::NOERROR,
            Some("10.240.0.1"),
        ),
        (
            "172-0-0-2.podns.pod.cluster.local",
            RecordType::A,
            Rcode::NOERROR,
            Some("172.0.0.2"),
        ),
        (
            "blah.podns.pod.cluster.local",
            RecordType::A,
            Rcode::NXDOMAIN,
            None,
        ),
        (
            "blah.podns.pod.cluster.local",
            RecordType::AAAA,
            Rcode::NXDOMAIN,
            None,
        ),
        (
            "blah.podns.pod.cluster.local",
            RecordType::HINFO,
            Rcode::NXDOMAIN,
            None,
        ),
        (
            "blah.pod-nons.pod.cluster.local",
            RecordType::A,
            Rcode::NXDOMAIN,
            None,
        ),
        (
            "podns.pod.cluster.local",
            RecordType::A,
            Rcode::NOERROR,
            None,
        ),
    ] {
        let answer = answer.map(|address| format!("{name}. 60 IN A {address}"));
        assert_reply(
            &reply(&pipeline, name, qtype, false),
            rcode,
            answer.as_slice(),
            &format!("{name} {qtype}"),
        );
    }
}

/// The captured `CoreDNS` answer `text`: the name and type asked, the RCODE, and the answer's records as
/// `(owner, type, data)`; and whether its authority holds the SOA.
fn captured(text: &str) -> (&str, &str, &str, Vec<[String; 3]>, bool) {
    let mut lines = text.lines();
    let mut asked = lines.next().expect("the command").split_whitespace().rev();
    let qtype = asked.next().expect("the type asked");
    let name = asked.next().expect("the name asked");
    let rcode = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(2))
        .expect("the RCODE");
    let mut answer = Vec::new();
    let mut section = "";
    let mut soa = false;
    for line in lines {
        let Some(record) = line.strip_prefix("  ") else {
            section = line;
            continue;
        };
        let fields: Vec<&str> = record.split_whitespace().collect();
        if section == "answer" {
            answer.push([
                fields[0].to_owned(),
                fields[2].to_owned(),
                fields[3..].join(" "),
            ]);
        } else if section == "authority" {
            assert_eq!(fields[2], "SOA", "{line}");
            soa = true;
        }
    }
    (name, qtype, rcode, answer, soa)
}

/// The names of the captured answers this step answers: pod names and the namespaces' own.
const CAPTURED: [&str; 13] = [
    "pod-name.A",
    "pod-name.AAAA",
    "pod-name-unknown.A",
    "pod-name-mapped.A",
    "pod-name-mapped.AAAA",
    "pod-name-no-address.A",
    "pod.A",
    "pod-namespace.A",
    "pod-name-nonexistent-namespace.A",
    "nonexistent-namespace.A",
    "labelled.svc.A",
    "svc.A",
    "svc.SOA",
];

/// The cluster of the captured namespaces answers the captured pod and namespace names as `CoreDNS` did, but for
/// the TTL: its own SOA minimum (D221), where the capture has `CoreDNS`'s.
#[test]
fn the_captured_core_dns_answers() {
    for minor in MINORS {
        let listed = Request::read(minor, "namespaces").values();
        let namespaces: Vec<&str> = listed[0]["items"]
            .as_array()
            .expect("the namespaces")
            .iter()
            .map(|namespace| namespace["metadata"]["name"].as_str().expect("a name"))
            .collect();
        let pipeline = served(&namespaces);
        let answers = coredns(minor);
        for stem in CAPTURED {
            let (_, text) = answers
                .iter()
                .find(|(captured, _)| captured == stem)
                .expect("a captured answer");
            let (name, qtype, rcode, answer, soa) = captured(text);
            let qtype = qtype.parse().expect("a type");
            let reply = reply(&pipeline, name, qtype, false);
            let what = format!("{minor} {stem}");
            assert_eq!(reply.rcode().to_string(), rcode, "{what}");
            let (got, authority) = records(&reply);
            let got: Vec<[String; 3]> = got
                .iter()
                .map(|record| {
                    let fields: Vec<&str> = record.split_whitespace().collect();
                    assert_eq!(fields[1], "60", "{what}: the SOA minimum");
                    [
                        fields[0].to_owned(),
                        fields[3].to_owned(),
                        fields[4..].join(" "),
                    ]
                })
                .collect();
            assert_eq!(got, answer, "{what}");
            assert_eq!(authority == [SOA], soa, "{what}");
        }
    }
}

/// The captured answers D224 differs from, each with what `CoreDNS` said and what is said here: ANY and SRV of a pod
/// name, an endpoint label below it, SOA of a name below the apex.
#[test]
fn the_differences_from_the_captured_core_dns_answers() {
    let pipeline = served(&["labelled"]);
    for minor in MINORS {
        let answers = coredns(minor);
        for (stem, rcode, records, ours) in [
            (
                "pod-name-unknown.ANY",
                Rcode::NOERROR,
                0,
                (Rcode::NOERROR, 1),
            ),
            (
                "pod-name-unknown.SRV",
                Rcode::NOERROR,
                1,
                (Rcode::NOERROR, 0),
            ),
            (
                "pod-name-endpoint.A",
                Rcode::NOERROR,
                1,
                (Rcode::NXDOMAIN, 0),
            ),
            ("nothing.svc.SOA", Rcode::NOERROR, 0, (Rcode::NXDOMAIN, 0)),
        ] {
            let (_, text) = answers
                .iter()
                .find(|(captured, _)| captured == stem)
                .expect("a captured answer");
            let (name, qtype, said, answer, _) = captured(text);
            let what = format!("{minor} {stem}");
            assert_eq!(said, rcode.to_string(), "{what}");
            assert_eq!(answer.len(), records, "{what}");
            let reply = reply(&pipeline, name, qtype.parse().expect("a type"), false);
            assert_eq!((reply.rcode(), reply.answer.len()), ours, "{what}");
        }
    }
}

/// Each name form, `<name>.cluster.local`, whatever its case: an address of the type asked or of ANY, NODATA for
/// another type, NXDOMAIN for a namespace that does not exist, a label that is no address, a longer name.
#[test]
fn every_pod_name_form() {
    let pipeline = served(&["labelled", "plain"]);
    let (noerror, nxdomain) = (Rcode::NOERROR, Rcode::NXDOMAIN);
    for (name, qtype, rcode, answer) in [
        ("pod", RecordType::A, noerror, None),
        ("labelled.pod", RecordType::A, noerror, None),
        ("Plain.POD", RecordType::AAAA, noerror, None),
        ("nothing.pod", RecordType::A, nxdomain, None),
        (
            "10-244-0-7.labelled.pod",
            RecordType::A,
            noerror,
            Some("A 10.244.0.7"),
        ),
        (
            "10-244-0-7.LABELLED.Pod",
            RecordType::ANY,
            noerror,
            Some("A 10.244.0.7"),
        ),
        ("10-244-0-7.labelled.pod", RecordType::AAAA, noerror, None),
        ("10-244-0-7.labelled.pod", RecordType::TXT, noerror, None),
        (
            "fd00-10-244--7.plain.pod",
            RecordType::AAAA,
            noerror,
            Some("AAAA fd00:10:244::7"),
        ),
        (
            "fd00--0.plain.pod",
            RecordType::ANY,
            noerror,
            Some("AAAA fd00::"),
        ),
        ("fd00-10-244--7.plain.pod", RecordType::A, noerror, None),
        (
            "--ffff-a00-1.plain.pod",
            RecordType::A,
            noerror,
            Some("A 10.0.0.1"),
        ),
        ("10-244-0-7.nothing.pod", RecordType::A, nxdomain, None),
        ("10-244-0.labelled.pod", RecordType::A, nxdomain, None),
        ("x.10-244-0-7.labelled.pod", RecordType::A, nxdomain, None),
        (
            "FD00--1.plain.pod",
            RecordType::AAAA,
            noerror,
            Some("AAAA fd00::1"),
        ),
        // A label of bytes that are no hex digit or hyphen is no address, however `parse` reads it.
        ("10.244.0.7.labelled.pod", RecordType::A, nxdomain, None),
        ("--ffff-1.2.3.4.plain.pod", RecordType::A, nxdomain, None),
        ("fe80--1%eth0.plain.pod", RecordType::AAAA, nxdomain, None),
        ("fd000--1.plain.pod", RecordType::AAAA, nxdomain, None),
    ] {
        let name = format!("{name}.{APEX}");
        let answer = answer.map(|data| format!("{name}. 60 IN {data}"));
        let what = format!("{name} {qtype}");
        assert_reply(
            &reply(&pipeline, &name, qtype, false),
            rcode,
            answer.as_slice(),
            &what,
        );
    }
}

/// A name of a type that is no address, at a pod name, a namespace's and `pod.<zone>`: NODATA, the SOA alone, for
/// every type (RFC 2308 §2.2).
#[test]
fn a_pod_name_has_no_data_but_its_address() {
    let pipeline = served(&["labelled"]);
    for qtype in [
        RecordType::DS,
        RecordType::NS,
        RecordType::SOA,
        RecordType::CNAME,
        RecordType::SRV,
        RecordType::MX,
        RecordType::PTR,
    ] {
        for name in [
            "10-244-0-7.labelled.pod.cluster.local",
            "labelled.pod.cluster.local",
            "pod.cluster.local",
            "labelled.svc.cluster.local",
            "svc.cluster.local",
        ] {
            assert_reply(
                &reply(&pipeline, name, qtype, false),
                Rcode::NOERROR,
                &EMPTY,
                &format!("{name} {qtype}"),
            );
        }
    }
}

/// `svc.<zone>` and `<ns>.svc.<zone>` exist where the zone has no such name; below a namespace that does not exist,
/// a name is the zone's; and the zone's own names are its.
#[test]
fn namespace_names_exist_where_the_zone_has_none() {
    let pipeline = served(&["labelled"]);
    for (name, qtype, rcode) in [
        ("svc.cluster.local", RecordType::A, Rcode::NOERROR),
        (
            "labelled.svc.cluster.local",
            RecordType::SOA,
            Rcode::NOERROR,
        ),
        ("LABELLED.svc.cluster.local", RecordType::A, Rcode::NOERROR),
        ("nothing.svc.cluster.local", RecordType::A, Rcode::NXDOMAIN),
        (
            "web.labelled.svc.cluster.local",
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        (
            "a.b.labelled.svc.cluster.local",
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        ("nothing.cluster.local", RecordType::A, Rcode::NXDOMAIN),
    ] {
        assert_reply(
            &reply(&pipeline, name, qtype, false),
            rcode,
            &EMPTY,
            &format!("{name} {qtype}"),
        );
    }
    let (answer, _) = records(&reply(
        &pipeline,
        "venera.cluster.local",
        RecordType::A,
        false,
    ));
    assert_eq!(
        answer,
        [
            "venera.cluster.local. 3600 IN A 10.1.0.52",
            "venera.cluster.local. 3600 IN A 128.9.0.32"
        ]
    );
}

/// A zone without a cluster has no pod names; a cluster given again replaces the one before.
#[test]
fn a_zone_without_a_cluster_is_unaffected() {
    let plain = Pipeline::new(vec![Stage::Authoritative(
        Authoritative::new([zone()]).expect("one zone"),
    )]);
    let replaced = Pipeline::new(vec![Stage::Authoritative(
        Authoritative::new([zone()])
            .expect("one zone")
            .with_cluster(
                &dns(APEX),
                Arc::new(Cluster::new(["labelled"], Pods::Insecure)),
            )
            .expect("an unsigned zone")
            .with_cluster(
                &dns(APEX),
                Arc::new(Cluster::new(["plain"], Pods::Insecure)),
            )
            .expect("an unsigned zone"),
    )]);
    for (pipeline, name, rcode) in [
        (
            &plain,
            "10-244-0-7.labelled.pod.cluster.local",
            Rcode::NXDOMAIN,
        ),
        (&plain, "svc.cluster.local", Rcode::NXDOMAIN),
        (
            &replaced,
            "10-244-0-7.labelled.pod.cluster.local",
            Rcode::NXDOMAIN,
        ),
        (&replaced, "plain.pod.cluster.local", Rcode::NOERROR),
    ] {
        assert_reply(
            &reply(pipeline, name, RecordType::A, false),
            rcode,
            &EMPTY,
            name,
        );
    }
}

/// A cluster is refused for an apex no zone has and for a signed zone, whose answers a cluster's names would
/// leave unsigned and unproved (D224).
#[test]
fn a_cluster_is_refused_where_it_cannot_answer() {
    let cluster = || Arc::new(Cluster::new(["labelled"], Pods::Insecure));
    let refused = |apex: &str| {
        Authoritative::new([example(), zone()])
            .expect("two zones")
            .with_cluster(&dns(apex), cluster())
            .err()
    };
    assert_eq!(
        refused("cluster.example"),
        Some(ClusterError::NoZone(dns("cluster.example")))
    );
    assert_eq!(
        refused("example"),
        Some(ClusterError::Signed(dns("example")))
    );
    assert_eq!(refused(APEX), None);
}

/// A signed zone answers a pod name as it does without the cluster, its proofs and signatures to a client with DO
/// (D224): the NXDOMAIN of the zone, not a synthesized answer.
#[test]
fn a_signed_zone_answers_as_without_a_cluster() {
    let pipeline = Pipeline::new(vec![Stage::Authoritative(
        Authoritative::new([example()]).expect("one zone"),
    )]);
    for name in [
        "10-244-0-7.labelled.pod.example",
        "labelled.svc.example",
        "svc.example",
    ] {
        let reply = reply(&pipeline, name, RecordType::A, true);
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{name}");
        let (answer, authority) = records(&reply);
        assert!(answer.is_empty(), "{name}");
        for rtype in [" SOA ", " NSEC ", " RRSIG "] {
            assert!(
                authority.iter().any(|record| record.contains(rtype)),
                "{name} {rtype}: {authority:?}"
            );
        }
    }
}

/// An unsigned zone answers a client with DO without signatures or proofs, the DO bit copied and no AD (RFC 4035
/// §3.2.3: a server that does not validate does not set AD).
#[test]
fn a_cluster_answer_to_do_has_no_signatures() {
    let pipeline = served(&["labelled"]);
    for (name, qtype, rcode) in [
        (
            "10-244-0-7.labelled.pod.cluster.local",
            RecordType::A,
            Rcode::NOERROR,
        ),
        (
            "10-244-0-7.labelled.pod.cluster.local",
            RecordType::AAAA,
            Rcode::NOERROR,
        ),
        (
            "10-244-0-7.nothing.pod.cluster.local",
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        ("labelled.svc.cluster.local", RecordType::A, Rcode::NOERROR),
    ] {
        let reply = reply(&pipeline, name, qtype, true);
        assert_eq!(reply.rcode(), rcode, "{name} {qtype}");
        assert!(!reply.header.flags.contains(Flags::AD), "{name} {qtype}");
        assert_eq!(
            reply
                .edns
                .as_ref()
                .map(|edns| edns.flags.contains(EdnsFlags::DO)),
            Some(true),
            "{name} {qtype}: DO copied"
        );
        let (answer, authority) = records(&reply);
        assert!(
            answer
                .iter()
                .chain(&authority)
                .all(|record| !record.contains(" RRSIG ") && !record.contains(" NSEC")),
            "{name} {qtype}: {answer:?} {authority:?}"
        );
    }
}

/// The cases of `CoreDNS`'s `handler_pod_disabled_test.go`, and the namespace names that `pods disabled` leaves as
/// they were: every name below `pod.<zone>` is NXDOMAIN, an address or not, its namespace there or not (`findPods`
/// has `podModeDisabled` answer `errNoItems`), where `pod.<zone>` and the services' names are the same.
#[test]
fn core_dns_pod_disabled_cases() {
    let pipeline = served_pods(&["podns", "labelled"], Pods::Disabled);
    let (noerror, nxdomain) = (Rcode::NOERROR, Rcode::NXDOMAIN);
    for (name, qtype, rcode) in [
        (
            "10-240-0-1.podns.pod.cluster.local",
            RecordType::A,
            nxdomain,
        ),
        ("172-0-0-2.podns.pod.cluster.local", RecordType::A, nxdomain),
        (
            "fd00--1.podns.pod.cluster.local",
            RecordType::AAAA,
            nxdomain,
        ),
        (
            "10-240-0-1.nothing.pod.cluster.local",
            RecordType::A,
            nxdomain,
        ),
        ("blah.podns.pod.cluster.local", RecordType::A, nxdomain),
        ("podns.pod.cluster.local", RecordType::A, nxdomain),
        ("nothing.pod.cluster.local", RecordType::A, nxdomain),
        ("pod.cluster.local", RecordType::A, noerror),
        ("svc.cluster.local", RecordType::A, noerror),
        ("labelled.svc.cluster.local", RecordType::A, noerror),
        ("nothing.svc.cluster.local", RecordType::A, nxdomain),
    ] {
        assert_reply(
            &reply(&pipeline, name, qtype, false),
            rcode,
            &EMPTY,
            &format!("{name} {qtype}"),
        );
    }
}
