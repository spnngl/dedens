//! The allocations of an authoritative reply (D206, D209, D224): the message's sections, each allocated once, and
//! the proofs under DO; no record's owner name is copied, nor the SOA of a denial, a cluster's too. One test per
//! file: the allocator counts every thread, and a second test's allocations would show in the first's. libtest's
//! main thread still books the test it just started, so one round of several at the count proves it: a reply that
//! allocates more would show in every round.

use std::alloc::System;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use dedens_proto::edns::{Edns, EdnsFlags};
use dedens_proto::{Message, Question, RecordType, Transport, Ttl};
use dedens_server::{Authoritative, Cluster, Pipeline, Pods, Stage, Step};
use dedens_testkit::dns;
use dedens_zone::{Limits, Source, Zone};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static ALLOC: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The zone file `file` of `testdata`, loaded with `origin` as its apex, records without a TTL at 3600 seconds.
fn load(file: &str, origin: &str) -> Arc<Zone> {
    let text = std::fs::read(dedens_testkit::path(file)).expect("the zone file");
    let source = Source {
        name: file,
        text: &text,
        default_ttl: Some(Ttl::from_wire(3600)),
    };
    let mut include = |_: &str| {
        std::fs::read(dedens_testkit::path("zones/rfc1035_isi_mailboxes.zone"))
            .map_err(|e| e.to_string())
    };
    let loaded = Zone::load(dns(origin), source, &mut include, &Limits::default());
    Arc::new(loaded.expect("the zone loads").zone)
}

/// A query for `name` and `qtype` with an OPT record, DO as `dnssec` says.
fn query(name: &str, qtype: RecordType, dnssec: bool) -> Vec<u8> {
    let mut query = Message::query(7, Question::new(dns(name), qtype));
    query.edns = Some(Edns {
        flags: if dnssec {
            EdnsFlags::DO
        } else {
            EdnsFlags::default()
        },
        ..Edns::default()
    });
    query.to_vec().expect("a query fits")
}

/// A query (name, type), DO, and the allocations and growths its reply makes.
type Case = ((&'static str, RecordType), bool, (usize, usize));

/// The allocations and growths of each reply of `pipeline` to `cases` (the query, DO, the counts): the question's
/// allocation, then those of the sections.
fn assert_allocations(pipeline: &Pipeline, cases: &[Case]) {
    let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut out = vec![0; 1232];
    for &((name, qtype), dnssec, (allocations, growths)) in cases {
        let wire = query(name, qtype, dnssec);
        let rounds: [_; 3] = std::array::from_fn(|_| {
            let region = Region::new(ALLOC);
            for _ in 0..100 {
                let step = pipeline.query(&wire, Transport::Udp, from, 0, &mut out);
                assert!(matches!(step, Step::Reply(_)), "{step:?}");
            }
            region.change()
        });
        assert!(
            rounds
                .iter()
                .any(|stats| stats.allocations == 100 * allocations
                    && stats.reallocations == 100 * growths),
            "{name} {qtype} DO {dnssec}: {rounds:?}"
        );
    }
}

#[test]
fn an_authoritative_reply_allocates_each_section_once() {
    let pipeline = Pipeline::new(vec![Stage::Authoritative(
        // The captured signed root zone, NSEC, and the NSEC3 zone of RFC 5155 Appendix A.
        Authoritative::new([
            load("authoritative/zones/root.zone", "."),
            load("zones/rfc5155_appendix_a.zone", "example."),
        ])
        .expect("two zones"),
    )]);
    // The query, DO, and the allocations and growths of its reply: the question's, then those of the sections.
    let cases = [
        // An answer: the question, the SOA.
        ((".", RecordType::SOA), false, (2, 0)),
        // An answer with addresses: the question, the 13 NS, their 26 addresses.
        ((".", RecordType::NS), false, (3, 0)),
        // A referral: the question, the 13 NS, the 26 addresses of the glue.
        (("www.example.com.", RecordType::A), false, (3, 0)),
        // A signed answer: the question, the SOA and its signature.
        ((".", RecordType::SOA), true, (2, 0)),
        // A signed referral: the question, the NS, grown for the DS and its signature, the glue.
        (("www.example.com.", RecordType::A), true, (3, 1)),
        // A signed name error: the question, the SOA grown for the NSEC records and their signatures, the proofs.
        (("nothing.invalid.", RecordType::A), true, (3, 1)),
        // The same, by NSEC3 (RFC 5155 Appendix B.1).
        (("a.c.x.w.example.", RecordType::A), true, (3, 1)),
    ];
    assert_allocations(&pipeline, &cases);

    // A cluster's names (D224), in an unsigned zone: the SOA of a denial is borrowed from the zone as a zone's own
    // denial is (D206).
    let cluster = Pipeline::new(vec![Stage::Authoritative(
        Authoritative::new([load("zones/rfc1035_isi.zone", "cluster.local.")])
            .expect("one zone")
            .with_cluster(
                &dns("cluster.local."),
                Arc::new(Cluster::new(["labelled"], Pods::Insecure)),
            )
            .expect("an unsigned zone"),
    )]);
    let cases = [
        // A pod answer: the question, the answer, the address's bytes.
        (
            ("10-244-0-7.labelled.pod.cluster.local.", RecordType::A),
            false,
            (3, 0),
        ),
        // The same with DO: a cluster's names are not signed.
        (
            ("10-244-0-7.labelled.pod.cluster.local.", RecordType::A),
            true,
            (3, 0),
        ),
        // NODATA: the question, the SOA.
        (
            ("10-244-0-7.labelled.pod.cluster.local.", RecordType::AAAA),
            false,
            (2, 0),
        ),
        (
            ("labelled.svc.cluster.local.", RecordType::A),
            false,
            (2, 0),
        ),
        // NXDOMAIN: the same.
        (
            ("10-244-0-7.nothing.pod.cluster.local.", RecordType::A),
            false,
            (2, 0),
        ),
    ];
    assert_allocations(&cluster, &cases);
}
