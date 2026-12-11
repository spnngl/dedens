//! The cluster domain built from the API's captured objects (D225): the records of D221, by the Kubernetes DNS
//! specification §2.2 to §2.5 (`docs/specification.md`), answered as `CoreDNS` answered on the same kind cluster
//! (step 01's captures); the watch events applied one by one against their result listed at once; each bound and
//! filter; the serial (RFC 1982 §3).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use dedens_kubernetes::{
    Bounds, Change, Debounce, EndpointSlice, Event, Invalid, List, Mirror, Namespace, Namespaces,
    Resources, Selector, Service, ServiceKey, Settings, SettingsError, Version, next_serial,
};
use dedens_proto::{Name, Question, Rcode, Record, RecordType, Serial};
use dedens_testkit::kubernetes::coredns;
use dedens_zone::{At, End, Link, Zone};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, WatchEvent};
use k8s_openapi::serde::de::DeserializeOwned;
use k8s_openapi::{ListableResource, Metadata};

use crate::util::{List as Parsed, Mapped, body, replace};

/// The serial `CoreDNS` answered with before the watches' changes, and after.
pub(crate) const BEFORE: Serial = Serial::new(1_796_548_949);
/// See [`BEFORE`].
const AFTER: Serial = Serial::new(1_796_548_974);

/// The captures of `CoreDNS` not compared, each why.
const NOT_COMPARED: [(&str, &str); 5] = [
    ("pod", "pod names are D224's, answered before the zone"),
    (
        "nothing.svc.SOA",
        "CoreDNS answers SOA at any name with the apex SOA; the zone has an SOA at its apex alone (D224)",
    ),
    ("outside", "a name out of the cluster domain, forwarded"),
    (
        "apex.NS",
        "D221's NS is ns.dns.<zone>; CoreDNS names its own Service",
    ),
    (
        "_tcp.named-ports",
        "a name with names below it is NOERROR (RFC 8020 §2); CoreDNS answers NXDOMAIN",
    ),
];

/// The settings of the captured cluster: `CoreDNS`'s Corefile (`kubernetes cluster.local in-addr.arpa ip6.arpa`,
/// `ttl 30`), the NS addresses kube-dns's.
pub(crate) fn settings() -> Settings {
    let mut settings = Settings::new(name("cluster.local."));
    settings.reverse = vec![name("in-addr.arpa."), name("ip6.arpa.")];
    settings.ns_service = Some(ServiceKey {
        namespace: "kube-system".parse().expect("a label"),
        name: "kube-dns".parse().expect("a label"),
    });
    settings
}

#[track_caller]
pub(crate) fn name(text: &str) -> Name<'static> {
    text.parse().expect("a name")
}

/// The objects of the list capture `capture`, none refused.
#[track_caller]
pub(crate) fn items<T: Mapped>(capture: &str) -> Vec<T> {
    let list = Parsed::<T>::parse(&body(capture)).expect("a list");
    assert_eq!(list.refused(), [], "{capture}");
    list.items().to_vec()
}

/// The item `name` of the list capture `capture`, as the API wrote it.
#[track_caller]
pub(crate) fn api<T>(capture: &str, name: &str) -> T
where
    T: ListableResource + Metadata<Ty = ObjectMeta> + DeserializeOwned,
{
    let list: k8s_openapi::List<T> = serde_json::from_slice(&body(capture)).expect("a list");
    (list.items.into_iter())
        .find(|item| item.metadata().name.as_deref() == Some(name))
        .expect("the item")
}

/// The slice `name` of the list capture, its `endpoints` edited as JSON by `edit`: the field is a list on one minor
/// and an option of one on another (PR #243), so that the tests do not name it.
#[track_caller]
fn slice_with(
    name: &str,
    edit: impl FnOnce(&mut Vec<serde_json::Value>),
) -> discovery::EndpointSlice {
    let slice: discovery::EndpointSlice = api("endpointslices", name);
    let mut json = serde_json::to_value(slice).expect("JSON");
    edit(json["endpoints"].as_array_mut().expect("endpoints"));
    serde_json::from_value(json).expect("a slice")
}

/// A mirror of `settings` holding the three lists.
#[track_caller]
fn listed(settings: Settings) -> Mirror {
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(items("services")));
    mirror.replace(List::Slices(items("endpointslices")));
    mirror.replace(List::Namespaces(items("namespaces")));
    mirror
}

#[track_caller]
fn build(mirror: &Mirror, serial: Serial) -> Version {
    mirror.build(serial).expect("a version")
}

/// The changes of the watch capture `capture`, in order; a refusal fails the test.
#[track_caller]
fn changes<T: Mapped>(capture: &str) -> Vec<Change<T>> {
    let bytes = body(capture);
    let mut changes = Vec::new();
    for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        let event: WatchEvent<T::Api> = serde_json::from_slice(line).expect("an event");
        let change = match event {
            WatchEvent::Added(object) | WatchEvent::Modified(object) => {
                Change::Applied(T::try_from(&object).expect("an object"))
            }
            WatchEvent::Deleted(object) => {
                Change::Deleted(T::try_from(&object).expect("an object"))
            }
            WatchEvent::Bookmark { .. }
            | WatchEvent::ErrorStatus(_)
            | WatchEvent::ErrorOther(_) => {
                continue;
            }
        };
        changes.push(change);
    }
    changes
}

/// Every event of the three watch captures, each resource's in order.
pub(crate) fn events() -> Vec<Event> {
    let services = changes::<Service>("services-watch")
        .into_iter()
        .map(Event::Service);
    let slices = changes::<EndpointSlice>("endpointslices-watch")
        .into_iter()
        .map(Event::Slice);
    let namespaces = changes::<Namespace>("namespaces-watch")
        .into_iter()
        .map(Event::Namespace);
    services.chain(slices).chain(namespaces).collect()
}

/// The records of a zone, SOA first, as text.
fn records(zone: &Zone) -> Vec<String> {
    let rest = zone
        .transfer_records(At::default())
        .map(|(record, _)| record.to_string());
    std::iter::once(zone.soa_record().to_string())
        .chain(rest)
        .collect()
}

/// The records of a version, its zones in order.
fn all_records(version: &Version) -> Vec<String> {
    std::iter::once(&version.zone)
        .chain(&version.reverse)
        .map(Arc::as_ref)
        .flat_map(records)
        .collect()
}

/// A `CoreDNS` answer as `dedens` printed it: the question, the response code, the answer and authority sections.
struct Captured {
    question: Question<'static>,
    rcode: Rcode,
    answer: Vec<Record<'static>>,
    authority: Vec<Record<'static>>,
}

/// The capture `text`: its second line is the question and the code, then the sections, a record on each line, an
/// owner and TTL omitted repeating the line's above.
fn captured(text: &str) -> Captured {
    let mut lines = text.lines().skip(1);
    let mut head = lines.next().expect("a head").split_whitespace();
    let (qname, qtype, rcode) = (
        head.next().expect("a name"),
        head.next().expect("a type"),
        head.next().expect("a code"),
    );
    let mut captured = Captured {
        question: Question::new(name(qname), qtype.parse().expect("a type")),
        rcode: rcode.parse().expect("a code"),
        answer: Vec::new(),
        authority: Vec::new(),
    };
    let (mut section, mut owner, mut ttl) = ("", "", "");
    for line in lines {
        let Some(record) = line.strip_prefix("  ") else {
            section = line;
            continue;
        };
        let fields: Vec<&str> = record.split_whitespace().collect();
        let rest = if record.starts_with(' ') {
            fields.as_slice()
        } else {
            let (o, t) = (
                fields.first().expect("an owner"),
                fields.get(1).expect("a TTL"),
            );
            (owner, ttl) = (o, t.trim_end_matches('s'));
            fields.get(2..).expect("a type")
        };
        let record: Record<'static> = format!("{owner} {ttl} {}", rest.join(" "))
            .parse()
            .expect("a record");
        match section {
            "answer" => captured.answer.push(record),
            "authority" => captured.authority.push(record),
            _ => {}
        }
    }
    captured
}

/// The records of the zone in `answer`: the aliases followed, and the data.
fn answered(answer: &dedens_zone::Answer<'_>) -> Vec<String> {
    let mut texts = Vec::new();
    let mut push = |owner: &Name<'_>, rrset: &dedens_zone::RrSet| {
        for rdata in rrset.rdatas() {
            let record = Record {
                name: owner.reborrow(),
                class: dedens_proto::Class::IN,
                ttl: rrset.ttl(),
                rdata: rdata.reborrow(),
            };
            texts.push(record.to_string());
        }
    };
    for link in &answer.chain {
        if let Link::Cname { name, rrset, .. } = link {
            push(name, rrset);
        }
    }
    if let End::Data { name, rrset, .. } = &answer.end {
        push(name, rrset);
    }
    texts.sort();
    texts
}

/// The zone of `version` that holds `name`.
fn zone_of<'v>(version: &'v Version, name: &Name<'_>) -> Option<&'v Zone> {
    std::iter::once(&version.zone)
        .chain(&version.reverse)
        .map(Arc::as_ref)
        .filter(|zone| name.is_within(zone.apex()))
        .max_by_key(|zone| zone.apex().label_count())
}

/// Each capture whose stem `compared` selects, against `version`: the response code, the answer's records of the
/// zone, and the SOA of a denial.
#[track_caller]
fn compare(version: &Version, compared: impl Fn(&str) -> bool) -> usize {
    let mut count = 0;
    for (stem, text) in coredns(crate::util::MINOR) {
        if !compared(&stem)
            || NOT_COMPARED
                .iter()
                .any(|(prefix, _)| stem.starts_with(prefix))
        {
            continue;
        }
        let captured = captured(&text);
        let zone = zone_of(version, &captured.question.name).expect("a zone for each capture");
        let answer = zone.answer(&captured.question);
        assert_eq!(answer.rcode(), captured.rcode, "{stem}");
        let answer_records = &captured.answer;
        // The CNAME `CoreDNS` writes beside the addresses of a Service with an FQDN slice is left out (D225: no data
        // beside a CNAME, RFC 2181 §10.1).
        let beside = |record: &Record<'_>| {
            record.rtype() == RecordType::CNAME
                && (answer_records.iter())
                    .any(|other| other.name == record.name && other.rtype() != RecordType::CNAME)
        };
        let mut expected: Vec<String> = (answer_records.iter())
            .filter(|record| record.name.is_within(zone.apex()) && !beside(record))
            .map(ToString::to_string)
            .collect();
        expected.sort();
        assert_eq!(answered(&answer), expected, "{stem}");
        let soa: Vec<String> = captured.authority.iter().map(ToString::to_string).collect();
        if !soa.is_empty() {
            assert_eq!(soa, [zone.soa_record().to_string()], "{stem}");
        }
        count += 1;
    }
    count
}

/// Every name `CoreDNS` was asked about before the watches' changes is answered as it answered: dual-stack and
/// IPv6-only Services (§2.3.1), headless ones with ready endpoints and with none (NXDOMAIN, §2.4.1), hostnames and
/// the address written with dashes (§2.4.1), SRV of `ClusterIP` (§2.3.2) and headless Services (§2.4.2, a record for
/// each endpoint and port, weights as `CoreDNS`'s), `ExternalName` (§2.5), PTR of `ClusterIPs` (§2.3.3) and endpoints
/// (§2.4.3) of both families, `dns-version` (§2.2), the apex SOA, `ns.dns`, names asked in capitals.
#[test]
fn spec_s2_every_captured_name_is_answered_as_coredns_answered() {
    let version = build(&listed(settings()), BEFORE);
    let compared = compare(&version, |stem| !stem.starts_with("after-"));
    assert!(compared > 60, "{compared} captures compared");
    assert!(version.ns_addressed);
    assert_eq!(version.left_out, dedens_kubernetes::LeftOut::default());
}

/// The watches' events applied in order build the version their result listed at once builds, and it answers as
/// `CoreDNS` answered after them (a Service added and deleted, a pod replaced, a headless Service's endpoints
/// terminated).
#[test]
fn the_watch_events_applied_in_order_build_what_their_result_listed_builds() {
    let mut watched = listed(settings());
    let mut services: BTreeMap<(String, String), Service> =
        keyed(items("services"), |s| key(s.namespace(), s.name()));
    let mut slices: BTreeMap<(String, String), EndpointSlice> =
        keyed(items("endpointslices"), |s| {
            (s.namespace().to_string(), s.name().to_owned())
        });
    let mut namespaces: BTreeMap<(String, String), Namespace> =
        keyed(items("namespaces"), |n| key(n.name(), n.name()));
    // What a version holds, to see each event change it or not.
    let held = |mirror: &Mirror| {
        let version = build(mirror, BEFORE);
        (
            all_records(&version),
            version.namespaces,
            version.ns_addressed,
        )
    };
    let (mut changed, mut before) = (0, held(&watched));
    for event in events() {
        match &event {
            Event::Service(change) => fold(&mut services, change, |s| key(s.namespace(), s.name())),
            Event::Slice(change) => fold(&mut slices, change, |s| {
                (s.namespace().to_string(), s.name().to_owned())
            }),
            Event::Namespace(change) => fold(&mut namespaces, change, |n| key(n.name(), n.name())),
        }
        let said = watched.apply(event.clone());
        let after = held(&watched);
        assert_eq!(said, before != after, "{event:?}");
        changed += usize::from(said);
        before = after;
    }
    assert!(changed > 5, "{changed} events changed the records");
    let mut at_once = Mirror::new(settings());
    at_once.replace(List::Services(services.into_values().collect()));
    at_once.replace(List::Slices(slices.into_values().collect()));
    at_once.replace(List::Namespaces(namespaces.into_values().collect()));
    let version = build(&watched, AFTER);
    assert_eq!(all_records(&version), all_records(&build(&at_once, AFTER)));
    assert_eq!(watched.counts(), at_once.counts());
    let compared = compare(&version, |stem| stem.starts_with("after-"));
    assert_eq!(compared, 7);
}

fn key(namespace: &impl ToString, name: &impl ToString) -> (String, String) {
    (namespace.to_string(), name.to_string())
}

fn keyed<T>(
    objects: Vec<T>,
    key: impl Fn(&T) -> (String, String),
) -> BTreeMap<(String, String), T> {
    objects
        .into_iter()
        .map(|object| (key(&object), object))
        .collect()
}

fn fold<T: Clone>(
    objects: &mut BTreeMap<(String, String), T>,
    change: &Change<T>,
    key: impl Fn(&T) -> (String, String),
) {
    match change {
        Change::Applied(object) => {
            objects.insert(key(object), object.clone());
        }
        Change::Deleted(object) => {
            objects.remove(&key(object));
        }
        // The mirror drops the version it held, as no version of it is known good (D223); a Namespace's key is its
        // name twice.
        Change::Refused(refusal) => {
            if let Some(name) = refusal.name() {
                objects.remove(&self::key(&refusal.namespace().unwrap_or(name), &name));
            }
        }
    }
}

/// An event that changes no record says so: the same list again, a slice of a `ClusterIP` Service, a slice of no
/// ready endpoint; one that does says so too.
#[test]
fn a_change_of_no_record_says_so() {
    let mut mirror = listed(settings());
    assert!(!mirror.replace(List::Services(items("services"))));
    assert!(!mirror.replace(List::Slices(items("endpointslices"))));
    assert!(!mirror.replace(List::Namespaces(items("namespaces"))));
    let slices: Vec<EndpointSlice> = items("endpointslices");
    let not_ready = slices
        .iter()
        .find(|s| s.service().is_some_and(|s| s.as_str() == "not-ready"));
    let not_ready = not_ready.expect("a slice of not-ready").clone();
    assert!(!mirror.apply(Event::Slice(Change::Deleted(not_ready))));
    let named = slices
        .iter()
        .find(|s| s.service().is_some_and(|s| s.as_str() == "named-ports"));
    let named = named.expect("a slice of named-ports").clone();
    assert!(!mirror.apply(Event::Slice(Change::Deleted(named.clone()))));
    assert!(!mirror.apply(Event::Slice(Change::Applied(named))));
    let db = slices
        .iter()
        .find(|s| s.service().is_some_and(|s| s.as_str() == "db"));
    let db = db.expect("a slice of db").clone();
    assert!(mirror.apply(Event::Slice(Change::Deleted(db.clone()))));
    assert!(mirror.apply(Event::Slice(Change::Applied(db))));
}

/// Each list replaced says whether the records changed: a key that came, one that went.
#[test]
fn each_list_replaced_says_whether_the_records_changed() {
    let without = |items: Vec<EndpointSlice>| -> Vec<EndpointSlice> {
        let db = |s: &EndpointSlice| s.service().is_some_and(|s| s.as_str() == "db");
        items.into_iter().filter(|s| !db(s)).collect()
    };
    let mut mirror = Mirror::new(settings());
    assert!(mirror.replace(List::Services(items("services"))));
    assert!(mirror.replace(List::Slices(items("endpointslices"))));
    assert!(mirror.replace(List::Namespaces(items("namespaces"))));
    assert!(mirror.replace(List::Slices(without(items("endpointslices")))));
    let services: Vec<Service> = items("services");
    assert!(
        mirror.replace(List::Services(
            (services.into_iter())
                .filter(|s| s.name().as_str() != "web")
                .collect()
        ))
    );
    let namespaces: Vec<Namespace> = items("namespaces");
    assert!(
        mirror.replace(List::Namespaces(
            (namespaces.into_iter())
                .filter(|n| n.name().as_str() != "plain")
                .collect()
        ))
    );
}

/// Each change of a slice says whether the records changed, as `CoreDNS` compares the ready addresses and the ports
/// (`endpointsEquivalent`); a slice moved to another Service leaves the first.
#[test]
fn each_change_of_a_slice_says_whether_the_records_changed() {
    let db: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
    let not_ready: discovery::EndpointSlice = api("endpointslices", "not-ready-fxgvh");
    let fqdn: discovery::EndpointSlice = api("endpointslices", "manual-fqdn");
    // `slice`'s endpoints and ports in place of `like`.
    let instead = |like: &discovery::EndpointSlice, slice: &discovery::EndpointSlice| {
        let mut slice = slice.clone();
        slice.metadata = like.metadata.clone();
        slice
    };
    let moved_address = slice_with("db-gkh2p", |endpoints| {
        endpoints[0]["addresses"] = serde_json::json!(["10.244.0.70"]);
    });
    let mut renumbered = db.clone();
    renumbered.ports.as_mut().expect("ports")[0].port = Some(5433);
    let mut moved = db.clone();
    (moved.metadata.labels.as_mut().expect("labels")).insert(
        "kubernetes.io/service-name".to_owned(),
        "named-ports".to_owned(),
    );
    let cases = [
        ("the same", db.clone(), false),
        ("an address moved", moved_address, true),
        ("a port renumbered", renumbered, true),
        ("moved to a ClusterIP Service", moved, true),
        ("addresses become FQDNs", instead(&db, &fqdn), true),
        (
            "no ready address becomes FQDNs",
            instead(&not_ready, &fqdn),
            false,
        ),
    ];
    for (case, slice, changed) in cases {
        let mut mirror = listed(settings());
        let slice = EndpointSlice::try_from(&slice).expect("a slice");
        assert_eq!(
            mirror.apply(Event::Slice(Change::Applied(slice))),
            changed,
            "{case}"
        );
    }
}

/// A refused object goes as a deleted one (D223: no version of it is known good); a Service gone already changes
/// nothing; the other Services of its namespace stay.
#[test]
fn a_refused_object_goes_as_a_deleted_one() {
    let dual_stack = Question::new(
        name("dual-stack.labelled.svc.cluster.local."),
        RecordType::A,
    );
    let mut mirror = listed(settings());
    let mut db: core::Service = api("services", "db");
    db.spec.as_mut().expect("a spec").cluster_ip = Some("10.96.0.256".to_owned());
    db.spec.as_mut().expect("a spec").cluster_ips = None;
    let refused = Service::try_from(&db).expect_err("a refusal");
    assert!(mirror.apply(Event::Service(Change::Refused(refused.clone()))));
    assert!(!mirror.apply(Event::Service(Change::Refused(refused))));
    let version = build(&mirror, BEFORE);
    let db = Question::new(name("db.labelled.svc.cluster.local."), RecordType::A);
    assert_eq!(version.zone.answer(&db).rcode(), Rcode::NXDOMAIN);
    assert_eq!(answered(&version.zone.answer(&dual_stack)).len(), 1);

    let mut mirror = listed(settings());
    let mut slice: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
    slice.address_type = "IPv5".to_owned();
    let refused = EndpointSlice::try_from(&slice).expect_err("a refusal");
    assert!(mirror.apply(Event::Slice(Change::Refused(refused))));
    let version = build(&mirror, BEFORE);
    let addresses = |rtype| {
        let question = Question::new(name("db.labelled.svc.cluster.local."), rtype);
        answered(&version.zone.answer(&question)).len()
    };
    assert_eq!(
        (addresses(RecordType::A), addresses(RecordType::AAAA)),
        (0, 2)
    );
}

/// The endpoints and ports a held slice dropped are counted by check while it is held (D223).
#[test]
fn the_endpoints_dropped_are_counted_while_their_slice_is_held() {
    let mut mirror = listed(settings());
    assert_eq!(mirror.dropped().count(), 0);
    let web = slice_with("web-ftvd7", |endpoints| {
        endpoints[0]["addresses"] = serde_json::json!(["10.244.0.256"]);
    });
    let web = EndpointSlice::try_from(&web).expect("a slice");
    mirror.apply(Event::Slice(Change::Applied(web.clone())));
    assert_eq!(
        mirror.dropped().collect::<Vec<_>>(),
        [(Invalid::Address, 1)]
    );
    mirror.apply(Event::Slice(Change::Deleted(web)));
    assert_eq!(mirror.dropped().count(), 0);
}

/// The bounds of the mirror leave the newest key out and count it; an update of a key held still lands.
#[test]
fn d115_each_bound_of_the_mirror_leaves_the_newest_out_and_counts_it() {
    let mut settings = settings();
    settings.bounds = Bounds {
        services: 3,
        slices: 4,
        namespaces: 2,
        ..Bounds::default()
    };
    let mirror = listed(settings);
    let counts = mirror.counts();
    assert_eq!(
        (counts.services, counts.slices, counts.namespaces),
        (3, 4, 2)
    );
    let hits = mirror.hits();
    assert_eq!(
        (hits.services, hits.slices, hits.namespaces),
        (15 - 3, 18 - 4, 8 - 2)
    );
}

/// Past `bounds.endpoints` a headless Service's endpoints, and so their SRV records, are left out, counted; past
/// `bounds.records` the newest Services are, whole, and counted.
#[test]
fn d115_each_bound_of_a_version_leaves_the_newest_out_and_counts_it() {
    let mut settings = settings();
    settings.bounds.endpoints = 1;
    let version = build(&listed(settings.clone()), BEFORE);
    assert!(version.left_out.endpoints > 0, "{:?}", version.left_out);
    let addresses: usize = [RecordType::A, RecordType::AAAA]
        .map(|rtype| {
            answered(&version.zone.answer(&Question::new(
                name("db.labelled.svc.cluster.local."),
                rtype,
            )))
            .len()
        })
        .iter()
        .sum();
    assert_eq!(addresses, 1);

    settings.bounds = Bounds {
        records: 40,
        ..Bounds::default()
    };
    let version = build(&listed(settings), BEFORE);
    assert!(version.left_out.services > 0, "{:?}", version.left_out);
    let kept: usize = std::iter::once(&version.zone)
        .chain(&version.reverse)
        .map(Arc::as_ref)
        .map(Zone::record_count)
        .sum();
    assert!(kept <= 40, "{kept} records");
    // The oldest Service of every cluster is kept.
    let kubernetes = Question::new(name("kubernetes.default.svc.cluster.local."), RecordType::A);
    assert_eq!(answered(&version.zone.answer(&kubernetes)).len(), 1);
}

/// The records bound counts every zone's records, the reverse zones' apexes too: a Service whose records fill it
/// exactly is kept, one record short it is left out.
#[test]
fn d115_the_records_bound_is_reached_exactly() {
    let mut settings = settings();
    settings.namespaces = Namespaces::Listed(["default".parse().expect("a label")].into());
    let count = |settings: &Settings| {
        let version = build(&listed(settings.clone()), BEFORE);
        let records: usize = std::iter::once(&version.zone)
            .chain(&version.reverse)
            .map(Arc::as_ref)
            .map(Zone::record_count)
            .sum();
        (records, version.left_out.services)
    };
    let (records, left_out) = count(&settings);
    assert_eq!(left_out, 0);
    settings.bounds.records = records;
    assert_eq!(count(&settings), (records, 0));
    settings.bounds.records = records - 1;
    assert_eq!(count(&settings).1, 1);
}

/// The endpoints bound keeps the oldest slices' endpoints: the order the slices came in, not their names.
#[test]
fn d115_the_endpoints_bound_keeps_the_oldest_slices() {
    let mut settings = settings();
    settings.bounds.endpoints = 2;
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(items("services")));
    let mut slices: Vec<EndpointSlice> = items("endpointslices");
    // `db-ldzt2`, of IPv6, before `db-gkh2p`.
    slices.reverse();
    mirror.replace(List::Slices(slices));
    let version = build(&mirror, BEFORE);
    let addresses = |rtype| {
        let question = Question::new(name("db.labelled.svc.cluster.local."), rtype);
        answered(&version.zone.answer(&question)).len()
    };
    assert_eq!(
        (addresses(RecordType::A), addresses(RecordType::AAAA)),
        (0, 2)
    );
}

/// A headless name holds an address per endpoint the bound keeps, past the 100 records of a set that a zone file's
/// limits allow.
#[test]
fn d115_a_headless_name_holds_as_many_addresses_as_the_bound() {
    let mut settings = settings();
    settings.bounds.endpoints = 150;
    let slice = slice_with("db-gkh2p", |endpoints| {
        let first = endpoints[0].clone();
        *endpoints = (0..150_u8)
            .map(|n| {
                let mut endpoint = first.clone();
                endpoint["addresses"] = serde_json::json!([format!("10.244.1.{n}")]);
                endpoint
                    .as_object_mut()
                    .expect("an endpoint")
                    .remove("hostname");
                endpoint
            })
            .collect();
    });
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(items("services")));
    mirror.replace(List::Slices(vec![
        EndpointSlice::try_from(&slice).expect("a slice"),
    ]));
    let version = build(&mirror, BEFORE);
    let db = Question::new(name("db.labelled.svc.cluster.local."), RecordType::A);
    assert_eq!(answered(&version.zone.answer(&db)).len(), 150);
}

/// A cluster domain of `wire` bytes, labels of `a`.
pub(crate) fn apex(wire: usize) -> Name<'static> {
    let mut labels = Vec::new();
    let mut rest = wire - 1;
    while rest > 0 {
        let length = rest.min(64);
        labels.push(vec![b'a'; length - 1]);
        rest -= length;
    }
    Name::from_labels(labels.iter().map(Vec::as_slice)).expect("a name")
}

/// A name past 255 bytes (RFC 1035 §2.3.4) is left out and counted: a Service's, with its records, an SRV record's,
/// an endpoint's, with its addresses at the Service's name.
#[test]
fn a_name_too_long_is_left_out_and_counted() {
    // The cluster domain's bytes, the Service, the names left out, whether the Service's name holds records.
    let cases = [
        // `kubernetes.default.svc.` adds 23 bytes.
        (240, "kubernetes", 1, false),
        // `_https._tcp.kubernetes.default.svc.` adds 35.
        (225, "kubernetes", 1, true),
        // `db.labelled.svc.` adds 16, `db-0.db.labelled.svc.` 21: two endpoints of two families.
        (237, "db", 4, false),
    ];
    for (wire, service, left_out, named) in cases {
        let mut settings = settings();
        settings.zone = apex(wire);
        let mut mirror = Mirror::new(settings);
        let services: Vec<Service> = items("services");
        mirror.replace(List::Services(
            (services.into_iter())
                .filter(|s| s.name().as_str() == service)
                .collect(),
        ));
        let slices: Vec<EndpointSlice> = items("endpointslices");
        mirror.replace(List::Slices(
            (slices.into_iter())
                .filter(|s| s.service().is_some_and(|s| s.as_str() == service))
                .collect(),
        ));
        let version = build(&mirror, BEFORE);
        assert_eq!(version.left_out.names, left_out, "{wire} {service}");
        let held = (records(&version.zone).iter()).any(|r| r.starts_with(&format!("{service}.")));
        assert_eq!(held, named, "{wire} {service}");
    }
}

/// `namespaces` mirrors the namespaces listed alone; `namespace_labels` the objects of every namespace, those of a
/// namespace held alone in a version, so a Namespace that arrives after its Services brings them in.
#[test]
fn each_namespace_filter_selects_its_namespaces() {
    let db = Question::new(name("db.labelled.svc.cluster.local."), RecordType::A);
    let web = Question::new(name("web.plain.svc.cluster.local."), RecordType::A);

    let mut listed_only = settings();
    listed_only.namespaces = Namespaces::Listed(["plain".parse().expect("a label")].into());
    let version = build(&self::listed(listed_only), BEFORE);
    assert_eq!(version.zone.answer(&db).rcode(), Rcode::NXDOMAIN);
    assert_eq!(version.zone.answer(&web).rcode(), Rcode::NOERROR);

    let mut labelled = settings();
    labelled.namespaces =
        Namespaces::Labelled(Selector::new([("team", "platform")]).expect("a selector"));
    let mut mirror = Mirror::new(labelled);
    mirror.replace(List::Services(items("services")));
    mirror.replace(List::Slices(items("endpointslices")));
    assert_eq!(
        build(&mirror, BEFORE).zone.answer(&db).rcode(),
        Rcode::NXDOMAIN
    );
    // The API server selects: the Namespaces watch lists those of the label alone.
    let selected = selected_namespaces("team", "platform");
    assert_eq!(selected.len(), 1);
    assert!(mirror.replace(List::Namespaces(selected)));
    let version = build(&mirror, BEFORE);
    assert_eq!(version.zone.answer(&db).rcode(), Rcode::NOERROR);
    assert_eq!(version.zone.answer(&web).rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        Selector::new([("team", "platform")])
            .expect("a selector")
            .to_string(),
        "team=platform"
    );
    assert!(Selector::new([("-team", "platform")]).is_err());
}

/// A selector takes the keys and values Kubernetes takes (`IsQualifiedName`, `IsValidLabelValue`), and writes the
/// `labelSelector` of its pairs.
#[test]
fn a_selector_takes_what_kubernetes_takes() {
    let selector = Selector::new([("example.com/team", "platform"), ("app", "")]);
    let selector = selector.expect("a selector");
    assert_eq!(selector.to_string(), "app=,example.com/team=platform");
    assert!(!selector.is_empty());
    assert!(
        Selector::new::<&str, &str>([])
            .expect("a selector")
            .is_empty()
    );
    let refused = [
        ("example.com/", "v"),
        ("/team", "v"),
        ("example_com/team", "v"),
        ("example..com/team", "v"),
        ("team-", "v"),
        ("team", "-v"),
    ];
    for (key, value) in refused {
        assert!(Selector::new([(key, value)]).is_err(), "{key}={value}");
    }
    let long = "a".repeat(63);
    let prefix = [long.as_str(); 4].join(".");
    assert!(Selector::new([(format!("{}/team", &prefix[..253]), "v")]).is_ok());
    assert!(Selector::new([(format!("{prefix}/team"), "v")]).is_err());
}

/// The default bounds are D225's.
#[test]
fn d225_the_default_bounds() {
    assert_eq!(
        Bounds::default(),
        Bounds {
            services: 100_000,
            slices: 200_000,
            namespaces: 100_000,
            endpoints: 5000,
            records: 1 << 20,
            records_per_service: 1 << 16,
        }
    );
}

/// The Namespaces of the list capture carrying the label `key` of `value`.
pub(crate) fn selected_namespaces(key: &str, value: &str) -> Vec<Namespace> {
    let list: k8s_openapi::List<core::Namespace> =
        serde_json::from_slice(&body("namespaces")).expect("a list");
    (list.items.iter())
        .filter(|n| {
            n.metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(key))
                .is_some_and(|v| v == value)
        })
        .map(|n| Namespace::try_from(n).expect("a namespace"))
        .collect()
}

/// An address that is a Service's and an endpoint's points to the Service (D225), and with no NS Service the NS has
/// no address.
#[test]
fn spec_s2_3_3_a_service_address_wins_the_ptr_over_an_endpoint() {
    let slices = Parsed::<EndpointSlice>::parse(&replace(
        &body("endpointslices"),
        "\"10.244.0.7\"",
        "\"10.96.0.10\"",
    ));
    let slices = slices.expect("a list").items().to_vec();
    let mut settings = settings();
    settings.ns_service = None;
    // The Services in either order: the endpoint's (`db`) first or last.
    let mut services: Vec<Service> = items("services");
    let mut mirror = Mirror::new(settings.clone());
    mirror.replace(List::Services(services.clone()));
    mirror.replace(List::Slices(slices.clone()));
    let first = build(&mirror, BEFORE);
    services.reverse();
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(services));
    mirror.replace(List::Slices(slices));
    let version = build(&mirror, BEFORE);
    assert_eq!(all_records(&first), all_records(&version));
    let ptr = Question::new(
        Name::reverse(IpAddr::from([10, 96, 0, 10])),
        RecordType::PTR,
    );
    let zone = zone_of(&version, &ptr.name).expect("a reverse zone");
    let answer = answered(&zone.answer(&ptr));
    assert_eq!(answer.len(), 1);
    assert!(
        answer
            .iter()
            .all(|r| r.ends_with("kube-dns.kube-system.svc.cluster.local.")),
        "{answer:?}"
    );
    assert!(!version.ns_addressed);
    let ns = Question::new(name("ns.dns.cluster.local."), RecordType::A);
    assert_eq!(version.zone.answer(&ns).rcode(), Rcode::NXDOMAIN);
}

/// The SOA's TTL is min(TTL, 300), its minimum the TTL (`CoreDNS` `SOA`); every other record has the TTL.
#[test]
fn the_ttl_is_the_zone_s_and_the_soa_s_at_most_300() {
    let mut settings = settings();
    settings.ttl = dedens_kubernetes::ZoneTtl::new(600).expect("a TTL");
    let version = build(&listed(settings), BEFORE);
    assert_eq!(version.zone.soa_ttl().get(), 300);
    assert_eq!(version.zone.soa().minimum, 600);
    assert!(
        records(&version.zone)
            .iter()
            .skip(1)
            .all(|r| r.contains("\t600\t")),
        "{:?}",
        records(&version.zone)
    );
    assert!(dedens_kubernetes::ZoneTtl::new(3601).is_none());
}

/// Each serial is ahead of the one before (RFC 1982 §3.2): the clock's, else the last plus one, across the wrap.
#[test]
fn rfc1982_s3_2_each_serial_is_ahead_of_the_last() {
    assert_eq!(next_serial(1_796_548_949, None), BEFORE);
    assert_eq!(next_serial(1_796_548_974, Some(BEFORE)), AFTER);
    assert_eq!(
        next_serial(1_796_548_949, Some(AFTER)),
        Serial::new(1_796_548_975)
    );
    assert_eq!(
        next_serial(1_796_548_974, Some(AFTER)),
        Serial::new(1_796_548_975)
    );
    assert_eq!(next_serial(5, Some(Serial::new(u32::MAX))), Serial::new(5));
    assert_eq!(
        next_serial(u64::from(u32::MAX), Some(Serial::new(u32::MAX))),
        Serial::new(0)
    );
    // The clock's low 32 bits.
    assert_eq!(next_serial((1 << 32) + 7, None), Serial::new(7));
}

/// A Service whose records pass `bounds.records_per_service` is left out whole and counted, the others kept; one that
/// fills it exactly is kept.
#[test]
fn d115_the_records_of_a_service_bound_leaves_it_out_whole() {
    let mut settings = settings();
    settings.namespaces = Namespaces::Listed(["default".parse().expect("a label")].into());
    let oversized = |settings: &Settings, bound: usize| {
        let mut settings = settings.clone();
        settings.bounds.records_per_service = bound;
        build(&listed(settings), BEFORE).left_out.oversized
    };
    // `kubernetes` is the only Service of `default`: its records fill the least bound that keeps it.
    let fits = (1..16).find(|&bound| oversized(&settings, bound) == 0);
    let fits = fits.expect("a bound that keeps it");
    // The A, the SRV of its port and the PTR of its address.
    assert_eq!(fits, 3);
    assert_eq!(oversized(&settings, fits - 1), 1);

    let mut settings = self::settings();
    settings.bounds.records_per_service = fits;
    let version = build(&listed(settings), BEFORE);
    assert!(version.left_out.oversized > 0, "{:?}", version.left_out);
    assert_eq!(version.left_out.services, 0);
    let kubernetes = Question::new(name("kubernetes.default.svc.cluster.local."), RecordType::A);
    assert_eq!(answered(&version.zone.answer(&kubernetes)).len(), 1);
    let db = Question::new(name("db.labelled.svc.cluster.local."), RecordType::A);
    assert_eq!(version.zone.answer(&db).rcode(), Rcode::NXDOMAIN);
}

/// An address that is the endpoint of two Services points to the name of each (`CoreDNS` `serviceRecordForIP`), once.
#[test]
fn spec_s2_4_3_an_address_of_the_endpoints_of_two_services_points_to_both() {
    let mut service: core::Service = api("services", "db");
    service.metadata.name = Some("other".to_owned());
    let mut slice: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
    slice.metadata.name = Some("other-1".to_owned());
    let labels = slice.metadata.labels.as_mut().expect("labels");
    labels.insert("kubernetes.io/service-name".to_owned(), "other".to_owned());
    let mut mirror = listed(settings());
    // A headless Service has no record until a slice of it has a ready endpoint.
    let service = Service::try_from(&service).expect("a Service");
    assert!(!mirror.apply(Event::Service(Change::Applied(service))));
    let slice = EndpointSlice::try_from(&slice).expect("a slice");
    assert!(mirror.apply(Event::Slice(Change::Applied(slice))));
    let version = build(&mirror, BEFORE);
    let ptr = Question::new(
        Name::reverse(IpAddr::from([10, 244, 0, 7])),
        RecordType::PTR,
    );
    let zone = zone_of(&version, &ptr.name).expect("a reverse zone");
    let answer = answered(&zone.answer(&ptr));
    assert_eq!(answer.len(), 2, "{answer:?}");
    for target in ["db-0.db.labelled", "db-0.other.labelled"] {
        let target = format!("{target}.svc.cluster.local.");
        assert!(answer.iter().any(|r| r.ends_with(&target)), "{answer:?}");
    }
}

/// An address that the endpoints of more Services than `bounds.endpoints` share keeps that many PTR records, those
/// of the oldest Services, and the rest are counted: the build succeeds, as a set past `Limits::records_per_rrset`
/// would refuse the zone. The newest Service is the one left out though its name sorts first: a newcomer must not
/// remove the PTR of an older Service.
#[test]
fn d225_an_address_keeps_as_many_pointers_as_the_endpoints_bound() {
    let bound = 3;
    let mut settings = settings();
    settings.bounds.endpoints = bound;
    let (mut services, mut slices) = (Vec::new(), Vec::new());
    let oldest: Vec<String> = (0..bound).map(|n| format!("s{n}")).collect();
    let names = oldest.iter().cloned().chain(Some("a".to_owned()));
    for label in names {
        let mut service: core::Service = api("services", "db");
        service.metadata.name = Some(label.clone());
        services.push(Service::try_from(&service).expect("a Service"));
        let mut slice: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
        slice.metadata.name = Some(format!("{label}-1"));
        let labels = slice.metadata.labels.as_mut().expect("labels");
        labels.insert("kubernetes.io/service-name".to_owned(), label);
        slices.push(EndpointSlice::try_from(&slice).expect("a slice"));
    }
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(services));
    mirror.replace(List::Slices(slices));
    let version = build(&mirror, BEFORE);
    // One a Service too many at each of `db`'s two addresses.
    assert_eq!(version.left_out.pointers, 2);
    let ptr = Question::new(
        Name::reverse(IpAddr::from([10, 244, 0, 7])),
        RecordType::PTR,
    );
    let zone = zone_of(&version, &ptr.name).expect("a reverse zone");
    let answer = answered(&zone.answer(&ptr));
    assert_eq!(answer.len(), bound, "{answer:?}");
    for label in &oldest {
        let target = format!("db-0.{label}.labelled.svc.cluster.local.");
        assert!(answer.iter().any(|r| r.ends_with(&target)), "{answer:?}");
    }
}

/// The Service of `ns_service` is held whatever the namespace filter, its addresses the NS's, and published only where
/// the filter admits it.
#[test]
fn the_ns_service_is_held_whatever_the_namespace_filter() {
    let mut settings = settings();
    settings.namespaces = Namespaces::Listed(["plain".parse().expect("a label")].into());
    let mut mirror = listed(settings);
    let version = build(&mirror, BEFORE);
    assert!(version.ns_addressed);
    let ns = Question::new(name("ns.dns.cluster.local."), RecordType::A);
    assert_eq!(answered(&version.zone.answer(&ns)).len(), 1);
    let kube_dns = Question::new(
        name("kube-dns.kube-system.svc.cluster.local."),
        RecordType::A,
    );
    assert_eq!(version.zone.answer(&kube_dns).rcode(), Rcode::NXDOMAIN);

    let services: Vec<Service> = items("services");
    let held = |name: &str| {
        let service = services.iter().find(|s| s.name().as_str() == name);
        service.expect("a Service").clone()
    };
    // Another Service of a namespace left out changes nothing; the NS Service going changes the NS.
    assert!(!mirror.apply(Event::Service(Change::Deleted(held("db")))));
    assert!(!mirror.apply(Event::Service(Change::Applied(held("db")))));
    assert!(mirror.apply(Event::Service(Change::Deleted(held("kube-dns")))));
    assert!(!build(&mirror, BEFORE).ns_addressed);
    assert!(mirror.apply(Event::Service(Change::Applied(held("kube-dns")))));
    assert!(build(&mirror, BEFORE).ns_addressed);
}

/// Only the Service named `ns_service` is held past the namespace filter, by namespace and name both; its removal is
/// a change only when it was held.
#[test]
fn the_ns_service_is_told_by_its_namespace_and_its_name() {
    let renamed = |namespace: &str, name: &str| {
        let mut service: core::Service = api("services", "kube-dns");
        service.metadata.namespace = Some(namespace.to_owned());
        service.metadata.name = Some(name.to_owned());
        Service::try_from(&service).expect("a Service")
    };
    let mut settings = settings();
    settings.namespaces = Namespaces::Listed(["plain".parse().expect("a label")].into());
    let mut mirror = Mirror::new(settings);
    for (namespace, name) in [("kube-system", "other"), ("labelled", "kube-dns")] {
        let event = Event::Service(Change::Applied(renamed(namespace, name)));
        assert!(!mirror.apply(event), "{namespace}/{name}");
    }

    let mut mirror = listed(self::settings());
    let other = Event::Service(Change::Applied(renamed("kube-system", "other")));
    assert!(mirror.apply(other));
    let kube_dns = || Event::Service(Change::Deleted(renamed("kube-system", "kube-dns")));
    assert!(mirror.apply(kube_dns()));
    assert!(!mirror.apply(kube_dns()));
}

/// Two Services of one address: its PTR is the first by namespace and name, whichever came first.
#[test]
fn spec_s2_4_3_a_service_address_two_services_share_points_to_the_first_by_name() {
    let mut service: core::Service = api("services", "web");
    service.metadata.name = Some("aaa".to_owned());
    let mut mirror = listed(settings());
    let newer = Service::try_from(&service).expect("a Service");
    assert!(mirror.apply(Event::Service(Change::Applied(newer))));
    let version = build(&mirror, BEFORE);
    let address = IpAddr::from([10, 96, 70, 103]);
    let ptr = Question::new(Name::reverse(address), RecordType::PTR);
    let zone = zone_of(&version, &ptr.name).expect("a reverse zone");
    let answer = answered(&zone.answer(&ptr));
    assert_eq!(answer.len(), 1, "{answer:?}");
    assert!(
        answer[0].ends_with("aaa.plain.svc.cluster.local."),
        "{answer:?}"
    );
}

/// A key goes while a bound left keys out: the room it frees may fit one, which only a relist brings back, so the
/// mirror says so until the list of the resource is replaced.
#[test]
fn d225_a_key_gone_where_a_bound_left_keys_out_wants_a_relist() {
    let mut settings = settings();
    settings.bounds = Bounds {
        services: 3,
        slices: 4,
        namespaces: 2,
        ..Bounds::default()
    };
    let mut mirror = Mirror::new(settings);
    assert!(!mirror.synced());
    mirror.replace(List::Services(items("services")));
    mirror.replace(List::Slices(items("endpointslices")));
    assert!(!mirror.synced());
    let two = Resources {
        services: true,
        slices: true,
        namespaces: false,
    };
    assert_eq!(mirror.listed(), two);
    mirror.replace(List::Namespaces(items("namespaces")));
    assert!(mirror.synced());
    let none = Resources::default();
    assert_eq!(mirror.relists(), none);

    let services: Vec<Service> = items("services");
    let slices: Vec<EndpointSlice> = items("endpointslices");
    let namespaces: Vec<Namespace> = items("namespaces");
    // A key left out going frees no room.
    let last = services.last().expect("Services").clone();
    mirror.apply(Event::Service(Change::Deleted(last)));
    assert_eq!(mirror.relists(), none);
    // One held does, sticky, until the resource's list is replaced.
    mirror.apply(Event::Service(Change::Deleted(services[0].clone())));
    let services_only = Resources {
        services: true,
        ..Resources::default()
    };
    assert_eq!(mirror.relists(), services_only);
    mirror.apply(Event::Service(Change::Applied(services[0].clone())));
    assert_eq!(mirror.relists(), services_only);
    // A second one held keeps it so.
    mirror.apply(Event::Service(Change::Deleted(services[1].clone())));
    assert_eq!(mirror.relists(), services_only);
    mirror.replace(List::Services(services.clone()));
    assert_eq!(mirror.relists(), none);

    mirror.apply(Event::Slice(Change::Deleted(slices[0].clone())));
    let slices_only = Resources {
        slices: true,
        ..Resources::default()
    };
    assert_eq!(mirror.relists(), slices_only);
    mirror.replace(List::Slices(slices));
    assert_eq!(mirror.relists(), none);

    mirror.apply(Event::Namespace(Change::Deleted(namespaces[0].clone())));
    let namespaces_only = Resources {
        namespaces: true,
        ..Resources::default()
    };
    assert_eq!(mirror.relists(), namespaces_only);
    assert!(!namespaces_only.all());
    mirror.replace(List::Namespaces(namespaces));
    assert_eq!(mirror.relists(), none);

    // No bound hit, no room to want.
    let mut mirror = listed(self::settings());
    mirror.apply(Event::Service(Change::Deleted(services[0].clone())));
    assert_eq!(mirror.relists(), none);
}

/// Builds wait a second, or as long as the last took, after each other: they never queue.
#[test]
fn d225_builds_are_a_second_or_their_own_duration_apart() {
    let debounce = Debounce::default();
    assert_eq!(
        debounce.pause(Duration::from_millis(30)),
        Duration::from_secs(1)
    );
    assert_eq!(
        debounce.pause(Duration::from_secs(1)),
        Duration::from_secs(1)
    );
    assert_eq!(
        debounce.pause(Duration::from_secs(3)),
        Duration::from_secs(3)
    );
}

/// A pause between builds under a second is refused: the serial would not follow the clock.
#[test]
fn d225_a_pause_under_a_second_is_refused() {
    let mut settings = settings();
    settings.debounce.min_interval = Duration::from_millis(999);
    assert_eq!(
        settings.validate(),
        Err(SettingsError::MinInterval(Duration::from_millis(999)))
    );
    settings.debounce.min_interval = Duration::from_secs(1);
    assert_eq!(settings.validate(), Ok(()));
}

/// A cluster domain whose `dns-version.<zone>` (the longest apex name) would pass 255 bytes is refused, as every
/// build would fail for it; one whose apex names fit is not.
#[test]
fn a_cluster_domain_too_long_for_its_apex_names_is_refused() {
    let zone = |last: usize| {
        let labels = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(last),
        ];
        name(&format!("{}.", labels.join(".")))
    };
    let fits = Settings::new(zone(49));
    assert_eq!(fits.validate(), Ok(()));
    assert!(Mirror::new(fits).build(Serial::new(1)).is_ok());
    let too_long = zone(50);
    assert_eq!(
        Settings::new(too_long.clone()).validate(),
        Err(SettingsError::ZoneTooLong(too_long))
    );
}

/// Reverse zones are refused that are under neither tree, listed twice, or the cluster domain's.
#[test]
fn the_reverse_zones_are_validated() {
    let mut settings = settings();
    assert_eq!(settings.validate(), Ok(()));
    settings.reverse = vec![name("10.in-addr.arpa."), name("1.10.IN-ADDR.arpa.")];
    assert_eq!(settings.validate(), Ok(()));
    let refused = [
        (
            vec![name("example.")],
            SettingsError::ReverseOutsideArpa(name("example.")),
        ),
        (
            vec![name("arpa.")],
            SettingsError::ReverseOutsideArpa(name("arpa.")),
        ),
        (
            vec![name("in-addr.arpa."), name("IN-ADDR.arpa.")],
            SettingsError::ReverseTwice(name("IN-ADDR.arpa.")),
        ),
    ];
    for (reverse, error) in refused {
        let mut settings = Settings::new(name("cluster.local."));
        settings.reverse = reverse;
        assert_eq!(settings.validate(), Err(error));
    }
    // A reverse zone that holds or lies within the cluster domain.
    for (zone, reverse) in [
        ("1.in-addr.arpa.", "in-addr.arpa."),
        ("1.in-addr.arpa.", "2.1.in-addr.arpa."),
    ] {
        let mut settings = Settings::new(name(zone));
        settings.reverse = vec![name(reverse)];
        let error = SettingsError::ReverseOverlapsZone(name(reverse));
        assert_eq!(settings.validate(), Err(error));
    }
}

/// What `NOT_COMPARED` leaves out is still captured: an exclusion that matches no capture is stale.
#[test]
fn every_capture_not_compared_exists() {
    let stems: Vec<String> = (coredns(crate::util::MINOR).into_iter())
        .map(|(stem, _)| stem)
        .collect();
    for (prefix, why) in NOT_COMPARED {
        assert!(
            stems.iter().any(|stem| stem.starts_with(prefix)),
            "{prefix}: {why}"
        );
    }
}
