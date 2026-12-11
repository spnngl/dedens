//! A version spliced from the last (D231) is the version a full build gives, hosts and order of RDATA included, which
//! the `Debug` of the versions compares, and its changes are each zone's difference (RFC 1995 §4): the watches'
//! captured events in order, and sequences of the captured objects, changed in one place, applied and deleted.

use dedens_kubernetes::{
    Bounds, Change, EndpointSlice, Event, List, Mirror, Namespace, Namespaces, Next, Selector,
    Service, Settings,
};
use dedens_proto::Serial;
use dedens_zone::Limits;
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use proptest::collection::vec;
use proptest::prelude::*;

use crate::build::{BEFORE, apex, api, events, items, selected_namespaces, settings};
use crate::util::Mapped;

/// A mirror of `settings` holding the three lists, its Namespaces those `namespaces` gives.
fn listed(settings: Settings, namespaces: Vec<Namespace>) -> Mirror {
    let mut mirror = Mirror::new(settings);
    mirror.replace(List::Services(items("services")));
    mirror.replace(List::Slices(items("endpointslices")));
    mirror.replace(List::Namespaces(namespaces));
    mirror
}

/// The next version of `mirror`, of `serial`, checked against a full build and against the last version `last`:
/// whether it was spliced.
#[track_caller]
fn checked(mirror: &mut Mirror, last: &mut Option<Next>, serial: Serial) -> bool {
    let next = mirror.build_next(serial).expect("a version");
    let full = mirror.build(serial).expect("a version");
    assert_eq!(format!("{:?}", next.version), format!("{full:?}"));
    let spliced = next.changes.is_some();
    if let (Some(old), Some(changes)) = (last.as_ref(), next.changes.as_ref()) {
        assert!(changes.between(&old.version, &next.version, &limits()));
    }
    *last = Some(next);
    spliced
}

/// The limits the changes are applied under: a headless name holds as many addresses as `bounds.endpoints`, past a
/// zone file's limit of a set.
fn limits() -> Limits {
    Limits {
        records_per_rrset: usize::MAX,
        ..Limits::default()
    }
}

/// The changes of a version are those between it and the last, as the versions say, and no other pair's: the zones of
/// the pair taken the other way, or of the pair after, are not what they hold.
#[test]
fn d231_changes_are_between_their_versions_only() {
    let mut mirror = listed(settings(), items("namespaces"));
    let mut last = None;
    checked(&mut mirror, &mut last, Serial::new(1));
    let mut pairs = Vec::new();
    for (n, event) in (2..).zip(events()) {
        let before = last.clone().expect("a version");
        mirror.apply(event);
        if checked(&mut mirror, &mut last, Serial::new(n)) {
            pairs.push((before, last.clone().expect("a version")));
        }
        if pairs.len() == 2 {
            break;
        }
    }
    let [(first, second), (_, third)] = &pairs[..] else {
        panic!("{} versions spliced", pairs.len());
    };
    let changes = second.changes.as_ref().expect("spliced");
    assert!(changes.between(&first.version, &second.version, &limits()));
    assert!(!changes.between(&second.version, &first.version, &limits()));
    let tight = Limits {
        records: 1,
        ..limits()
    };
    assert!(!changes.between(&first.version, &second.version, &tight));
    assert!(!changes.between(&first.version, &third.version, &limits()));
    assert!(!changes.between(&third.version, &second.version, &limits()));
}

/// Every event of the watch captures, each applied and the next version built, is spliced from the last into the
/// version a full build gives; the first version is built in full. So again under a cluster domain long enough that
/// the names of the SRV records are too long, counted out and in.
#[test]
fn d231_each_watch_event_splices_the_version_a_full_build_gives() {
    let mut long_zone = settings();
    // `_https._tcp.kubernetes.default.svc.` adds 35 bytes (`tests/build.rs`).
    long_zone.zone = apex(225);
    for (settings, long) in [(settings(), false), (long_zone, true)] {
        let mut mirror = listed(settings, items("namespaces"));
        let mut last = None;
        assert!(!checked(&mut mirror, &mut last, BEFORE));
        let mut spliced = 0;
        for (n, event) in (1..).zip(events()) {
            mirror.apply(event);
            let serial = Serial::new(BEFORE.get() + n);
            spliced += usize::from(checked(&mut mirror, &mut last, serial));
        }
        assert!(spliced > 5, "{spliced} versions spliced");
        let names = last.map(|next| next.version.left_out.names);
        assert_eq!(names.is_some_and(|names| names > 0), long, "{names:?}");
    }
}

/// A list replaced builds the next version in full, as a key left out by a bound may come back with it; so does a
/// version that `bounds.records` leaves a Service out of, and the one after it.
#[test]
fn d231_a_relist_or_a_service_left_out_builds_in_full() {
    let mut mirror = listed(settings(), items("namespaces"));
    let mut last = None;
    assert!(!checked(&mut mirror, &mut last, Serial::new(1)));
    mirror.replace(List::Services(items("services")));
    assert!(!checked(&mut mirror, &mut last, Serial::new(2)));
    let event = events().into_iter().next().expect("an event");
    mirror.apply(event);
    assert!(checked(&mut mirror, &mut last, Serial::new(3)));

    let mut bounded = settings();
    bounded.bounds.records = 40;
    let mut mirror = listed(bounded, items("namespaces"));
    let mut last = None;
    assert!(!checked(&mut mirror, &mut last, Serial::new(1)));
    let left_out = last.as_ref().map(|next| next.version.left_out.services);
    assert!(left_out > Some(0), "{left_out:?}");
    for (n, event) in (2..).zip(events().into_iter().take(3)) {
        mirror.apply(event);
        assert!(!checked(&mut mirror, &mut last, Serial::new(n)));
    }
}

/// At the least `bounds.records` that leaves no Service out, a slice's address changed and changed back is spliced
/// each time: a splice counts out what a Service made before it counts what it makes.
#[test]
fn d231_a_version_at_the_records_bound_is_spliced() {
    let bounded = |records: usize| {
        let mut settings = settings();
        settings.bounds.records = records;
        settings
    };
    let fits = |records: usize| {
        let version = listed(bounded(records), items("namespaces")).build(BEFORE);
        version.expect("a version").left_out.services == 0
    };
    let bound = (1..10_000).find(|&records| fits(records)).expect("a bound");
    let mut mirror = listed(bounded(bound), items("namespaces"));
    let mut last = None;
    assert!(!checked(&mut mirror, &mut last, Serial::new(1)));
    let api: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
    let moved = edited::<EndpointSlice>(&api, |json| {
        json["endpoints"][0]["addresses"][0] = "10.244.250.250".into();
    });
    let back = EndpointSlice::try_from(&api).expect("mapped");
    for (n, slice) in (2..).zip([moved, back].into_iter().cycle().take(4)) {
        mirror.apply(Event::Slice(Change::Applied(slice)));
        assert!(
            checked(&mut mirror, &mut last, Serial::new(n)),
            "version {n}"
        );
    }
}

/// Under `bounds.endpoints` 1, an address the endpoints of two headless Services share gives one PTR target and
/// counts the other out; the splice counts it out and, once the address is no longer shared, in again, as a full
/// build does.
#[test]
fn d231_a_pointer_left_out_is_counted_out_and_in() {
    let mut bounded = settings();
    bounded.bounds.endpoints = 1;
    let mut mirror = listed(bounded, items("namespaces"));
    let mut last = None;
    assert!(!checked(&mut mirror, &mut last, Serial::new(1)));
    let api: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
    // `manual-a`'s address, of the headless `manual`.
    let shared = edited::<EndpointSlice>(&api, |json| {
        json["endpoints"][0]["addresses"][0] = "192.0.2.10".into();
    });
    let back = EndpointSlice::try_from(&api).expect("mapped");
    let mut pointers = Vec::new();
    for (n, slice) in (2..).zip([shared, back]) {
        mirror.apply(Event::Slice(Change::Applied(slice)));
        assert!(
            checked(&mut mirror, &mut last, Serial::new(n)),
            "version {n}"
        );
        pointers.extend(last.as_ref().map(|next| next.version.left_out.pointers));
    }
    assert_eq!(pointers, [1, 0]);
}

/// The object `T` mapped from `api` edited as JSON by `edit`.
#[track_caller]
fn edited<T: Mapped>(api: &T::Api, edit: impl FnOnce(&mut serde_json::Value)) -> T
where
    T::Api: serde::Serialize,
{
    let mut json = serde_json::to_value(api).expect("JSON");
    edit(&mut json);
    let api: T::Api = serde_json::from_value(json).expect("an object");
    T::try_from(&api).expect("mapped")
}

/// The objects the sequences take from: the lists, every object of the watches, and the lists' changed in one place:
/// a Service of the addresses of another named first, slices moved to another Service, a copy of a slice of another
/// Service sharing its addresses.
struct Pool {
    services: Vec<Service>,
    slices: Vec<EndpointSlice>,
    namespaces: Vec<Namespace>,
}

impl Pool {
    fn new() -> Self {
        let (mut services, mut slices, mut namespaces) = (
            items("services"),
            items("endpointslices"),
            items("namespaces"),
        );
        for event in events() {
            match event {
                Event::Service(Change::Applied(object) | Change::Deleted(object)) => {
                    services.push(object);
                }
                Event::Slice(Change::Applied(object) | Change::Deleted(object)) => {
                    slices.push(object);
                }
                Event::Namespace(Change::Applied(object) | Change::Deleted(object)) => {
                    namespaces.push(object);
                }
                Event::Service(Change::Refused(_))
                | Event::Slice(Change::Refused(_))
                | Event::Namespace(Change::Refused(_)) => {}
            }
        }
        let named_ports: core::Service = api("services", "named-ports");
        services.push(edited(&named_ports, |json| {
            json["metadata"]["name"] = "aa-twin".into();
        }));
        let label = |slice: &str, service: &str| {
            let api: discovery::EndpointSlice = api("endpointslices", slice);
            let service = service.to_owned();
            edited::<EndpointSlice>(&api, move |json| {
                json["metadata"]["labels"]["kubernetes.io/service-name"] = service.into();
            })
        };
        slices.push(label("db-gkh2p", "manual"));
        slices.push(label("manual-ipv4", "db"));
        let db: discovery::EndpointSlice = api("endpointslices", "db-gkh2p");
        slices.push(edited(&db, |json| {
            json["metadata"]["name"] = "db-copy".into();
            json["metadata"]["labels"]["kubernetes.io/service-name"] = "not-ready".into();
        }));
        Self {
            services,
            slices,
            namespaces,
        }
    }

    /// The event of `op`: the kind of object, its position, whether it goes.
    fn event(&self, (kind, at, gone): (u8, usize, bool)) -> Event {
        fn change<T: Clone>(objects: &[T], at: usize, gone: bool) -> Change<T> {
            let object = objects[at % objects.len()].clone();
            if gone {
                Change::Deleted(object)
            } else {
                Change::Applied(object)
            }
        }
        match kind {
            0 => Event::Service(change(&self.services, at, gone)),
            1 => Event::Slice(change(&self.slices, at, gone)),
            _ => Event::Namespace(change(&self.namespaces, at, gone)),
        }
    }
}

/// Settings of the captured cluster, its namespace filter, NS Service, reverse zones and bounds varied, and its
/// cluster domain long enough that the names of an SRV record of `kubernetes` are too long, or not.
fn varied() -> impl Strategy<Value = Settings> {
    let bound = |small: std::ops::RangeInclusive<usize>, default: usize| {
        prop_oneof![small.prop_map(|n| n), Just(default)]
    };
    let defaults = Bounds::default();
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        bound(1..=3, defaults.endpoints),
        bound(10..=80, defaults.records),
        bound(2..=12, defaults.records_per_service),
    )
        .prop_map(
            |(labelled, ns_service, reverse, long, endpoints, records, per_service)| {
                let mut settings = settings();
                if long {
                    // `_https._tcp.kubernetes.default.svc.` adds 35 bytes (`tests/build.rs`).
                    settings.zone = apex(225);
                }
                if labelled {
                    let selector = Selector::new([("team", "platform")]).expect("a selector");
                    settings.namespaces = Namespaces::Labelled(selector);
                }
                if !ns_service {
                    settings.ns_service = None;
                }
                if !reverse {
                    settings.reverse.clear();
                }
                settings.bounds.endpoints = endpoints;
                settings.bounds.records = records;
                settings.bounds.records_per_service = per_service;
                settings
            },
        )
}

proptest! {
    /// Any sequence of the pool's objects applied and deleted, under any filter and bounds, each change followed by
    /// a version: each version spliced is the one a full build gives.
    #[test]
    fn d231_any_sequence_of_changes_splices_the_version_a_full_build_gives(
        settings in varied(),
        ops in vec((0..3_u8, any::<usize>(), any::<bool>()), 1..24),
    ) {
        let pool = Pool::new();
        let namespaces = match settings.namespaces {
            Namespaces::Labelled(_) => selected_namespaces("team", "platform"),
            Namespaces::All | Namespaces::Listed(_) => items("namespaces"),
        };
        // Under the default bound of records no Service is left out, and a version is spliced from the last.
        let fits = settings.bounds.records == Bounds::default().records;
        let mut mirror = listed(settings, namespaces);
        let mut last = None;
        checked(&mut mirror, &mut last, Serial::new(1));
        let mut spliced = 0;
        for (n, op) in (2..).zip(&ops) {
            mirror.apply(pool.event(*op));
            spliced += usize::from(checked(&mut mirror, &mut last, Serial::new(n)));
        }
        prop_assert!(!fits || spliced == ops.len(), "{spliced} of {} versions spliced", ops.len());
    }
}
