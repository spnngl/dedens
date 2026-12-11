//! Targets of dedens-kubernetes: an object of the API server as k8s-openapi reads it, mapped (D223); a version
//! spliced from the last after each watch event, against a full build (D231).

use dedens_kubernetes::{
    Change, EndpointSlice, Endpoints, Event, Invalid, Items, List as Listed, Mirror, Namespace,
    Namespaces, Next, Refusal, Selector, Service, ServiceKey, Settings,
};
use dedens_proto::{Name, Serial};
use dedens_zone::Limits;
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::WatchEvent;
use k8s_openapi::{List, ListableResource};
use serde::de::DeserializeOwned;

/// What a refusal shows of the namespace and of the name, each: `MAX_SHOWN` of the crate, then the cut's mark.
const SHOWN: usize = 253 + '…'.len_utf8();

/// Arbitrary bytes read by k8s-openapi, as kube-rs reads them, as a Service, an `EndpointSlice` and a Namespace, and
/// as a list of each (the captures are lists), each object then mapped. A Service keeps every port as written or is
/// refused; a slice keeps or counts each of its endpoints and ports, and counts only what is dropped per element; a
/// refusal is shown on one line without a control character, within a bound.
///
/// # Panics
///
/// On a panic of `dedens-kubernetes`, on an endpoint or a port neither kept nor counted, on a port number changed, on
/// a refusal's reason counted for a slice kept, or on a refusal shown on more than one line or past its bound.
pub fn kubernetes_object(data: &[u8]) {
    each::<core::Service>(data, |service| {
        if let Ok(mapped) = Service::try_from(service).map_err(|refusal| shown(&refusal)) {
            let ports = service
                .spec
                .as_ref()
                .and_then(|s| s.ports.as_deref())
                .unwrap_or_default();
            let wire: Vec<Option<u16>> = ports.iter().map(|p| u16::try_from(p.port).ok()).collect();
            let kept: Vec<Option<u16>> = mapped
                .ports()
                .iter()
                .map(|p| Some(p.number().get()))
                .collect();
            assert_eq!(kept, wire, "every port, as written");
        }
    });
    each::<discovery::EndpointSlice>(data, |slice| {
        if let Ok(mapped) = EndpointSlice::try_from(slice).map_err(|refusal| shown(&refusal)) {
            let endpoints = match mapped.endpoints() {
                Endpoints::Ipv4(endpoints) => endpoints.len(),
                Endpoints::Ipv6(endpoints) => endpoints.len(),
                Endpoints::Fqdn(endpoints) => endpoints.len(),
            };
            let ports = slice.ports.as_ref().map_or(0, Vec::len);
            assert_eq!(
                endpoints + mapped.ports().len() + mapped.dropped().len(),
                slice.endpoints.items().len() + ports,
                "each endpoint and port kept or counted"
            );
            assert!(
                mapped.dropped().iter().all(|why| matches!(
                    why,
                    Invalid::Address
                        | Invalid::Hostname
                        | Invalid::Port
                        | Invalid::PortName
                        | Invalid::Protocol
                )),
                "{:?}: a refusal's reason counted for a slice kept",
                mapped.dropped()
            );
        }
    });
    each::<core::Namespace>(data, |namespace| {
        drop(Namespace::try_from(namespace).map_err(|refusal| shown(&refusal)));
    });
}

/// `data` as one object `T` and as a list of them, `map` called on each object read.
fn each<T: ListableResource + DeserializeOwned>(data: &[u8], map: impl Fn(&T)) {
    if let Ok(object) = serde_json::from_slice::<T>(data) {
        map(&object);
    }
    if let Ok(list) = serde_json::from_slice::<List<T>>(data) {
        list.items.iter().for_each(map);
    }
}

/// A refusal shown, which stays on one line, holds no control character, and is no longer than its namespace, its name
/// and its reason cut at the crate's bound make: `<namespace>/<name>: <reason>`.
fn shown(refusal: &Refusal) {
    let text = refusal.to_string();
    assert!(!text.chars().any(char::is_control), "{refusal:?}");
    let bound = 2 * SHOWN + "/: ".len() + refusal.reason().to_string().len();
    assert!(text.len() <= bound, "{} bytes: {refusal:?}", text.len());
}

/// The captured cluster's lists (D220), what `kubernetes_splice` starts from.
const SERVICES: &[u8] = include_bytes!("../../testdata/kubernetes/1.37/api/services.json");
/// See [`SERVICES`].
const SLICES: &[u8] = include_bytes!("../../testdata/kubernetes/1.37/api/endpointslices.json");
/// See [`SERVICES`].
const NAMESPACES: &[u8] = include_bytes!("../../testdata/kubernetes/1.37/api/namespaces.json");

/// The events a run applies at most, each followed by a version: the cost of a run stays bounded.
const EVENTS: usize = 64;

/// The captured cluster's lists in a mirror, then arbitrary bytes read as the watches' lines, as kube-rs reads them:
/// each line an event of a Service, an `EndpointSlice` or a Namespace, applied, and the next version built. The last
/// byte sets the namespace filter, the NS Service and small bounds, so the full builds are reached too.
///
/// # Panics
///
/// When a version [`Mirror::build_next`] gives is not the one [`Mirror::build`] gives, hosts and order of RDATA
/// included, when only one of them fails, or when the changes it gives are not those between the last version and it.
/// The changes are held apart from the version here, as a debug build of the crate holds them only if this one is
/// built with its assertions.
pub fn kubernetes_splice(data: &[u8]) {
    let events: Vec<Event> = (data.split(|&b| b == b'\n'))
        .filter_map(event)
        .take(EVENTS)
        .collect();
    if events.is_empty() {
        return;
    }
    let mut mirror = Mirror::new(settings(data.last().copied().unwrap_or_default()));
    mirror.replace(Listed::Services(listed(SERVICES)));
    mirror.replace(Listed::Slices(listed(SLICES)));
    mirror.replace(Listed::Namespaces(listed(NAMESPACES)));
    // A headless name holds as many addresses as `bounds.endpoints`, past a zone file's limit of a set.
    let limits = Limits {
        records_per_rrset: usize::MAX,
        ..Limits::default()
    };
    let mut last: Option<Next> = None;
    for (n, event) in (1..).zip(std::iter::once(None).chain(events.into_iter().map(Some))) {
        if let Some(event) = event {
            mirror.apply(event);
        }
        let serial = Serial::new(n);
        let next = mirror.build_next(serial);
        let full = mirror.build(serial);
        match (next, full) {
            (Ok(next), Ok(full)) => {
                assert!(
                    format!("{:?}", next.version) == format!("{full:?}"),
                    "the version spliced is not the one built in full"
                );
                if let (Some(old), Some(changes)) = (&last, &next.changes) {
                    assert!(
                        changes.between(&old.version, &next.version, &limits),
                        "the changes are not those between the versions"
                    );
                }
                last = Some(next);
            }
            (Err(_), Err(_)) => last = None,
            (next, full) => panic!("{:?} against {:?}", next.err(), full.err()),
        }
    }
}

/// The settings of the captured cluster (`cluster.local`, both reverse trees, kube-dns the NS Service), `bits`
/// choosing the namespace filter by the label `team=platform`, no NS Service, and small bounds of endpoints, of
/// records and of a Service's records.
fn settings(bits: u8) -> Settings {
    let name = |text: &str| text.parse::<Name<'static>>().expect("a name");
    let mut settings = Settings::new(name("cluster.local."));
    settings.reverse = vec![name("in-addr.arpa."), name("ip6.arpa.")];
    if bits & 1 != 0 {
        let selector = Selector::new([("team", "platform")]).expect("a selector");
        settings.namespaces = Namespaces::Labelled(selector);
    }
    if bits & 2 == 0 {
        settings.ns_service = Some(ServiceKey {
            namespace: "kube-system".parse().expect("a label"),
            name: "kube-dns".parse().expect("a label"),
        });
    }
    if bits & 4 != 0 {
        settings.bounds.endpoints = 2;
    }
    if bits & 8 != 0 {
        settings.bounds.records = 60;
    }
    if bits & 16 != 0 {
        settings.bounds.records_per_service = 6;
    }
    settings
}

/// The objects of the list `body` that map.
fn listed<T, O>(body: &[u8]) -> Vec<O>
where
    T: ListableResource + DeserializeOwned,
    O: for<'a> TryFrom<&'a T>,
{
    let list: List<T> = serde_json::from_slice(body).expect("a captured list");
    list.items
        .iter()
        .filter_map(|item| O::try_from(item).ok())
        .collect()
}

/// The event of a watch's line, whichever resource's it is.
fn event(line: &[u8]) -> Option<Event> {
    changed::<core::Service, Service>(line)
        .map(Event::Service)
        .or_else(|| changed::<discovery::EndpointSlice, EndpointSlice>(line).map(Event::Slice))
        .or_else(|| changed::<core::Namespace, Namespace>(line).map(Event::Namespace))
}

/// The change of a line read as a watch event of `T`, mapped: a refused object is [`Change::Refused`].
fn changed<T, O>(line: &[u8]) -> Option<Change<O>>
where
    T: DeserializeOwned,
    O: for<'a> TryFrom<&'a T, Error = Refusal>,
{
    let mapped = |object: &T, change: fn(O) -> Change<O>| match O::try_from(object) {
        Ok(object) => change(object),
        Err(refusal) => Change::Refused(refusal),
    };
    match serde_json::from_slice::<WatchEvent<T>>(line).ok()? {
        WatchEvent::Added(object) | WatchEvent::Modified(object) => {
            Some(mapped(&object, Change::Applied))
        }
        WatchEvent::Deleted(object) => Some(mapped(&object, Change::Deleted)),
        WatchEvent::Bookmark { .. } | WatchEvent::ErrorStatus(_) | WatchEvent::ErrorOther(_) => {
            None
        }
    }
}
