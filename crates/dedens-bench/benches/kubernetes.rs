//! The cluster domain of `dedens-kubernetes` (D225): mirrors of 10 000 and 50 000 Services made of step 01's captured
//! objects renamed, each a `ClusterIP` Service with two named ports (`labelled/named-ports`), one in ten headless
//! (`labelled/db`), each with a slice of 3 ready endpoints, 100 Services a namespace, the PTR records in
//! `10.in-addr.arpa.`. `mirror`: the objects cloned into a mirror, its `alloc` less its `dealloc` the memory of a
//! mirror; `build`: a version from the mirror, its `alloc` less its `dealloc` the memory of a version;
//! `apply`: `Zone::apply` of the changes one `EndpointSlice` change makes (an endpoint of a headless Service
//! replaced), given the changes; `diff`: `Zone::diff` of the two versions (step 08, for a zone with a `transfer`
//! list); `splice`: `Zone::splice` of the same changes (D231); `first`: the first `Mirror::build_next`, a full build
//! and the index of what each Service made, its `alloc` less its `dealloc`, less `build`'s, the memory of the index;
//! `build_next`: the version after that one slice change, spliced from the last (D231).

use std::collections::BTreeMap;
use std::hint::black_box;

use dedens_kubernetes::{
    Bounds, Change, EndpointSlice, Event, List, Mirror, Namespace, Service, Settings, Version,
};
use dedens_proto::Serial;
use dedens_testkit::kubernetes::Request;
use dedens_zone::{Changeset, Limits, Zone};
use divan::Bencher;
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::serde::de::DeserializeOwned;
use k8s_openapi::{ListableResource, Metadata};

#[global_allocator]
static ALLOC: divan::AllocProfiler = divan::AllocProfiler::system();

fn main() {
    divan::main();
}

/// The Services of the benches.
const SERVICES: [usize; 2] = [10_000, 50_000];

/// The minor whose captures are renamed: the oldest, whose types the bench is built with.
const MINOR: &str = "1.35";

/// The item `name` of the list capture `capture`.
fn captured<T>(capture: &str, name: &str) -> T
where
    T: ListableResource + Metadata<Ty = ObjectMeta> + DeserializeOwned,
{
    let body = Request::read(MINOR, capture).body;
    let list: k8s_openapi::List<T> = k8s_openapi::serde_json::from_slice(&body).expect("a list");
    let mut items = list.items.into_iter();
    items
        .find(|item| item.metadata().name.as_deref() == Some(name))
        .expect("the item")
}

/// The IPv4 slice of the Service `service`: a slice's name is generated, the captures' differ by minor.
fn ipv4_slice(service: &str) -> discovery::EndpointSlice {
    let body = Request::read(MINOR, "endpointslices").body;
    let list: k8s_openapi::List<discovery::EndpointSlice> =
        k8s_openapi::serde_json::from_slice(&body).expect("a list");
    let mut items = list.items.into_iter();
    items
        .find(|slice| {
            let labels = slice.metadata.labels.as_ref();
            labels
                .and_then(|l| l.get("kubernetes.io/service-name"))
                .map(String::as_str)
                == Some(service)
                && slice.address_type == "IPv4"
        })
        .expect("the slice")
}

/// The `n`th address of the `/16` whose second byte is `second`, counting into the next ones.
fn address(second: usize, n: usize) -> String {
    let [d, c, b, ..] = n.to_le_bytes();
    let b = usize::from(b) + second;
    format!("10.{b}.{c}.{d}")
}

/// The settings of the benches: `cluster.local.`, the reverse zone `10.in-addr.arpa.`.
fn settings() -> Settings {
    let mut settings = Settings::new("cluster.local.".parse().expect("a name"));
    settings.reverse = vec!["10.in-addr.arpa.".parse().expect("a name")];
    settings
}

/// The objects of `count` Services, their slices and namespaces.
struct Objects {
    services: Vec<Service>,
    slices: Vec<EndpointSlice>,
    namespaces: Vec<Namespace>,
}

impl Objects {
    fn new(count: usize) -> Self {
        let cluster: core::Service = captured("services", "named-ports");
        let headless: core::Service = captured("services", "db");
        let cluster_slice: discovery::EndpointSlice = ipv4_slice("named-ports");
        let headless_slice: discovery::EndpointSlice = ipv4_slice("db");
        let namespace: core::Namespace = captured("namespaces", "plain");
        let mut objects = Self {
            services: Vec::with_capacity(count),
            slices: Vec::with_capacity(count),
            namespaces: Vec::new(),
        };
        for n in 0..count {
            let (namespace_name, name) = (format!("ns{}", n / 100), format!("s{n}"));
            let is_headless = n % 10 == 0;
            let mut service = if is_headless {
                headless.clone()
            } else {
                cluster.clone()
            };
            service.metadata.namespace = Some(namespace_name.clone());
            service.metadata.name = Some(name.clone());
            if !is_headless {
                let spec = service.spec.as_mut().expect("a spec");
                let ip = address(96, n);
                spec.cluster_ip = Some(ip.clone());
                spec.cluster_ips = Some(vec![ip]);
            }
            objects
                .services
                .push(Service::try_from(&service).expect("a Service"));
            let template = if is_headless {
                &headless_slice
            } else {
                &cluster_slice
            };
            objects
                .slices
                .push(slice(template, &namespace_name, &name, n));
            if n % 100 == 0 {
                let mut namespace = namespace.clone();
                namespace.metadata.name = Some(namespace_name);
                objects
                    .namespaces
                    .push(Namespace::try_from(&namespace).expect("a Namespace"));
            }
        }
        objects
    }

    /// A mirror of the objects.
    fn mirror(&self) -> Mirror {
        let mut mirror = Mirror::new(settings());
        mirror.replace(List::Services(self.services.clone()));
        mirror.replace(List::Slices(self.slices.clone()));
        mirror.replace(List::Namespaces(self.namespaces.clone()));
        mirror
    }
}

/// The slice of the Service `name`, the `n`th, `template` renamed with 3 ready endpoints, the `k`th with the
/// hostname `p<k>`; `shift` moves its addresses.
fn slice_shifted(
    template: &discovery::EndpointSlice,
    namespace: &str,
    name: &str,
    n: usize,
    shift: usize,
) -> EndpointSlice {
    let mut slice = template.clone();
    slice.metadata.namespace = Some(namespace.to_owned());
    slice.metadata.name = Some(format!("{name}-x"));
    let labels = slice.metadata.labels.get_or_insert_with(BTreeMap::new);
    labels.insert("kubernetes.io/service-name".to_owned(), name.to_owned());
    let first = slice.endpoints.first().expect("an endpoint").clone();
    slice.endpoints = (0..3)
        .map(|k| {
            let mut endpoint = first.clone();
            endpoint.addresses = vec![address(128, 3 * n + k + shift)];
            endpoint.hostname = Some(format!("p{k}"));
            if let Some(target) = endpoint.target_ref.as_mut() {
                target.name = Some(format!("{name}-p{k}"));
            }
            endpoint
        })
        .collect();
    EndpointSlice::try_from(&slice).expect("a slice")
}

fn slice(
    template: &discovery::EndpointSlice,
    namespace: &str,
    name: &str,
    n: usize,
) -> EndpointSlice {
    slice_shifted(template, namespace, name, n, 0)
}

/// Two versions of `count` Services: before and after an endpoint of the first headless Service moved.
fn versions(count: usize) -> (Version, Version) {
    let objects = Objects::new(count);
    let mut mirror = objects.mirror();
    let before = mirror.build(Serial::new(1)).expect("a version");
    let template: discovery::EndpointSlice = ipv4_slice("db");
    // Past every address of the mirror's.
    let moved = slice_shifted(&template, "ns0", "s0", 0, 3 * count);
    assert!(mirror.apply(Event::Slice(Change::Applied(moved))));
    let after = mirror.build(Serial::new(2)).expect("a version");
    (before, after)
}

/// The zones of a version: the cluster domain's, then the reverse zones'.
fn zones(version: &Version) -> impl Iterator<Item = &Zone> {
    (std::iter::once(&version.zone).chain(&version.reverse)).map(AsRef::as_ref)
}

/// The limits of the versions built (`records_per_rrset` raised to `bounds.endpoints`).
fn limits() -> Limits {
    Limits {
        records_per_rrset: Limits::default().records_per_rrset.max(Bounds::ENDPOINTS),
        ..Limits::default()
    }
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn mirror(bencher: Bencher<'_, '_>, count: usize) {
    let objects = Objects::new(count);
    bencher.bench_local(|| black_box(&objects).mirror());
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn build(bencher: Bencher<'_, '_>, count: usize) {
    let mirror = Objects::new(count).mirror();
    let records: usize = zones(&mirror.build(Serial::new(1)).expect("a version"))
        .map(Zone::record_count)
        .sum();
    println!("{count} Services: {records} records");
    bencher.bench_local(|| black_box(&mirror).build(Serial::new(1)).expect("a version"));
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn apply(bencher: Bencher<'_, '_>, count: usize) {
    let (before, after) = versions(count);
    let changesets: Vec<Changeset> = zones(&before)
        .zip(zones(&after))
        .map(|(old, new)| Zone::diff(old, new).expect("a changeset"))
        .collect();
    let limits = limits();
    bencher.bench_local(|| {
        zones(black_box(&before))
            .zip(&changesets)
            .map(|(zone, changeset)| zone.apply(changeset, &limits).expect("applies"))
            .collect::<Vec<_>>()
    });
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn diff(bencher: Bencher<'_, '_>, count: usize) {
    let (before, after) = versions(count);
    bencher.bench_local(|| {
        zones(black_box(&before))
            .zip(zones(&after))
            .map(|(old, new)| Zone::diff(old, new).expect("a changeset"))
            .collect::<Vec<_>>()
    });
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn splice(bencher: Bencher<'_, '_>, count: usize) {
    let (before, after) = versions(count);
    let changesets: Vec<Changeset> = zones(&before)
        .zip(zones(&after))
        .map(|(old, new)| Zone::diff(old, new).expect("a changeset"))
        .collect();
    let limits = limits();
    bencher.bench_local(|| {
        zones(black_box(&before))
            .zip(&changesets)
            .map(|(zone, changeset)| zone.splice(changeset, &limits).expect("splices"))
            .collect::<Vec<_>>()
    });
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn first(bencher: Bencher<'_, '_>, count: usize) {
    let objects = Objects::new(count);
    bencher
        .with_inputs(|| objects.mirror())
        .bench_local_values(|mut mirror| {
            mirror.build_next(Serial::new(1)).expect("a version");
            mirror
        });
}

#[divan::bench(args = SERVICES, sample_count = 10, sample_size = 1)]
fn build_next(bencher: Bencher<'_, '_>, count: usize) {
    let mut mirror = Objects::new(count).mirror();
    mirror.build_next(Serial::new(1)).expect("a version");
    let template: discovery::EndpointSlice = ipv4_slice("db");
    let moved = slice_shifted(&template, "ns0", "s0", 0, 3 * count);
    assert!(mirror.apply(Event::Slice(Change::Applied(moved))));
    bencher
        .with_inputs(|| mirror.clone())
        .bench_local_refs(|mirror| {
            let next = mirror.build_next(Serial::new(2)).expect("a version");
            assert!(next.changes.is_some(), "spliced");
            next
        });
}
