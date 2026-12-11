//! [`Mirror`]: the Services, `EndpointSlices` and Namespaces a cluster domain is built from (D225), kept from the
//! watches' events (step 07) and built into versions ([`Mirror::build`]). Sans-IO: the caller feeds it, debounces
//! and builds (step 08); it counts what the bounds leave out for the caller to log and export.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::num::NonZeroU16;

use crate::next::{Key, Last};
use crate::settings::{Namespaces, Settings};
use crate::{
    Endpoint, EndpointSlice, Endpoints, Invalid, Label, Namespace, Protocol, Refusal, Service,
    ServiceKind,
};

/// A watch event, of one of the three resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A Service.
    Service(Change<Service>),
    /// An `EndpointSlice`.
    Slice(Change<EndpointSlice>),
    /// A Namespace.
    Namespace(Change<Namespace>),
}

/// What happened to an object (kube-rs `watcher::Event`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<T> {
    /// Added or modified (`Apply`): its version replaces the one held.
    Applied(T),
    /// Deleted (`Delete`): the version held goes.
    Deleted(T),
    /// A version this crate refused (D223): the version held goes too, as no version of it is known good.
    Refused(Refusal),
}

/// A resource's whole list, from a list or a relist (kube-rs `Init` to `InitDone`): what the mirror holds of the
/// resource becomes this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum List {
    /// The Services.
    Services(Vec<Service>),
    /// The `EndpointSlices`.
    Slices(Vec<EndpointSlice>),
    /// The Namespaces.
    Namespaces(Vec<Namespace>),
}

/// How often each bound of the mirror ([`Bounds`](crate::Bounds)) was hit, an object left out each time: counters
/// the caller exports, and logs when one first leaves 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Hits {
    /// Services not mirrored: `bounds.services` held.
    pub services: u64,
    /// `EndpointSlices` not mirrored: `bounds.slices` held.
    pub slices: u64,
    /// Namespaces not mirrored: `bounds.namespaces` held.
    pub namespaces: u64,
}

/// How many objects the mirror holds: gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Services.
    pub services: usize,
    /// `EndpointSlices`.
    pub slices: usize,
    /// Namespaces.
    pub namespaces: usize,
}

/// A version of an object and when its key came: the order "newest" means, for the bounds.
#[derive(Debug, Clone)]
pub(crate) struct Held<T> {
    /// The mirror's count of keys when this one came.
    pub(crate) seq: u64,
    /// The version.
    pub(crate) object: T,
}

/// What the records of a headless Service read of a slice (D225), and all the mirror keeps of it: the ready
/// endpoints' first address and hostname, in order, and the ports that have a name and a number. A slice of no ready
/// endpoint, or of `FQDN`s (D221), holds none of either, so that two versions publish the same records when they are
/// equal, as `CoreDNS`'s `endpointsEquivalent` (`controller.go`) compares them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Ready {
    /// The ready endpoints' first address (of an endpoint the controller writes one, kubernetes/kubernetes#106267)
    /// and hostname.
    pub(crate) endpoints: Vec<(IpAddr, Option<Label>)>,
    /// The named ports: name, protocol, number.
    pub(crate) ports: Vec<(Label, Protocol, NonZeroU16)>,
}

impl Ready {
    /// What the records read of `slice`.
    fn of(slice: &EndpointSlice) -> Self {
        fn ready<A: Copy>(
            endpoints: &[Endpoint<A>],
            address: fn(A) -> IpAddr,
        ) -> Vec<(IpAddr, Option<Label>)> {
            (endpoints.iter())
                .filter(|endpoint| endpoint.ready())
                .filter_map(|endpoint| {
                    let first = *endpoint.addresses().first()?;
                    Some((address(first), endpoint.hostname().cloned()))
                })
                .collect()
        }
        let endpoints = match slice.endpoints() {
            Endpoints::Ipv4(endpoints) => ready(endpoints, IpAddr::V4),
            Endpoints::Ipv6(endpoints) => ready(endpoints, IpAddr::V6),
            // D221: an FQDN slice publishes nothing.
            Endpoints::Fqdn(_) => Vec::new(),
        };
        if endpoints.is_empty() {
            return Self::default();
        }
        let ports = (slice.ports().iter())
            .filter_map(|port| Some((port.name()?.clone(), port.protocol(), port.number()?)))
            .collect();
        Self { endpoints, ports }
    }

    /// Whether it publishes a record.
    pub(crate) fn publishes(&self) -> bool {
        !self.endpoints.is_empty()
    }
}

/// A slice as held: what its records read, and what it dropped.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    /// What the records read.
    pub(crate) ready: Ready,
    /// What it dropped, by check (D223).
    dropped: Vec<Invalid>,
}

impl Stored {
    /// `slice` as held.
    fn of(slice: &EndpointSlice) -> Self {
        Self {
            ready: Ready::of(slice),
            dropped: slice.dropped().to_vec(),
        }
    }
}

/// The slices of a Service, by name.
pub(crate) type Slices = BTreeMap<Box<str>, Held<Stored>>;

/// The objects of a namespace.
#[derive(Debug, Clone, Default)]
pub(crate) struct Space {
    /// The Services, by name.
    pub(crate) services: BTreeMap<Label, Held<Service>>,
    /// The `EndpointSlices`, by their Service's name (`kubernetes.io/service-name`), then their own.
    pub(crate) slices: BTreeMap<Label, Slices>,
    /// The Service of each slice, by the slice's name.
    owners: BTreeMap<Box<str>, Label>,
}

impl Space {
    /// Whether it holds nothing, to be pruned.
    fn is_empty(&self) -> bool {
        self.services.is_empty() && self.owners.is_empty()
    }

    /// Whether `service`, of this namespace, has a record: an `ExternalName` of an address has none (D221), a headless
    /// Service has when a slice of it has a ready endpoint.
    fn publishes(&self, service: &Service) -> bool {
        match service.kind() {
            ServiceKind::ExternalAddress(_) => false,
            ServiceKind::Headless => (self.slices.get(service.name().as_str()))
                .is_some_and(|slices| slices.values().any(|held| held.object.ready.publishes())),
            ServiceKind::Cluster(_) | ServiceKind::External(_) => true,
        }
    }
}

/// A flag for each of the three resources: which [`Mirror::listed`], which [`Mirror::relists`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resources {
    /// The Services'.
    pub services: bool,
    /// The `EndpointSlices`'.
    pub slices: bool,
    /// The Namespaces'.
    pub namespaces: bool,
}

impl Resources {
    /// Whether the three are set.
    #[must_use]
    pub const fn all(self) -> bool {
        self.services && self.slices && self.namespaces
    }
}

/// What a resource's bound did, and whether a list of it was replaced: what [`Mirror::relists`] and
/// [`Mirror::listed`] say.
#[derive(Debug, Clone, Copy, Default)]
struct Room {
    /// Whether a list of the resource was ever replaced.
    listed: bool,
    /// Whether the bound left a key out since the list was last replaced.
    full: bool,
    /// Whether a key went while `full`: the room it freed may fit a key left out, which only a list brings back.
    freed: bool,
}

impl Room {
    /// A list of the resource replaces what is held: the bound starts afresh.
    fn listing(&mut self) {
        *self = Self {
            listed: true,
            ..Self::default()
        };
    }

    /// A key was left out by the bound.
    fn left_out(&mut self) {
        self.full = true;
    }

    /// A key held went.
    fn removed(&mut self) {
        self.freed |= self.full;
    }
}

/// The [`Room`] of each resource.
#[derive(Debug, Clone, Copy, Default)]
struct Rooms {
    /// The Services'.
    services: Room,
    /// The slices'.
    slices: Room,
    /// The Namespaces'.
    namespaces: Room,
}

/// The Services, `EndpointSlices` and Namespaces of the cluster, as the watches last said, filtered by
/// [`Settings::namespaces`]. Each change says whether the records changed ([`apply`](Self::apply),
/// [`replace`](Self::replace)): the caller builds a version ([`build`](Self::build)) only then.
///
/// An `EndpointSlice` without `kubernetes.io/service-name` publishes nothing and is not held, and of one held only what
/// the records read is (`Ready`). The Service of [`Settings::ns_service`] is held whatever the namespace filter (its
/// addresses are the NS's), published only where the filter admits it. The bounds of [`Settings::bounds`] leave the
/// newest key out, counted in [`hits`](Self::hits); an update of a held key always lands.
#[derive(Debug, Clone)]
pub struct Mirror {
    /// What it was built with.
    pub(crate) settings: Settings,
    /// The Services and slices, by namespace; no space is empty.
    pub(crate) spaces: BTreeMap<Label, Space>,
    /// The Namespaces.
    pub(crate) namespaces: BTreeSet<Label>,
    /// The objects held.
    counts: Counts,
    /// The keys that ever came, the next one's `seq`.
    seq: u64,
    /// The bounds hit.
    hits: Hits,
    /// What the bounds did to each resource.
    rooms: Rooms,
    /// What the slices held dropped, by check (D223): a gauge.
    dropped: HashMap<Invalid, usize>,
    /// The Services, by namespace and name, whose records may have changed since the last version: what
    /// [`build_next`](Self::build_next) builds again (D231). A key may name a Service no longer held.
    pub(crate) dirty: BTreeSet<Key>,
    /// Whether a list was replaced since the last version: the next is built in full (D231).
    pub(crate) relisted: bool,
    /// The last version [`build_next`](Self::build_next) built, and what it was built from.
    pub(crate) last: Option<Last>,
}

impl Mirror {
    /// An empty mirror.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            spaces: BTreeMap::new(),
            namespaces: BTreeSet::new(),
            counts: Counts::default(),
            seq: 0,
            hits: Hits::default(),
            rooms: Rooms::default(),
            dropped: HashMap::new(),
            dirty: BTreeSet::new(),
            relisted: false,
            last: None,
        }
    }

    /// The settings.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The objects held.
    #[must_use]
    pub const fn counts(&self) -> Counts {
        self.counts
    }

    /// The bounds hit so far.
    #[must_use]
    pub const fn hits(&self) -> Hits {
        self.hits
    }

    /// The resources whose list was replaced ([`replace`](Self::replace)) at least once.
    #[must_use]
    pub const fn listed(&self) -> Resources {
        let rooms = &self.rooms;
        Resources {
            services: rooms.services.listed,
            slices: rooms.slices.listed,
            namespaces: rooms.namespaces.listed,
        }
    }

    /// Whether each of the three lists was replaced at least once: the mirror is built from the whole cluster, what
    /// the readiness of the `kubernetes` source waits for (D227).
    #[must_use]
    pub const fn synced(&self) -> bool {
        self.listed().all()
    }

    /// The resources a relist (a list [`replace`](Self::replace)d) would bring back keys of that a bound left out: a
    /// key went while one was left out, so that the room it freed may fit it. Sticky: [`replace`](Self::replace) of
    /// the resource clears it. Otherwise a key left out stays out until it is modified or the watch relists, which
    /// kube-rs does only on an error: the `kubernetes` source restarts the watch of each (D227). A relist admits the
    /// keys in the API's order, not by age.
    #[must_use]
    pub const fn relists(&self) -> Resources {
        let rooms = &self.rooms;
        Resources {
            services: rooms.services.freed,
            slices: rooms.slices.freed,
            namespaces: rooms.namespaces.freed,
        }
    }

    /// The endpoints and ports the slices held dropped (D223, [`EndpointSlice::dropped`]), by check: a gauge, 0
    /// omitted.
    pub fn dropped(&self) -> impl Iterator<Item = (Invalid, usize)> + '_ {
        self.dropped
            .iter()
            .filter(|&(_, &n)| n > 0)
            .map(|(&invalid, &n)| (invalid, n))
    }

    /// The event applied: true when a version built now would differ (the records or the namespaces), as `CoreDNS`
    /// rebuilds only when a field its records read changed (`controller.go`, `detectChanges`).
    pub fn apply(&mut self, event: Event) -> bool {
        match event {
            Event::Service(Change::Applied(service)) => self.add_service(service),
            Event::Service(Change::Deleted(service)) => {
                self.remove_service(service.namespace().as_str(), service.name().as_str())
            }
            Event::Service(Change::Refused(refusal)) => match (refusal.namespace(), refusal.name())
            {
                (Some(namespace), Some(name)) => self.remove_service(namespace, name),
                _ => false,
            },
            Event::Slice(Change::Applied(slice)) => self.add_slice(&slice),
            Event::Slice(Change::Deleted(slice)) => {
                self.remove_slice(slice.namespace().as_str(), slice.name())
            }
            Event::Slice(Change::Refused(refusal)) => match (refusal.namespace(), refusal.name()) {
                (Some(namespace), Some(name)) => self.remove_slice(namespace, name),
                _ => false,
            },
            Event::Namespace(Change::Applied(namespace)) => self.add_namespace(&namespace),
            Event::Namespace(Change::Deleted(namespace)) => {
                self.remove_namespace(namespace.name().as_str())
            }
            Event::Namespace(Change::Refused(refusal)) => refusal
                .name()
                .is_some_and(|name| self.remove_namespace(name)),
        }
    }

    /// What the mirror holds of a resource replaced by its list: true when a version built now would differ. A key
    /// held before keeps its place in the order of the bounds.
    pub fn replace(&mut self, list: List) -> bool {
        self.relisted = true;
        let mut changed = false;
        match list {
            List::Services(services) => {
                self.rooms.services.listing();
                let listed: BTreeSet<(&str, &str)> = services
                    .iter()
                    .map(|s| (s.namespace().as_str(), s.name().as_str()))
                    .collect();
                let gone: Vec<(Label, Label)> = self
                    .spaces
                    .iter()
                    .flat_map(|(ns, space)| space.services.keys().map(move |name| (ns, name)))
                    .filter(|(ns, name)| !listed.contains(&(ns.as_str(), name.as_str())))
                    .map(|(ns, name)| (ns.clone(), name.clone()))
                    .collect();
                for (ns, name) in gone {
                    changed |= self.remove_service(ns.as_str(), name.as_str());
                }
                for service in services {
                    changed |= self.add_service(service);
                }
            }
            List::Slices(slices) => {
                self.rooms.slices.listing();
                let listed: BTreeSet<(&str, &str)> = slices
                    .iter()
                    .map(|s| (s.namespace().as_str(), s.name()))
                    .collect();
                let gone: Vec<(Label, Box<str>)> = self
                    .spaces
                    .iter()
                    .flat_map(|(ns, space)| space.owners.keys().map(move |name| (ns, name)))
                    .filter(|(ns, name)| !listed.contains(&(ns.as_str(), &**name)))
                    .map(|(ns, name)| (ns.clone(), name.clone()))
                    .collect();
                for (ns, name) in gone {
                    changed |= self.remove_slice(ns.as_str(), &name);
                }
                for slice in slices {
                    changed |= self.add_slice(&slice);
                }
            }
            List::Namespaces(namespaces) => {
                self.rooms.namespaces.listing();
                let listed: BTreeSet<&str> = namespaces.iter().map(|n| n.name().as_str()).collect();
                let gone: Vec<Label> = self
                    .namespaces
                    .iter()
                    .filter(|name| !listed.contains(name.as_str()))
                    .cloned()
                    .collect();
                for name in gone {
                    changed |= self.remove_namespace(name.as_str());
                }
                for namespace in &namespaces {
                    changed |= self.add_namespace(namespace);
                }
            }
        }
        changed
    }

    /// Whether the objects of `namespace` are mirrored: [`Namespaces::Listed`] leaves the others out.
    fn admits(&self, namespace: &str) -> bool {
        match &self.settings.namespaces {
            Namespaces::Listed(listed) => listed.contains(namespace),
            Namespaces::All | Namespaces::Labelled(_) => true,
        }
    }

    /// Whether the objects of `namespace` are in a version: [`Namespaces::Labelled`] leaves out those of a
    /// namespace not held.
    pub(crate) fn visible(&self, namespace: &str) -> bool {
        match &self.settings.namespaces {
            Namespaces::Labelled(_) => self.namespaces.contains(namespace),
            Namespaces::All | Namespaces::Listed(_) => self.admits(namespace),
        }
    }

    /// Whether the Service `namespace`/`name` is [`Settings::ns_service`]: held whatever the namespace filter, its
    /// addresses being `ns.dns.<zone>`'s as `CoreDNS` finds its own Service whatever `namespaces` says.
    fn is_ns_service(&self, namespace: &str, name: &str) -> bool {
        (self.settings.ns_service.as_ref())
            .is_some_and(|key| key.namespace.as_str() == namespace && key.name.as_str() == name)
    }

    /// Whether a change marks the Services to build again: not before the first version nor after a relist, whose
    /// next version is built in full.
    const fn tracks(&self) -> bool {
        self.last.is_some() && !self.relisted
    }

    /// The Service `namespace`/`name` to build again: its records, or whether it is in the version, may change.
    fn touch(&mut self, namespace: &Label, name: &Label) {
        if self.tracks() {
            self.dirty.insert((namespace.clone(), name.clone()));
        }
    }

    /// The Services of `namespace` to build again: under [`Namespaces::Labelled`], whether they are in a version
    /// follows the namespace's.
    fn touch_namespace(&mut self, namespace: &str) {
        let labelled = matches!(self.settings.namespaces, Namespaces::Labelled(_));
        if !labelled || !self.tracks() {
            return;
        }
        let Some((namespace, space)) = self.spaces.get_key_value(namespace) else {
            return;
        };
        let keys: Vec<(Label, Label)> = (space.services.keys())
            .map(|name| (namespace.clone(), name.clone()))
            .collect();
        self.dirty.extend(keys);
    }

    /// The next key's place in the order.
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// `service` held: true when its records changed.
    fn add_service(&mut self, service: Service) -> bool {
        let namespace = service.namespace().as_str();
        let glue = self.is_ns_service(namespace, service.name().as_str());
        if !(self.admits(namespace) || glue) {
            return false;
        }
        self.touch(service.namespace(), service.name());
        let visible = self.visible(namespace);
        let held = self
            .spaces
            .get_mut(namespace)
            .and_then(|space| space.services.get_mut(service.name().as_str()));
        if let Some(held) = held {
            let changed = held.object != service;
            held.object = service;
            return changed && (visible || glue);
        }
        if self.counts.services >= self.settings.bounds.services {
            self.hits.services += 1;
            self.rooms.services.left_out();
            return false;
        }
        let seq = self.next_seq();
        let space = self.spaces.entry(service.namespace().clone()).or_default();
        let name = service.name().clone();
        let publishes = space.publishes(&service);
        space.services.insert(
            name,
            Held {
                seq,
                object: service,
            },
        );
        self.counts.services += 1;
        glue || (visible && publishes)
    }

    /// The Service `namespace`/`name` gone: true when it was held, in a version.
    fn remove_service(&mut self, namespace: &str, name: &str) -> bool {
        let Some((key, space)) = self.spaces.get_key_value(namespace) else {
            return false;
        };
        if let Some((name, _)) = space.services.get_key_value(name) {
            self.touch(&key.clone(), &name.clone());
        }
        let Some(space) = self.spaces.get_mut(namespace) else {
            return false;
        };
        let removed = space.services.remove(name);
        let publishes = (removed.as_ref()).is_some_and(|held| space.publishes(&held.object));
        if space.is_empty() {
            self.spaces.remove(namespace);
        }
        if removed.is_some() {
            self.counts.services -= 1;
            self.rooms.services.removed();
        }
        removed.is_some() && self.is_ns_service(namespace, name)
            || publishes && self.visible(namespace)
    }

    /// `slice` held, in place of its previous version: true when the records changed.
    fn add_slice(&mut self, slice: &EndpointSlice) -> bool {
        let namespace = slice.namespace().as_str();
        if !self.admits(namespace) {
            return false;
        }
        let Some(service) = slice.service().cloned() else {
            // A slice of no Service: its previous version, if it had one, goes.
            return self.remove_slice(namespace, slice.name());
        };
        let visible = self.visible(namespace);
        let mut changed = false;
        let moved = self
            .spaces
            .get(namespace)
            .and_then(|space| space.owners.get(slice.name()))
            .is_some_and(|owner| *owner != service);
        if moved {
            // Moved to another Service (its label changed): out of the first.
            changed |= self.remove_slice(namespace, slice.name());
        }
        self.touch(slice.namespace(), &service);
        let held = self.spaces.get_mut(namespace).and_then(|space| {
            let reads = reads_slices(&space.services, service.as_str());
            space
                .slices
                .get_mut(service.as_str())
                .and_then(|slices| slices.get_mut(slice.name()))
                .map(|held| (held, reads))
        });
        let stored = Stored::of(slice);
        if let Some((held, reads)) = held {
            let old = std::mem::replace(&mut held.object, stored);
            changed |= reads && visible && old.ready != held.object.ready;
            count(&mut self.dropped, &held.object.dropped, true);
            count(&mut self.dropped, &old.dropped, false);
            return changed;
        }
        if self.counts.slices >= self.settings.bounds.slices {
            self.hits.slices += 1;
            self.rooms.slices.left_out();
            return changed;
        }
        let seq = self.next_seq();
        count(&mut self.dropped, &stored.dropped, true);
        let space = self.spaces.entry(slice.namespace().clone()).or_default();
        let reads = reads_slices(&space.services, service.as_str());
        let publishes = stored.ready.publishes();
        space.owners.insert(slice.name().into(), service.clone());
        let held = Held {
            seq,
            object: stored,
        };
        space
            .slices
            .entry(service)
            .or_default()
            .insert(slice.name().into(), held);
        self.counts.slices += 1;
        changed || (reads && visible && publishes)
    }

    /// The slice `namespace`/`name` gone: true when it was held and its records were in a version.
    fn remove_slice(&mut self, namespace: &str, name: &str) -> bool {
        let visible = self.visible(namespace);
        let Some((key, space)) = self.spaces.get_key_value(namespace) else {
            return false;
        };
        let Some(service) = space.owners.get(name).cloned() else {
            return false;
        };
        self.touch(&key.clone(), &service);
        let Some(space) = self.spaces.get_mut(namespace) else {
            return false;
        };
        space.owners.remove(name);
        let mut changed = false;
        if let Entry::Occupied(mut slices) = space.slices.entry(service) {
            if let Some(held) = slices.get_mut().remove(name) {
                changed = visible
                    && reads_slices(&space.services, slices.key().as_str())
                    && held.object.ready.publishes();
                count(&mut self.dropped, &held.object.dropped, false);
                self.counts.slices -= 1;
                self.rooms.slices.removed();
            }
            if slices.get().is_empty() {
                slices.remove();
            }
        }
        if space.is_empty() {
            self.spaces.remove(namespace);
        }
        changed
    }

    /// `namespace` held: true when it is new.
    fn add_namespace(&mut self, namespace: &Namespace) -> bool {
        let name = namespace.name();
        if !self.admits(name.as_str()) || self.namespaces.contains(name) {
            return false;
        }
        if self.counts.namespaces >= self.settings.bounds.namespaces {
            self.hits.namespaces += 1;
            self.rooms.namespaces.left_out();
            return false;
        }
        self.namespaces.insert(name.clone());
        self.counts.namespaces += 1;
        self.touch_namespace(name.as_str());
        true
    }

    /// The Namespace `name` gone: true when it was held.
    fn remove_namespace(&mut self, name: &str) -> bool {
        let removed = self.namespaces.remove(name);
        if removed {
            self.counts.namespaces -= 1;
            self.rooms.namespaces.removed();
            self.touch_namespace(name);
        }
        removed
    }
}

/// Whether the records of the Service `name` of `services` depend on its slices: it is held and headless (D221: the
/// slices of any other Service publish nothing).
fn reads_slices(services: &BTreeMap<Label, Held<Service>>, name: &str) -> bool {
    services
        .get(name)
        .is_some_and(|held| held.object.kind() == &ServiceKind::Headless)
}

/// `dropped` added to the gauge, or taken from it.
fn count(gauge: &mut HashMap<Invalid, usize>, dropped: &[Invalid], add: bool) {
    for &invalid in dropped {
        let n = gauge.entry(invalid).or_default();
        *n = if add { *n + 1 } else { n.saturating_sub(1) };
    }
}

#[cfg(test)]
mod tests {
    use dedens_testkit::kubernetes::Request;
    use k8s_openapi::api::core::v1 as core;

    use super::{Change, Event, List, Mirror, Service};
    use crate::Settings;

    /// A namespace's space, emptied by its last Service going, is not kept: the mirror's memory follows what the
    /// cluster holds, which no version shows.
    #[test]
    fn a_space_emptied_is_dropped() {
        let body = Request::read("1.35", "services").body;
        let list: k8s_openapi::List<core::Service> = serde_json::from_slice(&body).expect("a list");
        let services: Vec<Service> = (list.items.iter())
            .map(|s| Service::try_from(s).expect("a Service"))
            .collect();
        let mut mirror = Mirror::new(Settings::new("cluster.local.".parse().expect("a name")));
        mirror.replace(List::Services(services.clone()));
        assert!(!mirror.spaces.is_empty());
        for service in services {
            mirror.apply(Event::Service(Change::Deleted(service)));
        }
        assert!(mirror.spaces.is_empty());
    }
}
