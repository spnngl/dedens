//! [`Mirror`]: the Services, `EndpointSlices` and Namespaces a cluster domain is built from (D225), kept from the
//! watches' events (step 07) and built into versions ([`Mirror::build`]). Sans-IO: the caller feeds it, debounces
//! and builds (step 08); it counts what the bounds leave out for the caller to log and export.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::settings::{Namespaces, Settings};
use crate::{
    Endpoint, EndpointSlice, Endpoints, Invalid, Label, Namespace, Refusal, Service, ServiceKind,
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

/// The `EndpointSlices` of a Service, by name.
pub(crate) type Slices = BTreeMap<Box<str>, Held<EndpointSlice>>;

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
}

/// The Services, `EndpointSlices` and Namespaces of the cluster, as the watches last said, filtered by
/// [`Settings::namespaces`]. Each change says whether the records changed ([`apply`](Self::apply),
/// [`replace`](Self::replace)): the caller builds a version ([`build`](Self::build)) only then.
///
/// An `EndpointSlice` without `kubernetes.io/service-name` publishes nothing and is not held. The bounds of
/// [`Settings::bounds`] leave the newest key out, counted in [`hits`](Self::hits); an update of a held key always
/// lands.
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
    /// What the slices held dropped, by check (D223): a gauge.
    dropped: HashMap<Invalid, usize>,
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
            dropped: HashMap::new(),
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
            Event::Slice(Change::Applied(slice)) => self.add_slice(slice),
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
        let mut changed = false;
        match list {
            List::Services(services) => {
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
                    changed |= self.add_slice(slice);
                }
            }
            List::Namespaces(namespaces) => {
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

    /// The next key's place in the order.
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// `service` held: true when its records changed.
    fn add_service(&mut self, service: Service) -> bool {
        let namespace = service.namespace().as_str();
        if !self.admits(namespace) {
            return false;
        }
        let visible = self.visible(namespace);
        let held = self
            .spaces
            .get_mut(namespace)
            .and_then(|space| space.services.get_mut(service.name().as_str()));
        if let Some(held) = held {
            let changed = held.object != service;
            held.object = service;
            return changed && visible;
        }
        if self.counts.services >= self.settings.bounds.services {
            self.hits.services += 1;
            return false;
        }
        let seq = self.next_seq();
        let space = self.spaces.entry(service.namespace().clone()).or_default();
        space.services.insert(
            service.name().clone(),
            Held {
                seq,
                object: service,
            },
        );
        self.counts.services += 1;
        visible
    }

    /// The Service `namespace`/`name` gone: true when it was held, in a version.
    fn remove_service(&mut self, namespace: &str, name: &str) -> bool {
        let Some(space) = self.spaces.get_mut(namespace) else {
            return false;
        };
        let removed = space.services.remove(name).is_some();
        if space.is_empty() {
            self.spaces.remove(namespace);
        }
        if removed {
            self.counts.services -= 1;
        }
        removed && self.visible(namespace)
    }

    /// `slice` held, in place of its previous version: true when the records changed.
    fn add_slice(&mut self, slice: EndpointSlice) -> bool {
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
        let held = self.spaces.get_mut(namespace).and_then(|space| {
            let reads = reads_slices(&space.services, service.as_str());
            space
                .slices
                .get_mut(service.as_str())
                .and_then(|slices| slices.get_mut(slice.name()))
                .map(|held| (held, reads))
        });
        if let Some((held, reads)) = held {
            let old = std::mem::replace(&mut held.object, slice);
            changed |= reads && visible && !same_records(&old, &held.object);
            count(&mut self.dropped, held.object.dropped(), true);
            count(&mut self.dropped, old.dropped(), false);
            return changed;
        }
        if self.counts.slices >= self.settings.bounds.slices {
            self.hits.slices += 1;
            return changed;
        }
        let seq = self.next_seq();
        count(&mut self.dropped, slice.dropped(), true);
        let space = self.spaces.entry(slice.namespace().clone()).or_default();
        let reads = reads_slices(&space.services, service.as_str());
        let publishes = publishes(&slice);
        space.owners.insert(slice.name().into(), service.clone());
        space
            .slices
            .entry(service)
            .or_default()
            .insert(slice.name().into(), Held { seq, object: slice });
        self.counts.slices += 1;
        changed || (reads && visible && publishes)
    }

    /// The slice `namespace`/`name` gone: true when it was held and its records were in a version.
    fn remove_slice(&mut self, namespace: &str, name: &str) -> bool {
        let visible = self.visible(namespace);
        let Some(space) = self.spaces.get_mut(namespace) else {
            return false;
        };
        let Some(service) = space.owners.remove(name) else {
            return false;
        };
        let mut changed = false;
        if let Entry::Occupied(mut slices) = space.slices.entry(service) {
            if let Some(held) = slices.get_mut().remove(name) {
                changed = visible
                    && reads_slices(&space.services, slices.key().as_str())
                    && publishes(&held.object);
                count(&mut self.dropped, held.object.dropped(), false);
                self.counts.slices -= 1;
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
            return false;
        }
        self.namespaces.insert(name.clone());
        self.counts.namespaces += 1;
        true
    }

    /// The Namespace `name` gone: true when it was held.
    fn remove_namespace(&mut self, name: &str) -> bool {
        let removed = self.namespaces.remove(name);
        if removed {
            self.counts.namespaces -= 1;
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

/// Whether a slice publishes a record: it has a ready endpoint of an address (an FQDN slice publishes nothing,
/// D221).
fn publishes(slice: &EndpointSlice) -> bool {
    match slice.endpoints() {
        Endpoints::Ipv4(endpoints) => endpoints.iter().any(Endpoint::ready),
        Endpoints::Ipv6(endpoints) => endpoints.iter().any(Endpoint::ready),
        Endpoints::Fqdn(_) => false,
    }
}

/// Whether two versions of a slice publish the same records: the same ready endpoints, by first address and
/// hostname, in order, and the same ports when they have any (`CoreDNS` `endpointsEquivalent`, `controller.go`,
/// compares the ready addresses and the ports).
fn same_records(old: &EndpointSlice, new: &EndpointSlice) -> bool {
    let endpoints = match (old.endpoints(), new.endpoints()) {
        (Endpoints::Ipv4(old), Endpoints::Ipv4(new)) => same_ready(old, new),
        (Endpoints::Ipv6(old), Endpoints::Ipv6(new)) => same_ready(old, new),
        _ => !publishes(old) && !publishes(new),
    };
    endpoints && (old.ports() == new.ports() || !publishes(new))
}

/// Whether two lists of endpoints have the same ready ones, by first address and hostname.
fn same_ready<A: PartialEq>(old: &[Endpoint<A>], new: &[Endpoint<A>]) -> bool {
    fn key<A>(e: &Endpoint<A>) -> Option<(Option<&A>, Option<&Label>)> {
        e.ready().then(|| (e.addresses().first(), e.hostname()))
    }
    old.iter().filter_map(key).eq(new.iter().filter_map(key))
}
