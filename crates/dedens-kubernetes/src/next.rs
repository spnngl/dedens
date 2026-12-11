//! [`Mirror::build_next`]: the next version of the cluster domain spliced from the last (D231). The Services a change
//! touched since then are built again, their names, the PTR owners of their addresses and the apex's replaced in the
//! last zones (`Zone::replace`), the rest copied: the version a full build ([`Mirror::build`]) gives, at the cost of
//! the change. A version is built in full when there is no last, after a relist, and when the bound
//! `bounds.records` leaves a Service out of the last version or would of the next: what it leaves out depends on
//! the order of every Service.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use dedens_proto::rdata::RData;
use dedens_proto::{Class, Name, Record, Serial};
use dedens_zone::{Changeset, Unit};

use crate::build::{Apex, Built, apex_names, child, limits};
use crate::{BuildError, Label, LeftOut, Mirror, Settings, Version};

/// A Service's key: its namespace and name.
pub(crate) type Key = (Label, Label);

/// A version and its changes from the last: what [`Mirror::build_next`] gives.
#[derive(Debug, Clone)]
pub struct Next {
    /// The version.
    pub version: Version,
    /// Its changes from the last version, each zone's; `None` when it was built in full.
    pub changes: Option<Changes>,
}

/// The changes of each zone of a version from the last's (RFC 1995 §4): what a version spliced makes.
#[derive(Debug, Clone)]
pub struct Changes {
    /// The cluster domain's zone's.
    pub zone: Changeset,
    /// Each reverse zone's, in [`Settings::reverse`](crate::Settings::reverse)'s order.
    pub reverse: Vec<Changeset>,
}

/// The last version built, and what the next is spliced from.
#[derive(Debug, Clone)]
pub(crate) struct Last {
    /// The version.
    version: Version,
    /// What each of its Services made.
    index: Index,
}

/// What each Service of a version made, and what the PTR records of each address are made of: what a splice takes
/// a Service's out by, and finds the PTR owners it changes by.
#[derive(Debug, Clone, Default)]
pub(crate) struct Index {
    /// Each Service's part.
    parts: HashMap<Key, Part>,
    /// The PTR targets each address has.
    claims: BTreeMap<IpAddr, Claims>,
    /// The records and PTR targets of the Services, what `bounds.records` counts.
    records: usize,
    /// What the bounds left out, `services` aside.
    left_out: LeftOut,
}

/// What a Service of a version made.
#[derive(Debug, Clone)]
enum Part {
    /// Left out by `bounds.records_per_service`.
    Oversized,
    /// Its records.
    Made(Made),
}

/// What a Service a version holds made.
#[derive(Debug, Clone)]
struct Made {
    /// Its key's place in the order of the bounds, which its endpoints' claims hold.
    seq: u64,
    /// Its records and PTR targets.
    cost: usize,
    /// Its endpoints left out.
    endpoints: usize,
    /// Its names too long.
    names: usize,
    /// Its addresses, each with its PTR target and whether it is an endpoint's.
    pointers: Vec<(IpAddr, Name<'static>, bool)>,
}

/// The PTR targets of an address, each set a sorted `Vec`: an address has one target or a few (the API gives each
/// Service its own addresses), and a `BTreeSet` of one takes a node of eleven, 30 MB more at 50 000 Services. A full
/// build adds the endpoints in the order of their Services, at the end.
#[derive(Debug, Clone, Default)]
struct Claims {
    /// Of a Service: its key and name.
    services: Vec<(Label, Label, Name<'static>)>,
    /// Of an endpoint: its Service's place in the order of the bounds, and its name.
    endpoints: Vec<(u64, Name<'static>)>,
}

/// `item` added to the sorted `set` unless there; the first in room for one, where a `Vec` takes four.
fn insert<T: Ord>(set: &mut Vec<T>, item: T) {
    if let Err(at) = set.binary_search(&item) {
        if set.is_empty() {
            set.reserve_exact(1);
        }
        set.insert(at, item);
    }
}

/// `item` taken from the sorted `set`.
fn remove<T: Ord>(set: &mut Vec<T>, item: &T) {
    if let Ok(at) = set.binary_search(item) {
        set.remove(at);
    }
}

impl Claims {
    /// The targets of the PTR records (D225, `CoreDNS` `serviceRecordForIP`): the Service's, the first by namespace
    /// and name, else the first `bound` endpoints', by the age of their Service, then by name.
    fn targets(&self, bound: usize) -> impl Iterator<Item = &Name<'static>> {
        let service = self.services.first().map(|(_, _, target)| target);
        let endpoints = (self.endpoints.iter().take(bound))
            .map(|(_, target)| target)
            .filter(move |_| service.is_none());
        service.into_iter().chain(endpoints)
    }

    /// The endpoint targets past `bound`, left out.
    fn left(&self, bound: usize) -> usize {
        if self.services.is_empty() {
            self.endpoints.len().saturating_sub(bound)
        } else {
            0
        }
    }

    /// Whether it holds no target.
    fn is_empty(&self) -> bool {
        self.services.is_empty() && self.endpoints.is_empty()
    }
}

impl Index {
    /// The records of `built`, the Service `key` of `seq`, taken in, its addresses added to `affected`; none when
    /// it is oversized.
    pub(crate) fn add(
        &mut self,
        key: Key,
        seq: u64,
        built: Built,
        bound: usize,
        affected: &mut BTreeSet<IpAddr>,
    ) -> Vec<Record<'static>> {
        if built.oversized {
            self.left_out.oversized += 1;
            self.parts.insert(key, Part::Oversized);
            return Vec::new();
        }
        let cost = built.cost();
        let Built {
            records,
            mut pointers,
            endpoints,
            names,
            ..
        } = built;
        self.records += cost;
        self.left_out.endpoints += endpoints;
        self.left_out.names += names;
        for (address, target, of_endpoint) in &pointers {
            self.unsettle(*address, bound, affected);
            let claims = self.claims.entry(*address).or_default();
            if *of_endpoint {
                insert(&mut claims.endpoints, (seq, target.clone()));
            } else {
                let (namespace, name) = &key;
                let service = (namespace.clone(), name.clone(), target.clone());
                insert(&mut claims.services, service);
            }
        }
        // Kept for the next version: one address takes a `Vec` of four.
        pointers.shrink_to_fit();
        let made = Made {
            seq,
            cost,
            endpoints,
            names,
            pointers,
        };
        self.parts.insert(key, Part::Made(made));
        records
    }

    /// The Service `key` taken out, its addresses added to `affected`.
    fn remove(&mut self, key: &Key, bound: usize, affected: &mut BTreeSet<IpAddr>) {
        let part = match self.parts.remove(key) {
            None => return,
            Some(Part::Oversized) => {
                self.left_out.oversized -= 1;
                return;
            }
            Some(Part::Made(part)) => part,
        };
        self.records -= part.cost;
        self.left_out.endpoints -= part.endpoints;
        self.left_out.names -= part.names;
        for (address, target, of_endpoint) in part.pointers {
            self.unsettle(address, bound, affected);
            if let Entry::Occupied(mut claims) = self.claims.entry(address) {
                if of_endpoint {
                    remove(&mut claims.get_mut().endpoints, &(part.seq, target));
                } else {
                    let (namespace, name) = key;
                    let service = (namespace.clone(), name.clone(), target);
                    remove(&mut claims.get_mut().services, &service);
                }
                if claims.get().is_empty() {
                    claims.remove();
                }
            }
        }
    }

    /// `address` added to `affected`: the first time, the targets it leaves out are taken from the count, which
    /// [`settle`](Self::settle) adds again once its claims changed.
    fn unsettle(&mut self, address: IpAddr, bound: usize, affected: &mut BTreeSet<IpAddr>) {
        if affected.insert(address) {
            let left = (self.claims.get(&address)).map_or(0, |claims| claims.left(bound));
            self.left_out.pointers -= left;
        }
    }

    /// The targets each address of `affected` leaves out counted, once its claims changed.
    pub(crate) fn settle(&mut self, affected: &BTreeSet<IpAddr>, bound: usize) {
        for address in affected {
            let left = (self.claims.get(address)).map_or(0, |claims| claims.left(bound));
            self.left_out.pointers += left;
        }
    }

    /// What the bounds left out, `services` aside.
    pub(crate) const fn left_out(&self) -> LeftOut {
        self.left_out
    }

    /// The PTR records of `address`, its owner and the reverse zone they go in, by position in
    /// [`Settings::reverse`](crate::Settings::reverse): the most specific that holds it; `None` when none does.
    pub(crate) fn pointers(
        &self,
        settings: &Settings,
        address: IpAddr,
    ) -> Option<(usize, Name<'static>, Vec<Record<'static>>)> {
        let owner = Name::reverse(address);
        let (n, _) = (settings.reverse.iter().enumerate())
            .filter(|(_, apex)| owner.is_within(apex))
            .max_by_key(|(_, apex)| apex.label_count())?;
        let ttl = settings.ttl.get();
        let records = (self.claims.get(&address).into_iter())
            .flat_map(|claims| claims.targets(settings.bounds.endpoints))
            .map(|target| Record::new(owner.clone(), Class::IN, ttl, &RData::Ptr(target.clone())))
            .collect();
        Some((n, owner, records))
    }
}

impl Mirror {
    /// The next version of what the mirror holds, with `serial` ([`next_serial`](crate::next_serial)), spliced from
    /// the last this built when it can (D231), with each zone's changes; the version is the one [`build`](Self::build)
    /// gives.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the cluster domain is too long for its apex's names, or a zone is refused.
    ///
    /// # Panics
    ///
    /// In a debug build, when the version spliced is not the one built in full.
    pub fn build_next(&mut self, serial: Serial) -> Result<Next, BuildError> {
        let dirty = std::mem::take(&mut self.dirty);
        let relisted = std::mem::take(&mut self.relisted);
        let last =
            (self.last.take()).filter(|last| !relisted && last.version.left_out.services == 0);
        let spliced = (last
            .map(|last| self.splice(last, dirty, serial))
            .transpose()?)
        .flatten();
        let (version, index, changes) = if let Some((version, index, changes)) = spliced {
            debug_assert!(
                (self.build(serial))
                    .is_ok_and(|full| format!("{full:?}") == format!("{version:?}")),
                "the version spliced is not the one built in full, hosts and order of RDATA included (D231)"
            );
            (version, index, Some(changes))
        } else {
            let (version, index) = self.build_full(serial)?;
            (version, index, None)
        };
        self.last = Some(Last {
            version: version.clone(),
            index,
        });
        Ok(Next { version, changes })
    }

    /// The version spliced from `last`, the Services of `dirty` built again; `None` when it is to be built in full.
    fn splice(
        &self,
        last: Last,
        dirty: BTreeSet<Key>,
        serial: Serial,
    ) -> Result<Option<(Version, Index, Changes)>, BuildError> {
        let settings = &self.settings;
        let bound = settings.bounds.endpoints;
        let Last {
            version: old,
            mut index,
        } = last;
        let Apex {
            zone: mut records,
            reverse: mut reverse_records,
            ns_addressed,
        } = self.apex(serial)?;
        let apex = records.len() + reverse_records.iter().map(Vec::len).sum::<usize>();
        let (ns, _, spec) =
            apex_names(&settings.zone).ok_or_else(|| BuildError::TooLong(settings.zone.clone()))?;
        let mut units = vec![
            Unit::Name(settings.zone.clone()),
            Unit::Name(ns),
            Unit::Name(spec),
        ];
        let mut reverse_units: Vec<Vec<Unit>> = (settings.reverse.iter())
            .map(|apex| vec![Unit::Name(apex.clone())])
            .collect();
        let mut affected = BTreeSet::new();
        for key in dirty {
            index.remove(&key, bound, &mut affected);
            let (namespace, name) = &key;
            let labels = [
                name.as_str().as_bytes(),
                namespace.as_str().as_bytes(),
                b"svc",
            ];
            if let Some(owner) = child(&labels, &settings.zone) {
                units.push(Unit::Below(owner));
            }
            let held = (self.spaces.get(namespace))
                .filter(|_| self.visible(namespace.as_str()))
                .and_then(|space| Some((space.services.get(name)?, space.slices.get(name))));
            if let Some((held, slices)) = held {
                let built = Built::of(settings, &held.object, slices);
                let seq = held.seq;
                records.extend(index.add(key, seq, built, bound, &mut affected));
            }
        }
        if index.records > settings.bounds.records.saturating_sub(apex) {
            return Ok(None);
        }
        index.settle(&affected, bound);
        for &address in &affected {
            if let Some((n, owner, pointers)) = index.pointers(settings, address) {
                reverse_units[n].push(Unit::Name(owner));
                reverse_records[n].extend(pointers);
            }
        }
        let limits = limits(settings);
        let Some(zone) = old.zone.replace(&units, records, &limits) else {
            return Ok(None);
        };
        let mut reverse = Vec::with_capacity(old.reverse.len());
        let mut changes = Vec::with_capacity(old.reverse.len());
        let zones = (old.reverse.iter()).zip(reverse_units).zip(reverse_records);
        for ((old, units), records) in zones {
            let Some(updated) = old.replace(&units, records, &limits) else {
                return Ok(None);
            };
            reverse.push(updated.loaded.zone.into());
            changes.push(updated.changeset);
        }
        let version = Version {
            zone: zone.loaded.zone.into(),
            reverse,
            namespaces: self.namespaces.clone(),
            serial,
            left_out: index.left_out(),
            ns_addressed,
        };
        let changes = Changes {
            zone: zone.changeset,
            reverse: changes,
        };
        Ok(Some((version, index, changes)))
    }
}
